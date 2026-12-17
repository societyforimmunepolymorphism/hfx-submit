import itertools

import pytest
from django.contrib.auth import get_user_model

from submissions import services
from submissions.models import Submission
from submissions.services import GuardFailed, InvalidTransition, NotPermitted
from submissions.states import TRANSITIONS, Actor, ActorType, State
from tests.factories import curator_of

pytestmark = pytest.mark.django_db
S = State


@pytest.fixture
def owner():
    return get_user_model().objects.create_user("owner")


@pytest.fixture
def curator():
    return get_user_model().objects.create_user("curator")


def make(owner, state=S.DRAFT, **kw):
    kw.setdefault("metadata", {"title": "T", "description": "D"})
    kw.setdefault("data_reference", "https://example.org/data.tsv")
    kw.setdefault("data_hashes", [{"name": "a", "sha256": "0" * 64, "md5": "0" * 32}])
    kw.setdefault("license", "CC0-1.0")
    return Submission.objects.create(owner=owner, state=state, **kw)


def researcher(u):
    return Actor(ActorType.RESEARCHER, str(u.pk), human_session=True)


def agent(u):
    return Actor(ActorType.AGENT, "agent-1", on_behalf_of=str(u.pk))


def curator_actor(u):
    return curator_of(u)  # grants the curator privilege; a human curator session


SYSTEM = Actor(ActorType.SYSTEM, "task:test")

OK_DETAILS = {
    (S.VALIDATING, S.READY_FOR_REVIEW): {
        "validation_passed": True,
        "individual_level_data_detected": False,
    },
    (S.VALIDATING, S.NEEDS_FIXES): {"issues": ["bad column"]},
    (S.ARCHIVING, S.ARCHIVED): {"hashes_verified": True},
    (S.PUBLISHING, S.PUBLISHED): {"zenodo_published": True, "phycus_pr": "org/repo#1"},
}

# Allowed single-step transitions reached through transition(). ready_for_review -> authorized
# has its own two-party tests below.
SINGLE_STEP = [k for k in TRANSITIONS if k != (S.READY_FOR_REVIEW, S.AUTHORIZED)]


def prepared(owner, frm):
    sub = make(owner, frm)
    if frm in (S.AUTHORIZED, S.ARCHIVING, S.ARCHIVED, S.PUBLISHING):
        sub.authorized_by = owner
        sub.authorized_license = sub.license
        sub.authorized_fingerprint = sub.fingerprint()
        # Steps towards publication also need an independent curator approval (issue #108).
        sub.approved_by, _ = get_user_model().objects.get_or_create(username="approver")
        sub.approved_fingerprint = sub.fingerprint()
        sub.save()
    return sub


def actor_for(rule_actors, owner, curator):
    t = sorted(rule_actors)[0]
    return {
        ActorType.RESEARCHER: researcher(owner),
        ActorType.AGENT: agent(owner),
        ActorType.CURATOR: curator_actor(curator),
        ActorType.SYSTEM: SYSTEM,
    }[t]


@pytest.mark.parametrize(("frm", "to"), SINGLE_STEP)
def test_allowed_transition(owner, curator, frm, to):
    rule = TRANSITIONS[(frm, to)]
    out = services.transition(
        prepared(owner, frm),
        to,
        actor_for(rule.actors, owner, curator),
        reason="r",
        details=OK_DETAILS.get((frm, to)),
    )
    assert out.state == to


@pytest.mark.parametrize(
    ("frm", "to"),
    [p for p in itertools.product(State, State) if p not in TRANSITIONS],
)
def test_forbidden_transition(owner, frm, to):
    sub = make(owner, frm)
    with pytest.raises(InvalidTransition):
        services.transition(sub, to, SYSTEM, reason="r", details={})
    sub.refresh_from_db()
    assert sub.state == frm


@pytest.mark.parametrize(("frm", "to"), SINGLE_STEP)
def test_wrong_actor_refused(owner, frm, to):
    rule = TRANSITIONS[(frm, to)]
    wrong = next(t for t in ActorType if t not in rule.actors)
    actor = Actor(wrong, str(owner.pk), on_behalf_of=str(owner.pk), human_session=True)
    with pytest.raises(NotPermitted):
        services.transition(
            prepared(owner, frm), to, actor, reason="r", details=OK_DETAILS.get((frm, to))
        )


def test_other_researcher_cannot_act(owner):
    other = get_user_model().objects.create_user("other")
    with pytest.raises(NotPermitted):
        services.transition(make(owner), S.VALIDATING, researcher(other))


def test_agent_for_other_user_refused(owner):
    other = get_user_model().objects.create_user("other")
    with pytest.raises(NotPermitted):
        services.transition(make(owner), S.VALIDATING, agent(other))


@pytest.mark.parametrize(
    "kw",
    [{"metadata": {"title": "T"}}, {"metadata": {}}, {"data_reference": ""}],
)
def test_draft_to_validating_guard(owner, kw):
    with pytest.raises(GuardFailed):
        services.transition(make(owner, **kw), S.VALIDATING, researcher(owner))


@pytest.mark.parametrize(
    "details",
    [
        {},
        {"validation_passed": False, "individual_level_data_detected": False},
        {"validation_passed": True},
        {"validation_passed": True, "individual_level_data_detected": True},
        {"validation_passed": True, "individual_level_data_detected": "no"},
    ],
)
def test_validation_pass_guard(owner, details):
    with pytest.raises(GuardFailed):
        services.transition(make(owner, S.VALIDATING), S.READY_FOR_REVIEW, SYSTEM, details=details)


def test_flagged_validation_passes_with_findings(owner):
    out = services.transition(
        make(owner, S.VALIDATING),
        S.READY_FOR_REVIEW,
        SYSTEM,
        details={
            "validation_passed": True,
            "individual_level_data_detected": True,
            "individual_level_findings": [{"code": "x", "action": "flag", "reason": "r"}],
        },
    )
    assert out.state == S.READY_FOR_REVIEW


def test_needs_fixes_stores_issues_and_requires_them(owner):
    sub = make(owner, S.VALIDATING)
    with pytest.raises(GuardFailed):
        services.transition(sub, S.NEEDS_FIXES, SYSTEM, details={})
    out = services.transition(sub, S.NEEDS_FIXES, SYSTEM, details={"issues": ["x"]})
    assert out.validation_issues == ["x"]


@pytest.mark.parametrize("to", [S.NEEDS_FIXES, S.REJECTED])
@pytest.mark.parametrize("reason", ["", "   "])
def test_curator_decisions_need_reason(owner, curator, to, reason):
    with pytest.raises(GuardFailed):
        services.transition(
            make(owner, S.READY_FOR_REVIEW), to, curator_actor(curator), reason=reason
        )


@pytest.mark.parametrize("frm", [S.AUTHORIZED, S.ARCHIVED])
def test_fingerprint_change_blocks_system_steps(owner, frm):
    sub = prepared(owner, frm)
    sub.metadata = {"title": "changed", "description": "D"}
    sub.save()
    to = S.ARCHIVING if frm == S.AUTHORIZED else S.PUBLISHING
    with pytest.raises(GuardFailed):
        services.transition(sub, to, SYSTEM)


@pytest.mark.parametrize(
    ("frm", "to", "details"),
    [
        (S.ARCHIVING, S.ARCHIVED, {}),
        (S.PUBLISHING, S.PUBLISHED, {"zenodo_published": True}),
        (S.PUBLISHING, S.PUBLISHED, {"phycus_pr": "x"}),
    ],
)
def test_system_step_guards(owner, frm, to, details):
    with pytest.raises(GuardFailed):
        services.transition(make(owner, frm), to, SYSTEM, details=details)


@pytest.mark.parametrize("frm", [S.PUBLISHING, S.PUBLISHED, S.REJECTED, S.WITHDRAWN, S.VALIDATING])
def test_withdraw_not_allowed(owner, frm):
    with pytest.raises(InvalidTransition):
        services.transition(make(owner, frm), S.WITHDRAWN, researcher(owner))


@pytest.mark.parametrize("state", [S.REJECTED, S.WITHDRAWN, S.PUBLISHED])
def test_terminal_states_have_no_exit(owner, state):
    for to in State:
        with pytest.raises(InvalidTransition):
            services.transition(make(owner, state), to, SYSTEM, reason="r")


# --- two-party authorization -------------------------------------------------


def test_ready_for_review_to_authorized_not_via_transition(owner):
    with pytest.raises(NotPermitted):
        services.transition(make(owner, S.READY_FOR_REVIEW), S.AUTHORIZED, researcher(owner))


@pytest.mark.parametrize("researcher_first", [True, False])
def test_authorization_needs_both_parties_in_either_order(owner, curator, researcher_first):
    def by_researcher(s):
        return services.authorize(s, researcher(owner), license="CC0-1.0")

    def by_curator(s):
        return services.approve(s, curator_actor(curator))

    first, second = (by_researcher, by_curator) if researcher_first else (by_curator, by_researcher)
    sub = first(make(owner, S.READY_FOR_REVIEW))
    assert sub.state == S.READY_FOR_REVIEW
    sub = second(sub)
    assert sub.state == S.AUTHORIZED
    assert sub.authorized_fingerprint == sub.approved_fingerprint == sub.fingerprint()


def test_agent_cannot_authorize(owner):
    with pytest.raises(NotPermitted):
        services.authorize(make(owner, S.READY_FOR_REVIEW), agent(owner), license="CC0-1.0")


def test_researcher_without_human_session_cannot_authorize(owner):
    actor = Actor(ActorType.RESEARCHER, str(owner.pk), human_session=False)
    with pytest.raises(NotPermitted):
        services.authorize(make(owner, S.READY_FOR_REVIEW), actor, license="CC0-1.0")


def test_administrator_cannot_authorize_or_approve(owner):
    admin = Actor(ActorType.ADMINISTRATOR, str(owner.pk), human_session=True)
    with pytest.raises(NotPermitted):
        services.authorize(make(owner, S.READY_FOR_REVIEW), admin, license="CC0-1.0")
    with pytest.raises(NotPermitted):
        services.approve(make(owner, S.READY_FOR_REVIEW), admin)


def test_other_researcher_cannot_authorize(owner):
    other = get_user_model().objects.create_user("other")
    with pytest.raises(NotPermitted):
        services.authorize(make(owner, S.READY_FOR_REVIEW), researcher(other), license="CC0-1.0")


def test_authorize_license_must_match(owner):
    with pytest.raises(GuardFailed):
        services.authorize(make(owner, S.READY_FOR_REVIEW), researcher(owner), license="MIT")


def test_authorize_wrong_state(owner):
    with pytest.raises(InvalidTransition):
        services.authorize(make(owner, S.DRAFT), researcher(owner), license="CC0-1.0")


# --- edits -------------------------------------------------------------------


def test_edit_after_review_returns_to_draft_and_voids_authorization(owner, curator):
    sub = make(owner, S.READY_FOR_REVIEW)
    sub = services.authorize(sub, researcher(owner), license="CC0-1.0")
    sub = services.approve(sub, curator_actor(curator))
    assert sub.state == S.AUTHORIZED
    sub = services.edit(sub, researcher(owner), metadata={"title": "n", "description": "d"})
    assert sub.state == S.DRAFT
    assert not sub.authorized_by_id and not sub.approved_by_id and not sub.authorized_fingerprint


def test_edit_in_draft_keeps_state(owner):
    sub = services.edit(make(owner), agent(owner), license="MIT")
    assert sub.state == S.DRAFT and sub.license == "MIT"


@pytest.mark.parametrize(
    "state", [S.VALIDATING, S.ARCHIVING, S.ARCHIVED, S.PUBLISHING, S.PUBLISHED, S.REJECTED]
)
def test_edit_refused_in_other_states(owner, state):
    with pytest.raises(InvalidTransition):
        services.edit(make(owner, state), researcher(owner), license="MIT")


def test_edit_rejects_unknown_field(owner):
    with pytest.raises(ValueError):
        services.edit(make(owner), researcher(owner), state="published")
