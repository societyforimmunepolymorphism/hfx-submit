"""Additive privileges and separation of duties (issue #108).

Every account is a researcher. Curator and administrator are extra privileges. Nobody curates
their own submission, the authorizing researcher and the approving curator differ, agents never
authorize or approve, and none of this can be bypassed through privileges, a hand-built Actor, a
privilege change, the REST API or the service layer.
"""

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.core.management import call_command
from django.test import Client
from django.urls import reverse

from accounts import services as accounts
from accounts import tokens
from accounts.audit import AccountAuditEvent
from accounts.models import Profile
from accounts.privileges import Privilege, has_privilege, privileges_of
from submissions import archival, permissions, pipeline, services
from submissions.models import Submission
from submissions.services import GuardFailed, NotPermitted
from submissions.states import Actor, ActorType, State
from tests.factories import ADMIN, CURATOR, make_user

pytestmark = pytest.mark.django_db


def sub(owner, state=State.READY_FOR_REVIEW):
    return Submission.objects.create(
        owner=owner,
        state=state,
        metadata={"title": "T", "description": "D"},
        data_reference="https://example.org/d.tsv",
        license="CC0-1.0",
    )


def as_researcher(u, human=True):
    return accounts.actor_for_user(u, human_session=human)


def as_curator(u):
    return accounts.curator_actor(u, human_session=True)


def as_admin(u):
    return accounts.administrator_actor(u, human_session=True)


def forged(kind, u, human=True):
    """An Actor built by hand, as a direct service-layer caller could."""
    return Actor(kind, str(u.pk), human_session=human)


def authorize(s):
    return services.authorize(s, as_researcher(s.owner), license="CC0-1.0")


# --- the model ---


def test_every_account_is_a_researcher_with_no_extra_privileges_by_default():
    u = make_user("a")
    assert privileges_of(u) == set()
    a = as_researcher(u)
    assert (a.type, a.id, a.human_session) == (ActorType.RESEARCHER, str(u.pk), True)


@pytest.mark.parametrize("held", [(), (CURATOR,), (ADMIN,), (CURATOR, ADMIN)])
def test_privileges_are_additive_and_never_remove_researcher_capacity(held):
    u = make_user("u", *held)
    assert privileges_of(u) == {str(p) for p in held}
    assert as_researcher(u).type == ActorType.RESEARCHER
    if CURATOR in held:
        assert as_curator(u).type == ActorType.CURATOR
    else:
        with pytest.raises(PermissionDenied):
            as_curator(u)
    if ADMIN in held:
        assert as_admin(u).type == ActorType.ADMINISTRATOR
    else:
        with pytest.raises(PermissionDenied):
            as_admin(u)


def test_superuser_flag_confers_no_privilege():
    u = make_user("root")
    u.is_superuser = u.is_staff = True
    u.save()
    assert not has_privilege(u, Privilege.CURATOR) and not has_privilege(u, Privilege.ADMINISTRATOR)
    with pytest.raises(PermissionDenied):
        as_curator(u)


def test_an_account_without_a_profile_has_no_capacity():
    u = make_user("ghost", profile=False)
    for maker in (as_researcher, as_curator, as_admin):
        with pytest.raises(Profile.DoesNotExist):
            maker(u)


# --- researcher capabilities for everyone ---


@pytest.mark.parametrize("held", [(CURATOR,), (ADMIN,), (CURATOR, ADMIN)])
def test_curators_and_administrators_submit_and_authorize_their_own_dataset(held):
    u = make_user("sci", *held)
    s = services.create(u, as_researcher(u), metadata={"title": "T", "description": "D"})
    assert s.owner == u
    s.data_reference, s.license, s.state = (
        "https://example.org/x.tsv",
        "CC0-1.0",
        State.READY_FOR_REVIEW,
    )
    s.save()
    s = authorize(s)
    assert s.authorized_by == u


def test_curator_creates_an_agent_token_for_their_own_research():
    u = make_user("cur", CURATOR)
    token, secret = tokens.create_token(
        as_researcher(u), u, name="my agent", scopes=[tokens.SCOPE_SUBMISSIONS_WRITE]
    )
    assert tokens.lookup(secret) == token
    agent = accounts.actor_for_agent(u, f"token:{token.pk}")
    assert agent.type == ActorType.AGENT and agent.on_behalf_of == str(u.pk)
    s = services.create(u, agent)
    assert s.owner == u


def test_an_agent_never_carries_its_owners_privileges():
    u = make_user("cur", CURATOR, ADMIN)
    agent = accounts.actor_for_agent(u, "token:1")
    other = sub(make_user("owner"))
    assert not permissions.can_view(agent, other)
    with pytest.raises(NotPermitted):
        services.approve(other, agent)
    with pytest.raises(NotPermitted):
        services.transition(other, State.REJECTED, agent, reason="no")
    with pytest.raises(NotPermitted):
        services.authorize(other, agent, license="CC0-1.0")


# --- curators ---


def test_curator_approves_another_researchers_submission():
    owner, cur = make_user("owner"), make_user("cur", CURATOR)
    s = authorize(sub(owner))
    s = services.approve(s, as_curator(cur))
    assert s.state == State.AUTHORIZED and s.approved_by == cur


@pytest.mark.parametrize(
    "act",
    [
        lambda s, a: services.approve(s, a),
        lambda s, a: services.transition(s, State.REJECTED, a, reason="r"),
        lambda s, a: services.transition(s, State.NEEDS_FIXES, a, reason="r"),
    ],
    ids=["approve", "reject", "request_fixes"],
)
def test_curator_cannot_curate_their_own_submission(act):
    cur = make_user("cur", CURATOR, ADMIN)
    s = sub(cur)
    with pytest.raises(NotPermitted, match="own submission"):
        act(s, as_curator(cur))
    s.refresh_from_db()
    assert s.state == State.READY_FOR_REVIEW and s.approved_by is None
    assert not s.audit_events.exists()


def test_order_does_not_matter_and_the_two_parties_must_differ():
    owner, cur = make_user("owner"), make_user("cur", CURATOR)
    s = services.approve(sub(owner), as_curator(cur))  # approval first
    assert s.state == State.READY_FOR_REVIEW
    s = authorize(s)
    assert s.state == State.AUTHORIZED


def test_administrator_without_curator_privilege_cannot_curate():
    owner, adm = make_user("owner"), make_user("adm", ADMIN)
    s = sub(owner)
    with pytest.raises(PermissionDenied):
        as_curator(adm)
    for kind in (ActorType.ADMINISTRATOR, ActorType.CURATOR):
        with pytest.raises(NotPermitted):
            services.approve(s, forged(kind, adm))
        with pytest.raises(NotPermitted):
            services.transition(s, State.REJECTED, forged(kind, adm), reason="r")


def test_administrator_can_still_view_and_retry():
    owner, adm = make_user("owner"), make_user("adm", ADMIN)
    s = sub(owner, State.ARCHIVING)
    s.last_error = "boom"
    s.save()
    assert permissions.can_view(as_admin(adm), s)
    services.retry_step(s, as_admin(adm))


def test_a_hand_built_curator_actor_without_the_privilege_is_refused():
    owner, nobody = make_user("owner"), make_user("nobody")
    s = authorize(sub(owner))
    with pytest.raises(NotPermitted, match="privilege"):
        services.approve(s, forged(ActorType.CURATOR, nobody))
    assert not permissions.can_view(forged(ActorType.CURATOR, nobody), sub(make_user("o2")))
    assert list(permissions.visible_submissions(forged(ActorType.ADMINISTRATOR, nobody))) == []


def test_approval_needs_a_human_session():
    owner, cur = make_user("owner"), make_user("cur", CURATOR)
    with pytest.raises(NotPermitted, match="human"):
        services.approve(sub(owner), forged(ActorType.CURATOR, cur, human=False))


def test_revoking_curator_takes_effect_immediately_even_for_an_actor_already_built():
    owner, cur = make_user("owner"), make_user("cur", CURATOR)
    adm = make_user("adm", ADMIN)
    actor = as_curator(cur)  # built while still a curator
    accounts.revoke(as_admin(adm), cur, Privilege.CURATOR)
    with pytest.raises(NotPermitted):
        services.approve(authorize(sub(owner)), actor)
    with pytest.raises(PermissionDenied):
        as_curator(cur)
    # Still a researcher.
    assert services.create(cur, as_researcher(cur)).owner == cur


def test_granting_curator_later_cannot_let_an_owner_approve_their_own_submission():
    owner, adm = make_user("owner"), make_user("adm", ADMIN)
    s = authorize(sub(owner))
    accounts.grant(as_admin(adm), owner, Privilege.CURATOR)
    with pytest.raises(NotPermitted, match="own submission"):
        services.approve(s, as_curator(owner))


# --- the publication guard, independent of how the record got there ---


def _force_record(owner, approver, authorizer=None, state=State.AUTHORIZED):
    """A record written straight to the database, as old data or a hand edit could be."""
    s = sub(owner, state)
    fp = s.fingerprint()
    s.authorized_by = authorizer or owner
    s.authorized_license, s.authorized_fingerprint = "CC0-1.0", fp
    s.approved_by, s.approved_fingerprint = approver, fp
    s.save()
    return s


@pytest.mark.parametrize("case", ["self_approved", "approver_authorized", "not_owner_authorized"])
def test_publication_guard_refuses_records_that_break_separation_of_duties(case):
    owner, other = make_user("owner"), make_user("other", CURATOR)
    if case == "self_approved":
        s = _force_record(owner, approver=owner)
    elif case == "approver_authorized":
        s = _force_record(owner, approver=other, authorizer=other)
    else:
        s = _force_record(owner, approver=make_user("c2", CURATOR), authorizer=other)
    with pytest.raises(GuardFailed):
        services.require_separation_of_duties(s)
    assert not pipeline.both_approved(s)
    with pytest.raises(GuardFailed):
        archival._gate(s)
    system = Actor(ActorType.SYSTEM, "test")
    with pytest.raises(GuardFailed):
        services.transition(s, State.ARCHIVING, system)
    s.refresh_from_db()
    assert s.state == State.AUTHORIZED


def test_publication_guard_accepts_an_independent_approval():
    owner, cur = make_user("owner"), make_user("cur", CURATOR)
    s = _force_record(owner, approver=cur)
    services.require_separation_of_duties(s)
    assert pipeline.both_approved(s)
    s = services.transition(s, State.ARCHIVING, Actor(ActorType.SYSTEM, "test"))
    assert s.state == State.ARCHIVING


def test_publication_guard_needs_approval_even_at_later_steps():
    owner = make_user("owner")
    s = _force_record(owner, approver=None, state=State.ARCHIVED)
    with pytest.raises(GuardFailed, match="approval"):
        services.transition(s, State.PUBLISHING, Actor(ActorType.SYSTEM, "test"))


def test_self_approval_cannot_complete_through_authorize():
    owner = make_user("owner", CURATOR)
    s = sub(owner)
    # Approval written by hand (as legacy data could be), then the owner authorizes.
    s.approved_by, s.approved_fingerprint = owner, s.fingerprint()
    s.save()
    with pytest.raises(NotPermitted, match="approving curator"):
        authorize(s)


# --- the REST API ---


def test_api_acts_as_researcher_only_and_offers_no_curation():
    owner, cur = make_user("owner"), make_user("cur", CURATOR, ADMIN)
    s = authorize(sub(owner))
    c = Client()
    c.force_login(cur)
    # The API is each researcher's own view: a curator's session sees only their own work.
    assert c.get(reverse("v1:submission", args=[s.pk])).status_code == 404
    assert c.post(reverse("v1:submission-submit", args=[s.pk])).status_code == 404
    from api.urls import v1_patterns

    names = {p.name for p in v1_patterns}
    assert not {n for n in names if "approve" in n or "reject" in n or "review" in n}
    s.refresh_from_db()
    assert s.approved_by is None and s.state == State.READY_FOR_REVIEW


def test_api_token_of_a_curator_cannot_reach_others_submissions():
    owner, cur = make_user("owner"), make_user("cur", CURATOR)
    s = sub(owner)
    _, secret = tokens.create_token(
        as_researcher(cur), cur, name="t", scopes=[tokens.SCOPE_SUBMISSIONS_READ]
    )
    r = Client().get(reverse("v1:submission", args=[s.pk]), HTTP_AUTHORIZATION=f"Bearer {secret}")
    assert r.status_code == 404


# --- administration ---


def test_only_administrators_change_privileges():
    adm, target, cur = make_user("adm", ADMIN), make_user("t"), make_user("c", CURATOR)
    assert accounts.grant(as_admin(adm), target, Privilege.CURATOR) is True
    assert has_privilege(target, Privilege.CURATOR)
    for bad in (as_researcher(target), as_curator(cur), forged(ActorType.ADMINISTRATOR, cur)):
        with pytest.raises(PermissionDenied):
            accounts.grant(bad, target, Privilege.ADMINISTRATOR)
    with pytest.raises(ValueError):
        accounts.grant(as_admin(adm), target, "root")


def test_curator_and_administrator_are_independent():
    adm, u = make_user("adm", ADMIN), make_user("u")
    accounts.grant(as_admin(adm), u, Privilege.ADMINISTRATOR)
    assert privileges_of(u) == {"administrator"}  # no automatic curator
    accounts.grant(as_admin(adm), u, Privilege.CURATOR)
    accounts.revoke(as_admin(adm), u, Privilege.ADMINISTRATOR)
    assert privileges_of(u) == {"curator"}


def test_last_administrator_is_kept():
    adm = make_user("adm", ADMIN)
    with pytest.raises(PermissionDenied, match="last administrator"):
        accounts.revoke(as_admin(adm), adm, Privilege.ADMINISTRATOR)
    other = make_user("adm2", ADMIN)
    accounts.revoke(as_admin(adm), adm, Privilege.ADMINISTRATOR)
    with pytest.raises(PermissionDenied):
        accounts.revoke(as_admin(other), other, Privilege.ADMINISTRATOR)
    assert has_privilege(other, Privilege.ADMINISTRATOR)


def test_privilege_changes_are_audited_with_who_what_and_when():
    adm, target = make_user("adm", ADMIN), make_user("t")
    accounts.grant(as_admin(adm), target, Privilege.CURATOR, request_id="r1")
    accounts.grant(as_admin(adm), target, Privilege.CURATOR)  # no change, no event
    accounts.revoke(as_admin(adm), target, Privilege.CURATOR)
    events = list(AccountAuditEvent.objects.filter(target=target))
    assert [e.action for e in events] == ["privilege_grant", "privilege_revoke"]
    first = events[0]
    assert first.details == {"privilege": "curator"}
    assert (first.actor_type, first.actor_id, first.request_id) == (
        ActorType.ADMINISTRATOR,
        str(adm.pk),
        "r1",
    )
    assert first.timestamp is not None


def test_a_refused_change_writes_no_event():
    adm = make_user("adm", ADMIN)
    with pytest.raises(PermissionDenied):
        accounts.revoke(as_admin(adm), adm, Privilege.ADMINISTRATOR)
    assert not AccountAuditEvent.objects.exists()


def test_command_line_bootstrap_and_recovery(capsys):
    u = make_user("first")
    orcid = u.profile.orcid
    call_command("hfx_privileges", "grant", "administrator", "--orcid", orcid, "--by", "martin")
    assert has_privilege(u, Privilege.ADMINISTRATOR)
    event = AccountAuditEvent.objects.get(target=u)
    assert (event.actor_type, event.actor_id, event.action) == (
        ActorType.SYSTEM,
        "cli:martin",
        "privilege_grant",
    )
    from django.core.management.base import CommandError

    with pytest.raises(CommandError, match="last administrator"):
        call_command("hfx_privileges", "revoke", "administrator", "--orcid", orcid)
    call_command("hfx_privileges", "list")
    assert orcid in capsys.readouterr().out


def test_a_system_actor_that_is_not_the_command_line_cannot_change_privileges():
    with pytest.raises(PermissionDenied):
        accounts.grant(Actor(ActorType.SYSTEM, "worker"), make_user("u"), Privilege.CURATOR)


# --- pages ---


def logged_in(u):
    c = Client()
    c.force_login(u)
    return c


def test_nav_matches_privileges():
    plain, cur, adm, both = (
        make_user("p"),
        make_user("c", CURATOR),
        make_user("a", ADMIN),
        make_user("b", CURATOR, ADMIN),
    )
    for u, curation, admin in (
        (plain, False, False),
        (cur, True, False),
        (adm, True, True),
        (both, True, True),
    ):
        body = logged_in(u).get(reverse("home")).content.decode()
        assert "New submission" in body and "My submissions" in body
        assert "Account and integrations" in body
        assert (reverse("curation:queue") in body) is curation
        assert (reverse("administration") in body) is admin


def test_administration_page_is_for_administrators_only():
    assert logged_in(make_user("p")).get(reverse("administration")).status_code == 403
    assert logged_in(make_user("c", CURATOR)).get(reverse("administration")).status_code == 403
    assert Client().get(reverse("administration")).status_code == 302


def test_administration_page_grants_and_revokes_and_keeps_the_last_admin():
    adm, u = make_user("adm", ADMIN), make_user("u")
    c = logged_in(adm)
    assert c.get(reverse("administration")).status_code == 200
    c.post(
        reverse("administration"),
        {"profile": u.profile.pk, "privilege": "curator", "action": "grant"},
    )
    assert has_privilege(u, Privilege.CURATOR)
    r = c.post(
        reverse("administration"),
        {"profile": adm.profile.pk, "privilege": "administrator", "action": "revoke"},
        follow=True,
    )
    assert "last administrator" in r.content.decode() and has_privilege(
        adm, Privilege.ADMINISTRATOR
    )


def test_curation_queue_marks_own_submissions_and_detail_offers_no_review_controls():
    cur, owner = make_user("cur", CURATOR), make_user("owner")
    mine, theirs = sub(cur), sub(owner)
    c = logged_in(cur)
    queue = c.get(reverse("curation:queue")).content.decode()
    assert "Your submission" in queue
    own = c.get(reverse("curation:detail", args=[mine.pk])).content.decode()
    assert "your own submission" in own and reverse("curation:approve", args=[mine.pk]) not in own
    other = c.get(reverse("curation:detail", args=[theirs.pk])).content.decode()
    assert reverse("curation:approve", args=[theirs.pk]) in other


def test_posting_to_approve_your_own_submission_is_refused_by_the_server():
    cur = make_user("cur", CURATOR)
    s = authorize(sub(cur))
    c = logged_in(cur)
    r = c.post(
        reverse("curation:approve", args=[s.pk]), {"fingerprint": s.fingerprint()}, follow=True
    )
    s.refresh_from_db()
    assert s.approved_by is None and s.state == State.READY_FOR_REVIEW
    assert "own submission" in r.content.decode()


def test_curator_uses_zenodo_connection_page_as_researcher():
    cur = make_user("cur", CURATOR)
    assert logged_in(cur).get(reverse("zenodo-connection")).status_code == 200


# --- migration ---


@pytest.mark.django_db(transaction=True)
def test_migration_maps_roles_preserves_records_and_reviews_self_approvals():
    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor

    before = [("accounts", "0006_zenodo_oauth"), ("submissions", "0002_auditevent")]
    after = [("accounts", "0007_additive_privileges"), ("submissions", "0003_void_self_approvals")]
    executor = MigrationExecutor(connection)
    executor.migrate(before)
    old = executor.loader.project_state(before).apps
    User = old.get_model("auth", "User")
    OldProfile = old.get_model("accounts", "Profile")
    OldSub = old.get_model("submissions", "Submission")
    OldAccountAudit = old.get_model("accounts", "AccountAuditEvent")
    users = {}
    for i, role in enumerate(["researcher", "curator", "administrator"], start=1):
        u = User.objects.create(username=role)
        OldProfile.objects.create(user=u, orcid=f"0000-0000-0000-000{i}", role=role)
        users[role] = u
    OldAccountAudit.objects.create(
        target=users["curator"], actor_type="administrator", actor_id="1", action="role_grant",
        details={"from_role": "researcher", "to_role": "curator"},
    )  # fmt: skip
    # A pending self-approval (a researcher who later became curator approved their own work).
    pending = OldSub.objects.create(
        owner=users["curator"], state="ready_for_review", metadata={}, license="CC0-1.0",
        approved_by=users["curator"], approved_fingerprint="f",
    )  # fmt: skip
    later = OldSub.objects.create(
        owner=users["curator"], state="authorized", metadata={}, license="CC0-1.0",
        authorized_by=users["curator"], approved_by=users["curator"], approved_fingerprint="f",
    )  # fmt: skip
    fine = OldSub.objects.create(
        owner=users["researcher"], state="authorized", metadata={}, license="CC0-1.0",
        authorized_by=users["researcher"], approved_by=users["curator"], approved_fingerprint="f",
    )  # fmt: skip

    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(after)

    r, c, a = (
        get_user_model().objects.get(username=n) for n in ("researcher", "curator", "administrator")
    )
    assert privileges_of(r) == set()
    assert privileges_of(c) == {"curator"}
    assert privileges_of(a) == {"administrator"}  # administrators are not made curators
    assert Profile.objects.count() == 3
    assert {p.orcid for p in Profile.objects.all()} == {f"0000-0000-0000-000{i}" for i in (1, 2, 3)}
    assert AccountAuditEvent.objects.filter(action="role_grant").count() == 1  # history kept
    p = Submission.objects.get(pk=pending.pk)
    assert p.approved_by is None and p.state == State.READY_FOR_REVIEW
    assert p.audit_events.get().action == "separation_of_duties_review"
    l2 = Submission.objects.get(pk=later.pk)
    assert l2.approved_by_id == c.pk and l2.state == State.AUTHORIZED  # history unchanged ...
    with pytest.raises(GuardFailed):
        services.require_separation_of_duties(l2)  # ... but it cannot proceed
    assert not Submission.objects.get(pk=fine.pk).audit_events.exists()

    # And back: the column returns with each account's highest privilege.
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(before)
    old = executor.loader.project_state(before).apps
    roles = dict(old.get_model("accounts", "Profile").objects.values_list("user__username", "role"))
    assert roles == {
        "researcher": "researcher",
        "curator": "curator",
        "administrator": "administrator",
    }
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(executor.loader.graph.leaf_nodes())
