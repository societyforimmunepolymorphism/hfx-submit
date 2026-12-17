import pytest
from django.contrib.auth import get_user_model
from django.db import transaction

from submissions import services
from submissions.audit import AuditEvent, AuditLogImmutable, SecretInAuditDetails
from submissions.models import Submission
from submissions.services import GuardFailed
from submissions.states import Actor, ActorType, State
from tests.factories import curator_of

pytestmark = pytest.mark.django_db
S = State
SYSTEM = Actor(ActorType.SYSTEM, "task:test")


@pytest.fixture
def owner():
    return get_user_model().objects.create_user("owner")


def make(owner, state=S.DRAFT):
    return Submission.objects.create(
        owner=owner,
        state=state,
        metadata={"title": "T", "description": "D"},
        data_reference="https://example.org/d.tsv",
        license="CC0-1.0",
    )


def researcher(u):
    return Actor(ActorType.RESEARCHER, str(u.pk), human_session=True)


def test_transition_writes_event(owner):
    sub = make(owner)
    services.transition(sub, S.VALIDATING, researcher(owner), request_id="req-1")
    (ev,) = AuditEvent.objects.all()
    assert (ev.submission_id, ev.actor_type, ev.actor_id) == (sub.pk, "researcher", str(owner.pk))
    assert (ev.action, ev.from_state, ev.to_state) == ("transition", "draft", "validating")
    assert ev.fingerprint == sub.fingerprint() and ev.request_id == "req-1"
    assert ev.timestamp is not None


def test_reason_and_whitelisted_details_recorded_others_dropped(owner):
    curator = get_user_model().objects.create_user("c")
    sub = make(owner, S.READY_FOR_REVIEW)
    services.transition(sub, S.REJECTED, curator_of(curator), reason="out of scope")
    assert AuditEvent.objects.get().details == {"reason": "out of scope"}
    sub = make(owner, S.VALIDATING)
    services.transition(
        sub, S.NEEDS_FIXES, SYSTEM, details={"issues": ["x"], "zenodo_token": "sekret"}
    )
    ev = AuditEvent.objects.latest("pk")
    assert ev.details == {"issues": ["x"]}


def test_failed_transition_writes_nothing(owner):
    with pytest.raises(GuardFailed):
        services.transition(make(owner, S.VALIDATING), S.READY_FOR_REVIEW, SYSTEM)
    assert AuditEvent.objects.count() == 0


def test_event_and_state_change_are_atomic(owner, monkeypatch):
    sub = make(owner)

    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(AuditEvent.objects, "create", boom)
    with pytest.raises(RuntimeError), transaction.atomic():
        services.transition(sub, S.VALIDATING, researcher(owner))
    sub.refresh_from_db()
    assert sub.state == S.DRAFT


def test_full_flow_is_logged_in_order(owner):
    curator = get_user_model().objects.create_user("c")
    sub = make(owner)
    services.transition(sub, S.VALIDATING, researcher(owner))
    services.transition(
        sub,
        S.READY_FOR_REVIEW,
        SYSTEM,
        details={"validation_passed": True, "individual_level_data_detected": False},
    )
    services.authorize(sub, researcher(owner), license="CC0-1.0")
    services.approve(sub, curator_of(curator))
    services.edit(sub, researcher(owner), license="MIT")
    got = [(e.action, e.from_state, e.to_state) for e in sub.audit_events.all()]
    assert got == [
        ("transition", "draft", "validating"),
        ("transition", "validating", "ready_for_review"),
        ("authorize", "ready_for_review", "ready_for_review"),
        ("approve", "ready_for_review", "ready_for_review"),
        ("transition", "ready_for_review", "authorized"),
        ("edit", "authorized", "draft"),
    ]
    edit = sub.audit_events.last()
    assert edit.details == {"fields": ["license"], "authorization_voided": True}


def test_events_cannot_be_updated_or_deleted(owner):
    services.transition(make(owner), S.VALIDATING, researcher(owner))
    ev = AuditEvent.objects.get()
    ev.action = "x"
    with pytest.raises(AuditLogImmutable):
        ev.save()
    with pytest.raises(AuditLogImmutable):
        ev.delete()
    with pytest.raises(AuditLogImmutable):
        AuditEvent.objects.update(action="x")
    with pytest.raises(AuditLogImmutable):
        AuditEvent.objects.all().delete()
    with pytest.raises(AuditLogImmutable):
        AuditEvent.objects.bulk_update([ev], ["action"])
    assert AuditEvent.objects.get().action == "transition"


def test_submission_with_events_cannot_be_deleted(owner):
    from django.db.models import ProtectedError

    sub = make(owner)
    services.transition(sub, S.VALIDATING, researcher(owner))
    with pytest.raises(ProtectedError):
        sub.delete()


def test_secret_looking_details_rejected(owner):
    sub = make(owner)
    with pytest.raises(SecretInAuditDetails):
        AuditEvent.objects.create(
            submission=sub,
            actor_type="system",
            actor_id="t",
            action="x",
            from_state="draft",
            to_state="draft",
            details={"nested": {"access_token": "abc"}},
        )
