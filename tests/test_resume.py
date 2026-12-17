from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone

from submissions import permissions, services
from submissions.audit import AuditEvent
from submissions.models import Submission
from submissions.services import GuardFailed, InvalidTransition, NotPermitted
from submissions.states import Actor, ActorType, State

pytestmark = pytest.mark.django_db
SYSTEM = Actor(ActorType.SYSTEM, "task:test")


@pytest.fixture
def owner():
    return get_user_model().objects.create_user("owner")


def make(owner, state=State.ARCHIVING):
    return Submission.objects.create(
        owner=owner, state=state, metadata={"title": "T", "description": "D"}, license="CC0-1.0"
    )


def staff(t):
    """A staff actor backed by a real account holding the matching privilege (issue #108)."""
    from django.contrib.auth import get_user_model

    from tests.factories import admin_of, curator_of

    u, _ = get_user_model().objects.get_or_create(username=f"staff-{t}")
    return curator_of(u) if t == ActorType.CURATOR else admin_of(u)


def test_progress_is_idempotent_and_never_overwritten(owner):
    s = make(owner)
    services.record_step_progress(s, SYSTEM, "zenodo", {"deposition_id": 7})
    services.record_step_progress(s, SYSTEM, "zenodo", {"deposition_id": 7})
    assert AuditEvent.objects.filter(action="step_progress").count() == 1
    with pytest.raises(GuardFailed):
        services.record_step_progress(s, SYSTEM, "zenodo", {"deposition_id": 8})
    s.refresh_from_db()
    assert s.step_progress == {"zenodo": {"deposition_id": 7}}


def test_progress_and_failure_are_system_only_in_system_states(owner):
    s = make(owner)
    with pytest.raises(NotPermitted):
        services.record_step_progress(s, staff(ActorType.CURATOR), "z", {"a": 1})
    with pytest.raises(NotPermitted):
        services.record_failure(s, staff(ActorType.ADMINISTRATOR), "x")
    with pytest.raises(InvalidTransition):
        services.record_failure(make(owner, State.DRAFT), SYSTEM, "x")


def test_failure_keeps_state_counts_attempts_and_truncates(owner):
    s = make(owner)
    services.record_failure(s, SYSTEM, "boom")
    s = services.record_failure(s, SYSTEM, "x" * 5000)
    assert (s.state, s.attempt_count, len(s.last_error)) == (State.ARCHIVING, 2, 2000)
    assert AuditEvent.objects.filter(action="step_failed").count() == 2
    assert "x" * 10 not in str(AuditEvent.objects.last().details)


@pytest.mark.parametrize("t", [ActorType.CURATOR, ActorType.ADMINISTRATOR])
def test_staff_retry_keeps_progress(owner, t):
    s = make(owner)
    services.record_step_progress(s, SYSTEM, "zenodo", {"deposition_id": 7})
    services.record_failure(s, SYSTEM, "boom")
    s = services.retry_step(s, staff(t))
    assert s.last_error == "" and s.attempt_count == 1
    assert s.step_progress["zenodo"]["deposition_id"] == 7
    assert AuditEvent.objects.filter(action="retry").count() == 1


def test_retry_rules(owner):
    s = make(owner)
    with pytest.raises(GuardFailed):
        services.retry_step(s, staff(ActorType.CURATOR))
    services.record_failure(s, SYSTEM, "boom")
    for actor in (Actor(ActorType.RESEARCHER, str(owner.pk), human_session=True), SYSTEM):
        with pytest.raises(NotPermitted):
            services.retry_step(s, actor)


def test_transition_resets_failure_bookkeeping_and_resumes(owner):
    s = make(owner)
    services.record_failure(s, SYSTEM, "boom")
    s = services.transition(s, State.ARCHIVED, SYSTEM, details={"hashes_verified": True})
    assert (s.attempt_count, s.last_error) == (0, "")


def test_edit_back_to_draft_clears_progress(owner):
    s = make(owner, State.READY_FOR_REVIEW)
    s.step_progress = {"zenodo": {"deposition_id": 1}}
    s.save()
    actor = Actor(ActorType.RESEARCHER, str(owner.pk), human_session=True)
    s = services.edit(s, actor, license="CC-BY-4.0")
    assert s.state == State.DRAFT and s.step_progress == {}


def test_stuck_submissions(owner):
    failed = make(owner)
    services.record_failure(failed, SYSTEM, "boom")
    old = make(owner, State.PUBLISHING)
    Submission.objects.filter(pk=old.pk).update(updated_at=timezone.now() - timedelta(hours=3))
    make(owner)  # healthy
    make(owner, State.DRAFT)
    stuck = services.stuck_submissions(timezone.now() - timedelta(hours=1))
    assert set(stuck) == {failed, old}


def test_resumable_lists_only_own_unfinished(owner):
    other = get_user_model().objects.create_user("other")
    mine, _ = make(owner, State.DRAFT), make(owner, State.PUBLISHED)
    make(other, State.DRAFT)
    actor = Actor(ActorType.RESEARCHER, str(owner.pk), human_session=True)
    assert list(permissions.resumable_submissions(actor)) == [mine]
    assert list(permissions.resumable_submissions(staff(ActorType.CURATOR))) == []
