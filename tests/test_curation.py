import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from accounts.models import Profile
from submissions import services
from submissions.models import Submission
from submissions.states import Actor, ActorType, State
from tests.factories import LegacyRole as Role
from tests.factories import give, privileges_for

pytestmark = pytest.mark.django_db
SYSTEM = Actor(ActorType.SYSTEM, "task:test")


def make_user(name, role):
    u = get_user_model().objects.create_user(name)
    Profile.objects.create(user=u, orcid=f"0000-0000-0000-{u.pk:04d}")
    give(u, *privileges_for(role))
    return u


def login(client, name, role):
    client.force_login(make_user(name, role))
    return client


@pytest.fixture
def owner():
    return make_user("owner", Role.RESEARCHER)


@pytest.fixture
def review(owner):
    return Submission.objects.create(
        owner=owner,
        state=State.READY_FOR_REVIEW,
        metadata={"title": "Cohort X", "description": "D"},
        license="CC0-1.0",
        step_progress={
            "validation": {
                "ok": True,
                "errors": [],
                "warnings": ["w-one"],
                "qc": {"loci": 3},
                "individual_level_data_detected": False,
            }
        },
    )


def post(client, name, s, **data):
    return client.post(reverse(f"curation:{name}", args=[s.pk]), data)


def test_anonymous_redirected_and_non_staff_forbidden(client, review, owner):
    assert client.get(reverse("curation:queue")).status_code == 302
    client.force_login(owner)
    assert client.get(reverse("curation:queue")).status_code == 403
    assert client.get(reverse("curation:detail", args=[review.pk])).status_code == 403
    assert post(client, "approve", review, fingerprint=review.fingerprint()).status_code == 403


def test_queue_lists_review_and_stuck(client, review, owner):
    stuck = Submission.objects.create(
        owner=owner, state=State.ARCHIVING, last_error="zenodo down", attempt_count=2
    )
    login(client, "cur", Role.CURATOR)
    body = client.get(reverse("curation:queue")).content.decode()
    assert "Cohort X" in body
    assert "zenodo down" in body
    assert reverse("curation:detail", args=[stuck.pk]) in body


def test_detail_shows_results_and_audit(client, review):
    login(client, "cur", Role.CURATOR)
    body = client.get(reverse("curation:detail", args=[review.pk])).content.decode()
    for text in ("w-one", "loci", "Not detected", review.fingerprint(), "Audit trail"):
        assert text in body
    assert "Approve this version" in body


def test_approve_bound_to_fingerprint(client, review, owner):
    login(client, "cur", Role.CURATOR)
    stale = review.fingerprint()
    review.license = "CC-BY-4.0"
    review.save()
    post(client, "approve", review, fingerprint=stale)
    review.refresh_from_db()
    assert not review.approved_by_id
    post(client, "approve", review, fingerprint=review.fingerprint())
    review.refresh_from_db()
    assert review.approved_fingerprint == review.fingerprint()
    assert review.audit_events.filter(action="approve").exists()


def test_request_fixes_needs_reason(client, review):
    login(client, "cur", Role.CURATOR)
    post(client, "request-fixes", review, reason="  ")
    review.refresh_from_db()
    assert review.state == State.READY_FOR_REVIEW
    post(client, "request-fixes", review, reason="Add the producer")
    review.refresh_from_db()
    assert review.state == State.NEEDS_FIXES
    assert review.audit_events.last().details["reason"] == "Add the producer"


def test_administrator_read_only_but_can_retry(client, review, owner):
    login(client, "adm", Role.ADMINISTRATOR)
    assert client.get(reverse("curation:detail", args=[review.pk])).status_code == 200
    assert (
        "Approve this version"
        not in client.get(reverse("curation:detail", args=[review.pk])).content.decode()
    )
    assert post(client, "approve", review, fingerprint=review.fingerprint()).status_code == 403
    assert post(client, "request-fixes", review, reason="x").status_code == 403
    failed = Submission.objects.create(owner=owner, state=State.ARCHIVING, metadata={})
    services.record_failure(failed, SYSTEM, "boom")
    post(client, "retry", failed)
    failed.refresh_from_db()
    assert failed.last_error == ""
    assert failed.audit_events.filter(action="retry").exists()


def test_retry_without_failure_is_refused_gracefully(client, owner):
    s = Submission.objects.create(owner=owner, state=State.ARCHIVING, metadata={})
    login(client, "cur", Role.CURATOR)
    assert post(client, "retry", s).status_code == 302
    assert not s.audit_events.filter(action="retry").exists()


def test_actions_require_post(client, review):
    login(client, "cur", Role.CURATOR)
    assert client.get(reverse("curation:approve", args=[review.pk])).status_code == 405
