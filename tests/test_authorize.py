import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from accounts.models import Profile
from submissions import services
from submissions.audit import AuditEvent
from submissions.models import Submission
from submissions.states import Actor, ActorType, State
from tests.factories import curator_of

CONFIRM = {"confirm_authority": "on", "confirm_metadata": "on", "confirm_publication": "on"}


@pytest.fixture
def user(db):
    u = get_user_model().objects.create_user("ada", password="x")  # noqa: S106
    Profile.objects.create(user=u, orcid="0000-0000-0000-0001")
    return u


@pytest.fixture
def client(client, user):
    client.force_login(user)
    return client


@pytest.fixture
def sub(user):
    return Submission.objects.create(
        owner=user,
        state=State.READY_FOR_REVIEW,
        metadata={"title": "Visible Title", "description": "D"},
        data_reference="https://example.org/f.csv",
        data_hashes=[{"name": "f.csv", "sha256": "a" * 64, "md5": "b" * 32}],
        license="CC-BY-4.0",
    )


def url(s):
    return reverse("authorize", args=[s.pk])


def post(client, s, **over):
    data = {"fingerprint": s.fingerprint(), **CONFIRM, **over}
    data = {k: v for k, v in data.items() if v is not None}
    return client.post(url(s), data)


def test_page_shows_fingerprinted_content(client, sub):
    r = client.get(url(sub))
    body = r.content.decode()
    assert r.status_code == 200
    for text in ("Visible Title", "CC-BY-4.0", "f.csv", "a" * 64, sub.fingerprint()):
        assert text in body


def test_login_required(client, sub):
    client.logout()
    assert client.get(url(sub)).status_code == 302


def test_other_users_submission_is_404(client, sub):
    other = get_user_model().objects.create_user("bob", password="x")  # noqa: S106
    client.force_login(other)
    assert client.get(url(sub)).status_code == 404
    assert post(client, sub).status_code == 404


def test_authorize_records_event_and_stays_ready(client, sub, user):
    r = post(client, sub)
    assert r.status_code == 302
    sub.refresh_from_db()
    assert sub.state == State.READY_FOR_REVIEW
    assert sub.authorized_by == user
    assert sub.authorized_fingerprint == sub.fingerprint()
    ev = AuditEvent.objects.get(submission=sub, action="authorize")
    assert ev.actor_type == ActorType.RESEARCHER
    assert ev.details["license"] == "CC-BY-4.0"
    assert ev.details["consents"]["licensing_authority"] is True
    assert ev.fingerprint == sub.fingerprint()


@pytest.mark.parametrize("missing", list(CONFIRM))
def test_each_confirmation_required(client, sub, missing):
    r = post(client, sub, **{missing: None})
    assert r.status_code == 422
    sub.refresh_from_db()
    assert not sub.authorized_by_id


def test_stale_fingerprint_refused(client, sub):
    r = post(client, sub, fingerprint="0" * 64)
    assert r.status_code == 409
    sub.refresh_from_db()
    assert not sub.authorized_by_id


def test_no_license_blocks(client, sub):
    sub.license = ""
    sub.save()
    assert post(client, sub).status_code == 409
    sub.refresh_from_db()
    assert not sub.authorized_by_id


def test_wrong_state_refused(client, sub):
    sub.state = State.DRAFT
    sub.save()
    assert post(client, sub).status_code == 409


def test_curator_approval_first_then_authorize_completes(client, sub):
    curator = get_user_model().objects.create_user("cur", password="x")  # noqa: S106
    services.approve(sub, curator_of(curator))
    assert post(client, sub).status_code == 302
    sub.refresh_from_db()
    assert sub.state == State.AUTHORIZED


def test_agent_cannot_authorize(sub):
    agent = Actor(ActorType.AGENT, "7", on_behalf_of=str(sub.owner_id))
    with pytest.raises(services.NotPermitted):
        services.authorize(sub, agent, license=sub.license, consents={"x": True})
