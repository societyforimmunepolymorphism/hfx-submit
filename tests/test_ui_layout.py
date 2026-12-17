import base64

import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from accounts.models import Profile
from submissions.audit import AuditEvent
from submissions.models import Submission
from submissions.states import State
from tests.factories import LegacyRole as Role
from tests.factories import give, privileges_for

pytestmark = pytest.mark.django_db
TOKEN = "zen-secret-token-123"  # noqa: S105


def make_user(name, role=Role.RESEARCHER):
    u = get_user_model().objects.create_user(name)
    Profile.objects.create(user=u, orcid=f"0000-0000-0000-{u.pk:04d}", onboarded=True)
    give(u, *privileges_for(role))
    return u


def login(client, role=Role.RESEARCHER, name="u"):
    u = make_user(name, role)
    client.force_login(u)
    return u


def review_submission(owner):
    return Submission.objects.create(
        owner=owner, state=State.READY_FOR_REVIEW, metadata={"title": "Cohort X"}
    )


def test_layout_on_anonymous_login_page(client):
    body = client.get(reverse("login")).content.decode()
    assert "Society for Immune Polymorphism" in body
    assert "web/site.css" in body
    assert "LICENSING.md" in body
    assert "ORCID sandbox" in body
    assert reverse("my-submissions") not in body


@pytest.mark.parametrize("name", ["home", "my-submissions"])
def test_pages_render_with_layout(client, name):
    login(client)
    r = client.get(reverse(name))
    assert r.status_code == 200
    assert "site-header" in r.content.decode()


def test_nav_hides_curation_from_researchers(client):
    login(client)
    body = client.get(reverse("home")).content.decode()
    assert reverse("curation:queue") not in body
    for url in (reverse("my-submissions"), reverse("zenodo-connection")):
        assert url in body


@pytest.mark.parametrize("role", [Role.CURATOR, Role.ADMINISTRATOR])
def test_nav_shows_curation_to_staff(client, role):
    login(client, role)
    assert reverse("curation:queue") in client.get(reverse("home")).content.decode()


def test_my_submissions_lists_only_own(client):
    me = login(client)
    other = make_user("other")
    Submission.objects.create(owner=me, metadata={"title": "Mine"})
    Submission.objects.create(owner=other, metadata={"title": "Theirs"})
    body = client.get(reverse("my-submissions")).content.decode()
    assert "Mine" in body
    assert "Draft" in body
    assert "Theirs" not in body


def test_my_submissions_requires_login(client):
    assert client.get(reverse("my-submissions")).status_code == 302


def test_zenodo_page_renders(client):
    pytest.importorskip("cryptography")  # ADR 0008 dependency, not yet in pyproject
    login(client)
    r = client.get(reverse("zenodo-connection"))
    assert r.status_code == 200
    assert "site-header" in r.content.decode()


def test_zenodo_connect_and_disconnect_never_echo_token(client, caplog, settings):
    pytest.importorskip("cryptography")
    settings.CREDENTIAL_KEYS = "k1:" + base64.b64encode(b"k" * 32).decode()
    settings.ZENODO_TARGET = "sandbox"
    user = login(client)
    page = client.get(reverse("zenodo-connection")).content.decode()
    assert 'type="password"' in page
    r = client.post(reverse("zenodo-connection"), {"token": TOKEN}, follow=True)
    body = r.content.decode()
    assert TOKEN not in body
    assert "connected" in body
    from accounts.zenodo_models import ZenodoConnection

    conn = ZenodoConnection.objects.get(user=user)
    assert TOKEN.encode() not in bytes(conn.ciphertext)
    assert TOKEN not in caplog.text
    client.post(reverse("zenodo-connection"), {"action": "disconnect"})
    assert not ZenodoConnection.objects.filter(user=user).exists()


def test_zenodo_invalid_token_not_echoed(client):
    pytest.importorskip("cryptography")
    login(client)
    bad = "has space " * 3
    r = client.post(reverse("zenodo-connection"), {"token": bad})
    assert r.status_code == 422
    assert bad not in r.content.decode()


def test_reject_requires_reason_and_records_audit(client):
    owner = make_user("owner")
    s = review_submission(owner)
    login(client, Role.CURATOR, "cur")
    url = reverse("curation:reject", args=[s.pk])
    client.post(url, {"reason": "  "})
    s.refresh_from_db()
    assert s.state == State.READY_FOR_REVIEW
    client.post(url, {"reason": "Contains patient data"})
    s.refresh_from_db()
    assert s.state == State.REJECTED
    ev = AuditEvent.objects.filter(submission=s, to_state=State.REJECTED).get()
    assert ev.details["reason"] == "Contains patient data"


def test_reject_forbidden_for_researcher_and_admin(client):
    s = review_submission(make_user("owner"))
    url = reverse("curation:reject", args=[s.pk])
    login(client, Role.RESEARCHER, "r")
    assert client.post(url, {"reason": "x"}).status_code == 403
    login(client, Role.ADMINISTRATOR, "a")
    assert client.post(url, {"reason": "x"}).status_code == 403
    s.refresh_from_db()
    assert s.state == State.READY_FOR_REVIEW


def test_detail_shows_reject_button_to_curator(client):
    s = review_submission(make_user("owner"))
    login(client, Role.CURATOR, "cur")
    assert (
        "Reject submission" in client.get(reverse("curation:detail", args=[s.pk])).content.decode()
    )


@pytest.mark.parametrize("role", [Role.CURATOR, Role.ADMINISTRATOR])
def test_curators_and_administrators_can_also_submit(client, role):
    # Privileges are additive (issue #108): everyone with a profile is a researcher.
    login(client, role)
    for name in ("my-submissions", "home"):
        body = client.get(reverse(name), follow=True).content.decode()
        assert reverse("wizard-start") in body
    assert client.post(reverse("wizard-start")).status_code == 302


def test_new_submission_hidden_without_profile(client):
    client.force_login(get_user_model().objects.create_user("noprofile"))
    body = client.get(reverse("my-submissions")).content.decode()
    assert reverse("wizard-start") not in body


def test_new_submission_shown_for_researcher(client):
    login(client)
    body = client.get(reverse("my-submissions")).content.decode()
    assert body.count(reverse("wizard-start")) == 2


@pytest.mark.parametrize(
    ("target", "url"),
    [
        ("sandbox", "https://sandbox.zenodo.org/account/settings/applications/"),
        ("production", "https://zenodo.org/account/settings/applications/"),
    ],
)
def test_zenodo_page_links_token_page_for_target(client, settings, target, url):
    pytest.importorskip("cryptography")
    settings.ZENODO_TARGET = target
    login(client)
    body = client.get(reverse("zenodo-connection")).content.decode()
    assert f'href="{url}"' in body


def test_signout_does_not_wrap_in_css():
    from pathlib import Path

    css = (Path(__file__).resolve().parent.parent / "web/static/web/site.css").read_text()
    assert ".signin button { white-space: nowrap; }" in css
    assert ".bar nav { flex: 1 1 0; min-width: 0; }" in css
