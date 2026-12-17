import pytest
from django.contrib.auth import get_user_model
from django.urls import reverse

from accounts.models import Profile
from integrations.hfx_tools import HfxResult
from submissions import datafiles
from submissions.audit import AuditEvent
from submissions.models import Submission
from submissions.states import State
from tests.factories import LegacyRole as Role
from tests.factories import give, privileges_for

HX = {"HTTP_HX_REQUEST": "true"}


class FakeAdapter:
    result = HfxResult(ok=True)

    def validate(self, metadata):
        return self.result


@pytest.fixture(autouse=True)
def fake_adapter(monkeypatch):
    """Never run HFX-tools from the wizard tests."""
    monkeypatch.setattr("submissions.validation.get_adapter", FakeAdapter)
    return FakeAdapter


@pytest.fixture(autouse=True)
def fake_hash(monkeypatch):
    """Never reach the network from the data step."""
    info = datafiles.DataInfo("f.csv", "a" * 64, "b" * 32, 3)
    monkeypatch.setattr("submissions.datafiles.hash_reference", lambda url: info)
    return info


@pytest.fixture
def user(db):
    u = get_user_model().objects.create_user("ada", password="x")  # noqa: S106
    Profile.objects.create(user=u, orcid="0000-0000-0000-0001")
    return u


@pytest.fixture
def client(client, user):
    client.force_login(user)
    return client


def url(s, slug):
    return reverse("wizard", args=[s.pk, slug])


DETAILS = {"title": "T", "description": "D"}
COHORT = {
    "species": "Homo sapiens",
    "population_name": "CAU",
    "country": "US",
    "cohort_size": "1000",
}
METHOD = {
    "loci": "A, B",
    "resolution": "g",
    "method": "EM",
    "parameters": "iterations=100",
    "database": "IPD-IMGT/HLA",
    "database_version": "3.57.0",
}
PRODUCER = {"name": "Ada", "organisation": "Org", "email": "ada@example.org"}
DATA = {"data_reference": "https://example.org/f.csv"}
LICENSE = {
    "license": "CC-BY-NC-ND-4.0",
    "metadata_license": "CC0-1.0",
    "access_condition": "open",
    "copyright_holder": "Org",
}
STEP_DATA = {
    "details": DETAILS,
    "cohort": COHORT,
    "method": METHOD,
    "producer": PRODUCER,
    "data": DATA,
    "license": LICENSE,
}


def fill(client, s):
    for slug, data in STEP_DATA.items():
        assert client.post(url(s, slug), data).status_code == 302, slug


def new(client):
    resp = client.post(reverse("wizard-start"))
    assert resp.status_code == 302
    return Submission.objects.get()


def test_login_required(db, client):
    client.logout()
    assert client.post(reverse("wizard-start")).status_code == 302
    assert Submission.objects.count() == 0


def test_start_creates_draft_at_first_step(client, user):
    s = new(client)
    assert s.owner == user and s.state == State.DRAFT
    assert client.get(url(s, "details")).status_code == 200


def test_start_writes_create_audit_event(client, user):
    s = new(client)
    event = AuditEvent.objects.get(submission=s)
    assert (event.action, event.actor_type, event.actor_id) == (
        "create",
        "researcher",
        str(user.pk),
    )
    assert event.to_state == State.DRAFT


@pytest.mark.parametrize("role", [Role.CURATOR, Role.ADMINISTRATOR])
def test_curators_and_administrators_start_their_own_submissions(client, user, role):
    give(user, *privileges_for(role))
    assert client.post(reverse("wizard-start")).status_code == 302
    s = Submission.objects.get()
    assert s.owner == user
    assert s.audit_events.get().actor_type == "researcher"


def test_start_refused_without_profile(client, user):
    Profile.objects.filter(user=user).delete()
    assert client.post(reverse("wizard-start")).status_code == 403
    assert Submission.objects.count() == 0


def test_steps_persist_and_resume(client):
    s = new(client)
    client.post(url(s, "details"), DETAILS)
    s.refresh_from_db()
    assert s.metadata == DETAILS
    # Resume lands on the first incomplete step, even in a fresh session.
    client.logout()
    client.force_login(s.owner)
    assert client.get(reverse("wizard-resume", args=[s.pk]))["Location"] == url(s, "cohort")


def test_cannot_skip_ahead(client):
    s = new(client)
    resp = client.get(url(s, "review"))
    assert resp.status_code == 302 and resp["Location"] == url(s, "details")


def test_invalid_input_rerenders_without_saving(client):
    s = new(client)
    resp = client.post(url(s, "details"), {"title": "", "description": "D"})
    assert resp.status_code == 422
    s.refresh_from_db()
    assert s.metadata == {}


def test_data_reference_rejects_non_http(client):
    s = new(client)
    fill(client, s)
    resp = client.post(url(s, "data"), {"data_reference": "ftp://example.org/f"})
    assert resp.status_code == 422


def test_license_must_be_configured(client):
    s = new(client)
    fill(client, s)
    resp = client.post(url(s, "license"), {**LICENSE, "license": "Proprietary"})
    assert resp.status_code == 422


def test_htmx_returns_fragment_and_hx_location(client):
    s = new(client)
    page = client.get(url(s, "details"))
    frag = client.get(url(s, "details"), **HX)
    assert b"<html" in page.content and b"<html" not in frag.content
    assert b'id="wizard"' in frag.content
    resp = client.post(url(s, "details"), DETAILS, **HX)
    assert resp["HX-Location"] == url(s, "cohort")


def test_submit_moves_to_validating_with_audit(client):
    s = new(client)
    fill(client, s)
    resp = client.post(url(s, "review"))
    assert resp["Location"] == reverse("wizard-done", args=[s.pk])
    s.refresh_from_db()
    assert s.state == State.READY_FOR_REVIEW
    assert AuditEvent.objects.filter(submission=s, to_state=State.VALIDATING).exists()
    assert AuditEvent.objects.filter(
        submission=s, to_state=State.READY_FOR_REVIEW, actor_type="system"
    ).exists()
    assert b"Validation passed" in client.get(resp["Location"]).content


def test_failed_validation_shows_issues_and_allows_fixing(client, fake_adapter, monkeypatch):
    monkeypatch.setattr(fake_adapter, "result", HfxResult(ok=False, errors=["schema: bad field"]))
    s = new(client)
    fill(client, s)
    resp = client.post(url(s, "review"))
    s.refresh_from_db()
    assert s.state == State.NEEDS_FIXES
    assert b"schema: bad field" in client.get(resp["Location"]).content
    client.post(url(s, "details"), {"title": "T2", "description": "D"})
    s.refresh_from_db()
    assert s.state == State.DRAFT


def test_adapter_failure_leaves_submission_validating(client, monkeypatch):
    from integrations.hfx_tools import AdapterError

    def boom(self, metadata):
        raise AdapterError("HFX-tools failed")

    monkeypatch.setattr(FakeAdapter, "validate", boom)
    s = new(client)
    fill(client, s)
    resp = client.post(url(s, "review"))
    s.refresh_from_db()
    assert s.state == State.VALIDATING and s.attempt_count == 1
    assert b"could not finish" in client.get(resp["Location"]).content


def test_not_editable_after_submit(client):
    s = new(client)
    fill(client, s)
    client.post(url(s, "review"))
    resp = client.post(url(s, "details"), {"title": "X", "description": "Y"})
    assert resp.status_code == 409
    s.refresh_from_db()
    assert s.metadata["title"] == "T"


def test_needs_fixes_edit_returns_to_draft(client):
    s = new(client)
    fill(client, s)
    Submission.objects.filter(pk=s.pk).update(state=State.NEEDS_FIXES, validation_issues=["bad"])
    assert b"bad" in client.get(url(s, "details")).content
    client.post(url(s, "details"), {"title": "T2", "description": "D"})
    s.refresh_from_db()
    assert s.state == State.DRAFT and s.metadata["title"] == "T2"


def test_other_users_submission_is_404(client, db):
    other = get_user_model().objects.create_user("bob", password="x")  # noqa: S106
    s = Submission.objects.create(owner=other)
    assert client.get(url(s, "details")).status_code == 404
    assert client.post(url(s, "details"), {"title": "a", "description": "b"}).status_code == 404
    assert client.get(reverse("wizard-resume", args=[s.pk])).status_code == 404


def test_unknown_step_404(client):
    s = new(client)
    assert client.get(url(s, "nope")).status_code == 404


def test_document_passed_to_validation_is_hfx_0_2_0(client, monkeypatch):
    seen = {}

    def capture(self, metadata):
        seen["doc"] = metadata
        return HfxResult(ok=True)

    monkeypatch.setattr(FakeAdapter, "validate", capture)
    s = new(client)
    fill(client, s)
    client.post(url(s, "review"))
    doc = seen["doc"]
    assert doc["version"] == "0.2.0" and "title" not in doc
    m = doc["metadata"]
    assert m["license"]["identifier"] == "CC-BY-NC-ND-4.0"
    assert m["metadataLicense"]["identifier"] == "CC0-1.0"
    assert m["accessRights"] == {"condition": "open"}
    assert m["attribution"] == {"copyrightHolder": "Org"}
    assert m["frequencyLocation"] == "https://example.org/f.csv"
    assert m["outputResolution"] == [
        {"locus": "A", "resolution": "g"},
        {"locus": "B", "resolution": "g"},
    ]
    assert m["hfeMethod"]["parameters"] == [{"parameter": "iterations", "value": "100"}]
    assert m["cohortDescription"]["cohortSize"] == 1000
    assert m["producer"]["email"] == "ada@example.org"


def test_steps_resume_from_saved_values(client):
    s = new(client)
    fill(client, s)
    for slug in STEP_DATA:
        initial = client.get(url(s, slug)).context["form"].initial
        assert initial, slug
    assert client.get(url(s, "method")).context["form"].initial["loci"] == "A, B"


@pytest.mark.parametrize(
    ("slug", "bad"),
    [
        ("cohort", {"country": "usa"}),
        ("cohort", {"cohort_size": "0"}),
        ("method", {"loci": "A, A"}),
        ("method", {"parameters": "novalue"}),
        ("method", {"database": "IPD-KIR", "resolution": "g"}),
        ("producer", {"email": "nope"}),
        ("license", {"access_condition": "secret"}),
    ],
)
def test_invalid_hfx_fields_rejected(client, slug, bad):
    s = new(client)
    fill(client, s)
    assert client.post(url(s, slug), {**STEP_DATA[slug], **bad}).status_code == 422


def test_all_policy_licenses_offered(client):
    s = new(client)
    fill(client, s)
    html = client.get(url(s, "license")).content.decode()
    for spdx in ("CC0-1.0", "CC-BY-4.0", "CC-BY-SA-4.0", "CC-BY-NC-4.0", "CC-BY-ND-4.0"):
        assert spdx in html
    assert "CC-BY-NC-ND-4.0" in html and "Not on the Open Definition list" in html


def test_data_step_records_hash_and_rejects_http(client, fake_hash):
    s = new(client)
    for slug in ("details", "cohort", "method", "producer"):
        client.post(url(s, slug), STEP_DATA[slug])
    bad = client.post(url(s, "data"), {"data_reference": "http://example.org/f.csv"})
    assert bad.status_code == 422
    assert client.post(url(s, "data"), DATA).status_code == 302
    s.refresh_from_db()
    assert s.data_hashes == [fake_hash.to_hash_entry()]


def test_data_step_shows_refusal(client, monkeypatch):
    def refuse(url):
        raise datafiles.DataFileError("too big")

    monkeypatch.setattr("submissions.datafiles.hash_reference", refuse)
    s = new(client)
    for slug in ("details", "cohort", "method", "producer"):
        client.post(url(s, slug), STEP_DATA[slug])
    resp = client.post(url(s, "data"), DATA)
    assert resp.status_code == 422 and b"too big" in resp.content
