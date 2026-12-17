"""REST resources and agent tokens (issues #39, #41): roles, scopes, state machine, idempotency."""

from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.utils import timezone
from rest_framework.test import APIClient

from accounts import tokens
from accounts.audit import AccountAuditEvent
from accounts.models import ApiToken, Profile
from submissions.audit import AuditEvent
from submissions.models import Submission
from submissions.states import Actor, ActorType, State
from tests.factories import CURATOR, give, privileges_for
from tests.factories import LegacyRole as Role

ALL = list(tokens.SCOPES)


def make_user(name, orcid, role=Role.RESEARCHER):
    u = get_user_model().objects.create_user(name, password="x")  # noqa: S106
    Profile.objects.create(user=u, orcid=orcid)
    give(u, *privileges_for(role))
    return u


@pytest.fixture
def ada(db):
    return make_user("ada", "0000-0000-0000-0001")


@pytest.fixture
def bob(db):
    return make_user("bob", "0000-0000-0000-0002")


@pytest.fixture
def curator(db):
    return make_user("cur", "0000-0000-0000-0003", Role.CURATOR)


def session(user):
    c = APIClient()
    c.force_login(user)
    return c


def agent(user, scopes=ALL, lifetime=timedelta(days=1)):
    token, secret = tokens.create_token(
        Actor(ActorType.RESEARCHER, str(user.pk), human_session=True),
        user,
        name="a",
        scopes=scopes,
        lifetime=lifetime,
    )
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION=f"Bearer {secret}")
    c.token = token
    return c


def draft(owner, **kw):
    kw.setdefault("metadata", {"title": "T", "description": "D"})
    kw.setdefault("data_reference", "https://example.org/f.csv")
    return Submission.objects.create(owner=owner, state=State.DRAFT, **kw)


# --- tokens ---------------------------------------------------------------------------------


def test_token_secret_shown_once_and_stored_hashed(ada):
    r = session(ada).post("/api/v1/tokens", {"name": "ci", "scopes": ALL}, format="json")
    assert r.status_code == 201
    secret = r.json()["secret"]
    t = ApiToken.objects.get()
    assert secret not in (t.token_hash, t.prefix) and t.token_hash == tokens.hash_secret(secret)
    assert "secret" not in session(ada).get("/api/v1/tokens").json()["results"][0]
    assert AccountAuditEvent.objects.filter(action="api_token_create", target=ada).exists()


def test_agent_cannot_manage_tokens(ada):
    c = agent(ada)
    assert c.post("/api/v1/tokens", {"name": "x", "scopes": ALL}, format="json").status_code == 403
    assert c.get("/api/v1/tokens").status_code == 403
    assert c.post(f"/api/v1/tokens/{c.token.pk}/revoke").status_code == 403


def test_token_validation(ada):
    c = session(ada)
    assert c.post("/api/v1/tokens", {"name": "x", "scopes": []}, format="json").status_code == 400
    bad = {"name": "x", "scopes": ["authorize"]}
    assert c.post("/api/v1/tokens", bad, format="json").status_code == 400
    over = {"name": "x", "scopes": ALL, "lifetime_days": 400}
    assert c.post("/api/v1/tokens", over, format="json").status_code == 400


def test_curator_creates_an_agent_token_for_their_own_research(curator):
    # Privileges are additive (issue #108): a curator is also a researcher.
    r = session(curator).post("/api/v1/tokens", {"name": "x", "scopes": ALL}, format="json")
    assert r.status_code == 201


def test_revoked_token_stops_working(ada):
    c = agent(ada)
    assert c.get("/api/v1/submissions").status_code == 200
    assert session(ada).post(f"/api/v1/tokens/{c.token.pk}/revoke").status_code == 200
    assert c.get("/api/v1/submissions").status_code == 403  # authentication_failed
    assert AccountAuditEvent.objects.filter(action="api_token_revoke").exists()


def test_cannot_revoke_someone_elses_token(ada, bob):
    c = agent(ada)
    assert session(bob).post(f"/api/v1/tokens/{c.token.pk}/revoke").status_code == 404


def test_expired_token_rejected(ada):
    c = agent(ada)
    ApiToken.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
    r = c.get("/api/v1/submissions")
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "authentication_failed"


def test_token_keeps_working_as_researcher_when_owner_becomes_curator(ada, bob):
    # Privileges are additive (issue #108): the token still acts for ada as a researcher, and it
    # gains none of her curator authority.
    c = agent(ada)
    give(ada, CURATOR)
    assert c.get("/api/v1/submissions").status_code == 200
    theirs = Submission.objects.create(owner=bob, metadata={"title": "B"})
    assert c.get(f"/api/v1/submissions/{theirs.pk}").status_code == 404


def test_token_of_owner_without_profile_rejected(ada):
    c = agent(ada)
    Profile.objects.filter(user=ada).delete()
    assert c.get("/api/v1/submissions").status_code == 403


def test_garbage_bearer_rejected(db):
    c = APIClient()
    c.credentials(HTTP_AUTHORIZATION="Bearer nope")
    assert c.get("/api/v1/submissions").status_code == 403


# --- scopes ---------------------------------------------------------------------------------


def test_read_scope_cannot_write(ada):
    c = agent(ada, [tokens.SCOPE_SUBMISSIONS_READ])
    s = draft(ada)
    assert c.get(f"/api/v1/submissions/{s.pk}").status_code == 200
    assert c.post("/api/v1/submissions", {}, format="json").status_code == 403
    assert (
        c.patch(f"/api/v1/submissions/{s.pk}", {"license": "x"}, format="json").status_code == 403
    )
    assert c.post(f"/api/v1/submissions/{s.pk}/submit").status_code == 403


def test_audit_requires_audit_scope(ada):
    s = draft(ada)
    no_audit = agent(ada, [tokens.SCOPE_SUBMISSIONS_READ, tokens.SCOPE_SUBMISSIONS_WRITE])
    assert no_audit.get(f"/api/v1/submissions/{s.pk}/events").status_code == 403
    only_audit = agent(ada, [tokens.SCOPE_AUDIT_READ])
    assert only_audit.get(f"/api/v1/submissions/{s.pk}/events").status_code == 200
    assert only_audit.get(f"/api/v1/submissions/{s.pk}").status_code == 403


def test_no_scope_or_endpoint_can_authorize_or_approve(ada, curator):
    assert not {"authorize", "approve"} & {s.split(":")[0] for s in tokens.SCOPES}
    s = draft(ada)
    s.state = State.READY_FOR_REVIEW
    s.save()
    c = agent(ada)
    for path in ("authorize", "authorization", "approve"):
        assert c.post(f"/api/v1/submissions/{s.pk}/{path}", {}, format="json").status_code == 404
    s.refresh_from_db()
    assert not s.authorized_by_id and not s.approved_by_id


# --- submissions ----------------------------------------------------------------------------


def test_create_draft_by_agent_is_audited_as_agent(ada):
    c = agent(ada)
    r = c.post("/api/v1/submissions", {"metadata": {"title": "T"}}, format="json")
    assert r.status_code == 201
    body = r.json()
    assert body["state"] == "draft" and body["next_actions"] == ["update", "submit", "withdraw"]
    s = Submission.objects.get(pk=body["id"])
    assert s.owner == ada
    ev = AuditEvent.objects.get(submission=s)
    assert (ev.actor_type, ev.actor_id) == ("agent", f"token:{c.token.pk}")


def test_researcher_session_can_create(ada):
    assert session(ada).post("/api/v1/submissions", {}, format="json").status_code == 201


def test_curator_uses_the_api_as_a_researcher_for_their_own_work_only(curator, ada):
    # The API acts in the researcher capacity (issue #108). Curation happens on the curation
    # pages, so a curator's API session neither lists nor changes other researchers' work.
    s = draft(ada)
    c = session(curator)
    assert c.post("/api/v1/submissions", {}, format="json").status_code == 201
    mine = [x["id"] for x in c.get("/api/v1/submissions").json()["results"]]
    assert s.pk not in mine and len(mine) == 1
    assert c.get(f"/api/v1/submissions/{s.pk}").status_code == 404
    assert c.get(f"/api/v1/submissions/{s.pk}/events").status_code == 404
    assert (
        c.patch(f"/api/v1/submissions/{s.pk}", {"license": "x"}, format="json").status_code == 404
    )
    assert c.post(f"/api/v1/submissions/{s.pk}/submit").status_code == 404


def test_list_is_own_only_and_filters_state(ada, bob):
    mine, other = draft(ada), draft(bob)
    c = agent(ada)
    ids = [x["id"] for x in c.get("/api/v1/submissions").json()["results"]]
    assert ids == [mine.pk]
    assert c.get("/api/v1/submissions?state=validating").json()["results"] == []
    assert c.get("/api/v1/submissions?state=bogus").status_code == 400
    assert c.get(f"/api/v1/submissions/{other.pk}").status_code == 404
    assert c.get(f"/api/v1/submissions/{other.pk}/events").status_code == 404
    assert (
        c.patch(f"/api/v1/submissions/{other.pk}", {"license": "x"}, format="json").status_code
        == 404
    )


def test_patch_updates_through_service_and_audits(ada):
    s = draft(ada)
    c = agent(ada)
    r = c.patch(f"/api/v1/submissions/{s.pk}", {"metadata": {"title": "New"}}, format="json")
    assert r.status_code == 200 and r.json()["metadata"] == {"title": "New"}
    assert AuditEvent.objects.filter(submission=s, action="edit").exists()
    assert c.patch(f"/api/v1/submissions/{s.pk}", {}, format="json").status_code == 400
    assert (
        c.patch(f"/api/v1/submissions/{s.pk}", {"state": "authorized"}, format="json").status_code
        == 400
    )
    s.refresh_from_db()
    assert s.state == State.DRAFT


def test_patch_in_system_state_conflicts(ada):
    s = draft(ada)
    Submission.objects.filter(pk=s.pk).update(state=State.VALIDATING)
    r = agent(ada).patch(f"/api/v1/submissions/{s.pk}", {"license": "x"}, format="json")
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_transition"


@pytest.mark.parametrize(
    "state", [State.READY_FOR_REVIEW, State.AUTHORIZED, State.PUBLISHING, State.PUBLISHED]
)
def test_patch_outside_draft_and_needs_fixes_conflicts_and_changes_nothing(ada, state):
    s = draft(ada)
    Submission.objects.filter(pk=s.pk).update(state=state)
    r = agent(ada).patch(f"/api/v1/submissions/{s.pk}", {"license": "x"}, format="json")
    assert r.status_code == 409 and r.json()["error"]["code"] == "invalid_transition"
    s.refresh_from_db()
    assert s.state == state and s.license != "x"
    assert not AuditEvent.objects.filter(submission=s, action="edit").exists()


def test_patch_is_allowed_in_needs_fixes(ada):
    s = draft(ada)
    Submission.objects.filter(pk=s.pk).update(state=State.NEEDS_FIXES)
    r = agent(ada).patch(f"/api/v1/submissions/{s.pk}", {"license": "CC0-1.0"}, format="json")
    assert r.status_code == 200


def test_submit_runs_validation(ada, monkeypatch):
    calls = []
    monkeypatch.setattr("api.views.jobs.enqueue", lambda *a, **k: calls.append(a))
    s = draft(ada)
    r = agent(ada).post(f"/api/v1/submissions/{s.pk}/submit")
    assert r.status_code == 202 and r.json()["state"] == "validating"
    assert calls == [("validate", s.pk)]
    assert AuditEvent.objects.filter(submission=s, action="transition").count() == 1
    again = agent(ada).post(f"/api/v1/submissions/{s.pk}/submit")
    assert again.status_code == 409  # already validating


def test_submit_from_needs_fixes_goes_via_draft(ada, monkeypatch):
    monkeypatch.setattr("api.views.jobs.enqueue", lambda *a, **k: None)
    s = draft(ada)
    Submission.objects.filter(pk=s.pk).update(state=State.NEEDS_FIXES)
    r = session(ada).post(f"/api/v1/submissions/{s.pk}/submit")
    assert r.status_code == 202 and r.json()["state"] == "validating"


def test_submit_guard_failure_is_422(ada):
    s = draft(ada, metadata={})
    r = agent(ada).post(f"/api/v1/submissions/{s.pk}/submit")
    assert r.status_code == 422 and r.json()["error"]["code"] == "guard_failed"


def test_validation_and_events(ada):
    s = draft(ada)
    c = agent(ada)
    assert c.get(f"/api/v1/submissions/{s.pk}/validation").json()["passed"] is None
    Submission.objects.filter(pk=s.pk).update(
        state=State.NEEDS_FIXES, validation_issues=["bad field"]
    )
    v = c.get(f"/api/v1/submissions/{s.pk}/validation").json()
    assert v["passed"] is False and v["issues"] == ["bad field"]
    Submission.objects.filter(pk=s.pk).update(
        state=State.READY_FOR_REVIEW,
        step_progress={"validation": {"ok": True, "errors": [], "warnings": ["w"]}},
    )
    v = c.get(f"/api/v1/submissions/{s.pk}/validation").json()
    assert v["passed"] is True and v["warnings"] == ["w"]
    c.post("/api/v1/submissions", {}, format="json")
    events = c.get(f"/api/v1/submissions/{s.pk}/events")
    assert events.status_code == 200 and events.json()["results"] == []


# --- idempotency ----------------------------------------------------------------------------


def test_idempotency_key_replays_create(ada):
    c = agent(ada)
    body = {"metadata": {"title": "T"}}
    first = c.post("/api/v1/submissions", body, format="json", headers={"Idempotency-Key": "k1"})
    second = c.post("/api/v1/submissions", body, format="json", headers={"Idempotency-Key": "k1"})
    assert first.status_code == second.status_code == 201
    assert first.json() == second.json() and second["Idempotent-Replayed"] == "true"
    assert Submission.objects.count() == 1


def test_idempotency_key_with_different_body_is_422(ada):
    c = agent(ada)
    c.post("/api/v1/submissions", {}, format="json", headers={"Idempotency-Key": "k"})
    r = c.post(
        "/api/v1/submissions", {"license": "x"}, format="json", headers={"Idempotency-Key": "k"}
    )
    assert r.status_code == 422 and r.json()["error"]["code"] == "idempotency_key_reused"


def test_idempotency_keys_are_per_user(ada, bob):
    for u in (ada, bob):
        r = agent(u).post(
            "/api/v1/submissions", {}, format="json", headers={"Idempotency-Key": "k"}
        )
        assert r.status_code == 201
    assert Submission.objects.count() == 2


def test_failed_call_is_not_stored(ada):
    c = agent(ada)
    bad = {"data_reference": "not a url"}
    r = c.post("/api/v1/submissions", bad, format="json", headers={"Idempotency-Key": "k"})
    assert r.status_code == 400
    ok = c.post("/api/v1/submissions", {}, format="json", headers={"Idempotency-Key": "k"})
    assert ok.status_code == 201  # the failed attempt did not claim the key
    assert Submission.objects.count() == 1


def test_bad_idempotency_key_is_400(ada):
    r = agent(ada).post(
        "/api/v1/submissions", {}, format="json", headers={"Idempotency-Key": "a b"}
    )
    assert r.status_code == 400
