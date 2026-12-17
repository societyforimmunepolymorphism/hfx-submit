"""Zenodo OAuth (issue #23).

No test reaches Zenodo or needs a real credential. The OAuth server is a fake `opener` for the
real client, or a fake client for the views. Every id, secret and token here is made up.
"""

import base64
import io
import json
import urllib.error
import urllib.parse
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from accounts import credentials
from accounts import zenodo as connections
from accounts.audit import AccountAuditEvent
from accounts.models import Profile, ZenodoConnection
from integrations import zenodo_oauth
from integrations.zenodo_oauth import OAuthTokens, ZenodoOAuthClient, ZenodoOAuthError
from submissions import archival, services
from submissions.models import Submission
from submissions.states import Actor, ActorType, State
from tests.factories import LegacyRole as Role
from tests.factories import give, privileges_for
from tests.test_zenodo_archival import FakeZenodo, fake_fetch, make_authorized

pytestmark = pytest.mark.django_db

KEY1 = base64.b64encode(b"1" * 32).decode()
CLIENT_ID = "sbx-client-id-0001"
CLIENT_SECRET = "sbx-CLIENT-SECRET-value"  # noqa: S105
PROD_ID = "prod-client-id-0002"
PROD_SECRET = "prod-CLIENT-SECRET-value"  # noqa: S105
REDIRECT = "https://submit.example.org/auth/zenodo/callback/"
ACCESS = "ACCESS-token-aaaaaaaaaaaa"
REFRESH = "REFRESH-token-bbbbbbbbbbbb"
ACCESS2 = "ACCESS-token-new-cccccccc"
REFRESH2 = "REFRESH-token-new-dddddd"
CODE = "auth-code-eeeeeeeeeeee"
ALL_SECRETS = (ACCESS, REFRESH, ACCESS2, REFRESH2, CODE, CLIENT_SECRET, PROD_SECRET)
SCOPE = "deposit:write deposit:actions"


@pytest.fixture(autouse=True)
def cfg(settings):
    settings.CREDENTIAL_KEYS = f"k1:{KEY1}"
    settings.ZENODO_TARGET = "sandbox"
    settings.ZENODO_OAUTH = {
        "sandbox": {"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET},
        "production": {"client_id": PROD_ID, "client_secret": PROD_SECRET},
    }
    settings.ZENODO_OAUTH_REDIRECT_URI = REDIRECT


def valid_orcid(n: int) -> str:
    """A well-formed ORCID iD with a correct checksum (ISO 7064 mod 11-2) for any number."""
    base = f"{n:015d}"
    total = 0
    for ch in base:
        total = (total + int(ch)) * 2
    check = (12 - total % 11) % 11
    digits = base + ("X" if check == 10 else str(check))
    return "-".join(digits[i : i + 4] for i in range(0, 16, 4))


def make_user(name, role=Role.RESEARCHER, orcid=None):
    user = get_user_model().objects.create_user(name)
    # Primary keys differ between SQLite and PostgreSQL, and archival validates the iD.
    Profile.objects.create(user=user, orcid=orcid or valid_orcid(user.pk), onboarded=True)
    give(user, *privileges_for(role))
    return user


def human(user):
    return Actor(ActorType.RESEARCHER, str(user.pk), human_session=True)


SYSTEM = archival.SYSTEM


def tokens(access=ACCESS, refresh=REFRESH, expires_in=3600, scope=SCOPE):
    return OAuthTokens(access, refresh, expires_in, tuple(scope.split()))


@pytest.fixture
def owner():
    return make_user("owner")


# --- the real client against a fake Zenodo OAuth server ---
# ruff: noqa: S106  (made-up token strings passed as keyword arguments)


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class FakeServer:
    """An `opener` that records requests and answers with canned bodies or errors."""

    def __init__(self, body=None, *, status=None, error_body=None, exc=None):
        self.body, self.status, self.error_body, self.exc = body, status, error_body, exc
        self.requests = []

    def __call__(self, req, timeout=None):
        self.requests.append(
            (req.get_method(), req.full_url, urllib.parse.parse_qs(req.data.decode()))
        )
        if self.exc:
            raise self.exc
        if self.status:
            payload = json.dumps(self.error_body or {}).encode()
            raise urllib.error.HTTPError(req.full_url, self.status, "x", {}, io.BytesIO(payload))
        return Resp(json.dumps(self.body).encode())


def good_body(**kw):
    return {
        "access_token": ACCESS,
        "token_type": "Bearer",
        "expires_in": 3600,
        "refresh_token": REFRESH,
        "scope": SCOPE,
        **kw,
    }


def client_for(target="sandbox", **kw):
    return ZenodoOAuthClient(target, opener=FakeServer(**kw))


@pytest.mark.parametrize(
    ("target", "host", "cid"),
    [
        ("sandbox", "https://sandbox.zenodo.org", CLIENT_ID),
        ("production", "https://zenodo.org", PROD_ID),
    ],
)
def test_authorize_url_uses_the_target_server_application_and_minimum_scopes(target, host, cid):
    url = ZenodoOAuthClient(target).authorize_url("STATE123")
    parsed = urllib.parse.urlsplit(url)
    assert f"{parsed.scheme}://{parsed.netloc}" == host and parsed.path == "/oauth/authorize"
    q = urllib.parse.parse_qs(parsed.query)
    assert q == {
        "client_id": [cid],
        "response_type": ["code"],
        "scope": ["deposit:write deposit:actions"],
        "redirect_uri": [REDIRECT],
        "state": ["STATE123"],
    }
    assert CLIENT_SECRET not in url and PROD_SECRET not in url


def test_unconfigured_target_is_refused(settings):
    settings.ZENODO_OAUTH = {"sandbox": {"client_id": "", "client_secret": ""}}
    client = ZenodoOAuthClient("sandbox")
    assert not client.configured
    with pytest.raises(ZenodoOAuthError):
        client.authorize_url("s")
    with pytest.raises(ZenodoOAuthError):
        client.exchange_code("c")
    with pytest.raises(ZenodoOAuthError):
        ZenodoOAuthClient("nowhere")


def test_code_exchange_posts_to_the_token_endpoint_with_the_fixed_redirect_uri():
    client = client_for(body=good_body())
    got = client.exchange_code(CODE)
    ((method, url, form),) = client._opener.requests
    assert (method, url) == ("POST", "https://sandbox.zenodo.org/oauth/token")
    assert form == {
        "grant_type": ["authorization_code"],
        "code": [CODE],
        "redirect_uri": [REDIRECT],
        "client_id": [CLIENT_ID],
        "client_secret": [CLIENT_SECRET],
    }
    assert (got.access_token, got.refresh_token, got.expires_in) == (ACCESS, REFRESH, 3600)
    assert got.scope == ("deposit:write", "deposit:actions")
    assert ACCESS not in repr(got) and REFRESH not in repr(got)


def test_refresh_keeps_the_old_refresh_token_when_zenodo_does_not_rotate_it():
    client = client_for(body=good_body(access_token=ACCESS2, refresh_token=None))
    got = client.refresh(REFRESH)
    ((_, _, form),) = client._opener.requests
    assert form["grant_type"] == ["refresh_token"] and form["refresh_token"] == [REFRESH]
    assert (got.access_token, got.refresh_token) == (ACCESS2, REFRESH)


@pytest.mark.parametrize(
    "body",
    [
        [],
        good_body(access_token=""),
        good_body(access_token="has space"),
        good_body(access_token="x" * 501),
        good_body(token_type="mac"),
        good_body(expires_in=0),
        good_body(expires_in="3600"),
        good_body(expires_in=True),
        good_body(refresh_token="two words"),
    ],
)
def test_malformed_token_responses_are_refused(body):
    with pytest.raises(ZenodoOAuthError) as err:
        client_for(body=body).exchange_code(CODE)
    assert not err.value.rejected


@pytest.mark.parametrize("scope", ["deposit:write", "user:email", "deposit:actions"])
def test_a_grant_missing_a_needed_scope_is_refused_at_exchange(scope):
    with pytest.raises(ZenodoOAuthError) as err:
        client_for(body=good_body(scope=scope)).exchange_code(CODE)
    assert err.value.rejected


def test_status_codes_separate_a_dead_grant_from_an_outage():
    cases = [
        (400, {"error": "invalid_grant"}, True, "invalid_grant"),
        (401, {"error": "invalid_client"}, True, "invalid_client"),
        (404, {}, False, ""),
        (500, {"error": "server_error"}, False, "server_error"),
        (400, {"error": "Not A Code!"}, True, ""),
    ]
    for status, body, rejected, code in cases:
        with pytest.raises(ZenodoOAuthError) as err:
            client_for(status=status, error_body=body).refresh(REFRESH)
        assert (err.value.rejected, err.value.code) == (rejected, code)
    for exc in (urllib.error.URLError("down"), TimeoutError(), ValueError("junk")):
        with pytest.raises(ZenodoOAuthError) as err:
            client_for(exc=exc).exchange_code(CODE)
        assert not err.value.rejected


def test_errors_never_contain_the_code_tokens_or_client_secret():
    for status in (400, 404, 500):
        with pytest.raises(ZenodoOAuthError) as err:
            client_for(status=status, error_body={"error": "invalid_grant", "x": CODE}).refresh(
                REFRESH
            )
        text = f"{err.value} {err.value!r} {err.value.code}"
        assert not any(s in text for s in ALL_SECRETS)


# --- storage, refresh and account isolation ---


def stored(user):
    return ZenodoConnection.objects.get(user=user)


def test_oauth_tokens_are_stored_encrypted_and_audited_without_secrets(owner):
    conn = connections.connect_oauth(owner, human(owner), tokens())
    assert (conn.method, conn.target, conn.valid) == ("oauth", "sandbox", True)
    assert ACCESS.encode() not in bytes(conn.ciphertext)
    assert REFRESH.encode() not in bytes(conn.refresh_ciphertext)
    assert conn.scope == SCOPE and conn.expires_at > timezone.now() + timedelta(minutes=50)
    event = AccountAuditEvent.objects.get(action="credential_connected")
    assert event.details["method"] == "oauth" and event.details["refreshable"] is True
    assert not any(s in str(list(AccountAuditEvent.objects.values())) for s in ALL_SECRETS)
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS


def test_only_the_account_holder_connects_oauth(owner):
    other = make_user("other")
    with pytest.raises(PermissionError):
        connections.connect_oauth(owner, human(other), tokens())
    agent = Actor(ActorType.AGENT, "bot", on_behalf_of=str(owner.pk))
    with pytest.raises(PermissionError):
        connections.connect_oauth(owner, agent, tokens())
    assert not ZenodoConnection.objects.exists()


class FakeOAuth:
    """Stands in for the real client where a test is about the app, not the protocol."""

    configured = True

    def __init__(self, *, exchanged=None, refreshed=None, error=None):
        self.exchanged, self.refreshed, self.error = exchanged or tokens(), refreshed, error
        self.codes, self.refreshes = [], []

    def authorize_url(self, state):
        return f"https://sandbox.zenodo.org/oauth/authorize?state={state}"

    def exchange_code(self, code):
        self.codes.append(code)
        if self.error:
            raise self.error
        return self.exchanged

    def refresh(self, refresh_token):
        self.refreshes.append(refresh_token)
        if self.error:
            raise self.error
        return self.refreshed or tokens(ACCESS2, REFRESH2)


@pytest.fixture
def fake_oauth(monkeypatch):
    fake = FakeOAuth()
    monkeypatch.setattr(connections, "oauth_client", lambda: fake)
    return fake


def expire(user):
    ZenodoConnection.objects.filter(user=user).update(
        expires_at=timezone.now() - timedelta(minutes=5)
    )


def test_a_live_access_token_is_used_without_calling_zenodo(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens())
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS
    assert fake_oauth.refreshes == []


def test_an_expired_access_token_is_refreshed_and_the_new_pair_is_stored(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens())
    expire(owner)
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS2
    assert fake_oauth.refreshes == [REFRESH]
    conn = stored(owner)
    assert conn.valid and conn.expires_at > timezone.now() and conn.refreshed_at
    # The rotated refresh token is the one kept, so the next refresh uses it.
    expire(owner)
    connections.token_for_archival(owner, SYSTEM)
    assert fake_oauth.refreshes == [REFRESH, REFRESH2]
    event = AccountAuditEvent.objects.filter(action="credential_refreshed").first()
    assert event.details["rotated"] is True
    assert not any(s in str(list(AccountAuditEvent.objects.values())) for s in ALL_SECRETS)


def test_a_token_that_expires_within_the_skew_is_refreshed_early(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens())
    ZenodoConnection.objects.update(expires_at=timezone.now() + timedelta(seconds=30))
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS2


def test_a_refused_refresh_marks_the_connection_invalid_and_stops(owner, monkeypatch):
    fake = FakeOAuth(error=ZenodoOAuthError("Zenodo refused", code="invalid_grant", rejected=True))
    monkeypatch.setattr(connections, "oauth_client", lambda: fake)
    connections.connect_oauth(owner, human(owner), tokens())
    expire(owner)
    with pytest.raises(connections.NotConnected, match="connect to Zenodo again"):
        connections.token_for_archival(owner, SYSTEM)
    assert stored(owner).valid is False
    assert AccountAuditEvent.objects.filter(details__reason="refresh_rejected").exists()
    with pytest.raises(connections.NotConnected):
        connections.token_for_archival(owner, SYSTEM)
    assert len(fake.refreshes) == 1  # not retried once it is dead


def test_an_outage_during_refresh_keeps_the_connection_so_a_retry_can_work(owner, monkeypatch):
    fake = FakeOAuth(error=ZenodoOAuthError("down"))
    monkeypatch.setattr(connections, "oauth_client", lambda: fake)
    connections.connect_oauth(owner, human(owner), tokens())
    expire(owner)
    with pytest.raises(connections.NotConnected, match="try again"):
        connections.token_for_archival(owner, SYSTEM)
    assert stored(owner).valid is True
    monkeypatch.setattr(connections, "oauth_client", lambda: FakeOAuth())
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS2


def test_an_expired_token_without_a_refresh_token_needs_a_new_connection(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens(refresh=None))
    assert stored(owner).refresh_ciphertext is None
    expire(owner)
    with pytest.raises(connections.NotConnected, match="expired"):
        connections.token_for_archival(owner, SYSTEM)
    assert stored(owner).valid is False and fake_oauth.refreshes == []


def test_a_token_without_an_expiry_is_used_as_is(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens(expires_in=None))
    assert stored(owner).expires_at is None
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS
    assert fake_oauth.refreshes == []


def test_accounts_are_isolated(owner, fake_oauth):
    other = make_user("other")
    connections.connect_oauth(owner, human(owner), tokens())
    # The other researcher has no connection and cannot use the owner's.
    with pytest.raises(connections.NotConnected):
        connections.token_for_archival(other, SYSTEM)
    assert connections.status(other) == {"connected": False}
    # Even copying the owner's ciphertext into the other's row does not decrypt.
    src = stored(owner)
    ZenodoConnection.objects.create(
        user=other,
        target="sandbox",
        method="oauth",
        ciphertext=src.ciphertext,
        key_id=src.key_id,
        refresh_ciphertext=src.refresh_ciphertext,
        refresh_key_id=src.refresh_key_id,
        expires_at=src.expires_at,
    )
    with pytest.raises(credentials.CredentialError):
        connections.token_for_archival(other, SYSTEM)
    expire(other)
    with pytest.raises(credentials.CredentialError):
        connections.token_for_archival(other, SYSTEM)
    assert fake_oauth.refreshes == []


def test_the_access_and_refresh_ciphertexts_are_not_interchangeable(owner):
    conn = connections.connect_oauth(owner, human(owner), tokens())
    with pytest.raises(credentials.CredentialError):
        credentials.decrypt(
            conn.refresh_ciphertext, conn.refresh_key_id, owner_id=owner.pk, provider="zenodo"
        )
    with pytest.raises(credentials.CredentialError):
        credentials.decrypt(
            conn.ciphertext, conn.key_id, owner_id=owner.pk, provider="zenodo-refresh"
        )


def test_a_connection_for_another_target_is_not_used(owner, settings, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens())
    settings.ZENODO_TARGET = "production"
    with pytest.raises(connections.NotConnected, match="sandbox"):
        connections.token_for_archival(owner, SYSTEM)


def test_pasting_a_token_replaces_an_oauth_connection_completely(owner):
    connections.connect_oauth(owner, human(owner), tokens())
    connections.connect(owner, human(owner), "pasted-token-0123456789")
    conn = stored(owner)
    assert conn.method == "token" and conn.refresh_ciphertext is None and conn.expires_at is None
    assert connections.token_for_archival(owner, SYSTEM).reveal() == "pasted-token-0123456789"


def test_oauth_replaces_a_pasted_token(owner):
    connections.connect(owner, human(owner), "pasted-token-0123456789")
    connections.connect_oauth(owner, human(owner), tokens())
    assert stored(owner).method == "oauth"
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS


def test_disconnect_deletes_everything_and_never_calls_zenodo(owner, monkeypatch):
    connections.connect_oauth(owner, human(owner), tokens())

    def boom():
        raise AssertionError("disconnect must not contact Zenodo (it has no revoke endpoint)")

    monkeypatch.setattr(connections, "oauth_client", boom)
    assert connections.disconnect(owner, human(owner)) is True
    assert not ZenodoConnection.objects.filter(user=owner).exists()
    assert AccountAuditEvent.objects.get(action="credential_deleted").details["method"] == "oauth"


def test_the_orcid_helper_matches_the_apps_checksum():
    from integrations.orcid import is_valid_orcid

    assert all(is_valid_orcid(valid_orcid(n)) for n in range(1, 400))


def test_status_never_contains_a_credential(owner):
    connections.connect_oauth(owner, human(owner), tokens())
    info = connections.status(owner)
    assert info["oauth"] is True and info["scope"] == SCOPE
    assert not any(s in str(info) for s in ALL_SECRETS)


# --- the archival step with an OAuth connection ---


def test_archival_refreshes_an_expired_token_and_uses_the_new_one(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens())
    expire(owner)
    sub, fake = make_authorized(owner), FakeZenodo()
    sub = archival.archive(sub, fetch=fake_fetch, opener=fake)
    assert sub.state == State.ARCHIVED, sub.last_error
    assert fake.seen_tokens == {f"Bearer {ACCESS2}"}
    assert fake_oauth.refreshes == [REFRESH]
    dump = str(list(Submission.objects.values())) + str(list(AccountAuditEvent.objects.values()))
    assert not any(s in dump for s in ALL_SECRETS)


def test_a_dead_oauth_grant_is_recorded_as_a_failure_not_a_crash(owner, monkeypatch):
    err = ZenodoOAuthError("Zenodo refused", rejected=True)
    monkeypatch.setattr(connections, "oauth_client", lambda: FakeOAuth(error=err))
    connections.connect_oauth(owner, human(owner), tokens())
    expire(owner)
    sub, fake = make_authorized(owner), FakeZenodo()
    sub = archival.archive(sub, fetch=fake_fetch, opener=fake)
    assert sub.last_error and "connect to Zenodo again" in sub.last_error
    assert fake.calls == [] and sub.state != State.ARCHIVED


@pytest.mark.parametrize("missing", ["authorization", "approval"])
def test_connecting_never_replaces_human_authorization_or_curator_approval(
    owner, fake_oauth, missing
):
    connections.connect_oauth(owner, human(owner), tokens())
    sub, fake = make_authorized(owner), FakeZenodo()
    if missing == "authorization":
        sub.authorized_by = None
    else:
        sub.approved_by = None
    sub.save()
    with pytest.raises(services.GuardFailed):
        archival.archive(sub, fetch=fake_fetch, opener=fake)
    assert fake.calls == [] and fake_oauth.refreshes == []


# --- the views ---


def logged_in(user):
    c = Client()
    c.force_login(user)
    return c


def start(c):
    r = c.post(reverse("zenodo-oauth-start"))
    state = c.session["zenodo_oauth"]["state"] if "zenodo_oauth" in c.session else None
    return r, state


def callback(c, **params):
    return c.get(reverse("zenodo-oauth-callback"), params)


def no_secrets(*texts):
    assert not any(s in t for s in ALL_SECRETS for t in texts)


def test_starting_requires_a_post_and_a_signed_in_researcher(owner):
    anon = Client()
    assert anon.post(reverse("zenodo-oauth-start")).status_code == 302
    assert "/login/" in anon.post(reverse("zenodo-oauth-start"))["Location"]
    assert logged_in(owner).get(reverse("zenodo-oauth-start")).status_code == 405
    # A curator is also a researcher and connects their own Zenodo account (issue #108).
    curator = make_user("cur", Role.CURATOR)
    assert logged_in(curator).post(reverse("zenodo-oauth-start")).status_code == 302


def test_start_redirects_to_zenodo_with_a_fresh_random_state_in_the_session(owner):
    c = logged_in(owner)
    r, state = start(c)
    assert r.status_code == 302
    parsed = urllib.parse.urlsplit(r["Location"])
    assert f"{parsed.scheme}://{parsed.netloc}{parsed.path}" == (
        "https://sandbox.zenodo.org/oauth/authorize"
    )
    q = urllib.parse.parse_qs(parsed.query)
    assert q["state"] == [state] and len(state) >= 40
    assert q["scope"] == ["deposit:write deposit:actions"] and q["redirect_uri"] == [REDIRECT]
    pending = c.session["zenodo_oauth"]
    assert pending["user"] == owner.pk and pending["target"] == "sandbox"
    _, again = start(c)
    assert again != state


def test_start_without_a_configured_application_explains_and_does_not_leave(owner, settings):
    settings.ZENODO_OAUTH = {"sandbox": {"client_id": "", "client_secret": ""}}
    c = logged_in(owner)
    r = c.post(reverse("zenodo-oauth-start"), follow=True)
    assert r.redirect_chain[-1][0] == reverse("zenodo-connection")
    assert "not set up" in r.content.decode() and "zenodo_oauth" not in c.session


def test_successful_authorization_stores_tokens_without_exposing_them(owner, fake_oauth, caplog):
    c = logged_in(owner)
    _, state = start(c)
    r = callback(c, code=CODE, state=state)
    assert r.status_code == 302 and r["Location"] == reverse("zenodo-connection")
    assert fake_oauth.codes == [CODE]
    conn = stored(owner)
    assert (conn.method, conn.target, conn.valid) == ("oauth", "sandbox", True)
    assert "zenodo_oauth" not in c.session  # the state is spent
    page = c.get(reverse("zenodo-connection")).content.decode()
    assert "Zenodo sign-in" in page and "Reconnect to Zenodo" in page
    no_secrets(page, r["Location"], caplog.text, str(list(AccountAuditEvent.objects.values())))
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS


def test_denied_authorization_stores_nothing_and_says_so(owner, fake_oauth):
    c = logged_in(owner)
    _, state = start(c)
    r = callback(c, error="access_denied", state=state)
    assert r.status_code == 302
    assert not ZenodoConnection.objects.exists() and fake_oauth.codes == []
    assert AccountAuditEvent.objects.filter(action="oauth_denied").exists()
    page = c.get(reverse("zenodo-connection")).content.decode()
    assert "not granted" in page and "Status: not connected" in page


def test_denial_cannot_clear_an_existing_connection(owner, fake_oauth):
    connections.connect_oauth(owner, human(owner), tokens())
    c = logged_in(owner)
    _, state = start(c)
    callback(c, error="access_denied", state=state)
    assert stored(owner).valid is True
    assert connections.token_for_archival(owner, SYSTEM).reveal() == ACCESS


@pytest.mark.parametrize("how", ["wrong", "missing", "empty", "no_session_state", "reused"])
def test_a_bad_state_is_rejected_before_any_code_is_used(owner, fake_oauth, how):
    c = logged_in(owner)
    if how == "no_session_state":
        r = callback(c, code=CODE, state="anything")
    else:
        _, state = start(c)
        if how == "reused":
            assert callback(c, code=CODE, state=state).status_code == 302
            ZenodoConnection.objects.all().delete()
            fake_oauth.codes.clear()
            r = callback(c, code=CODE, state=state)
        else:
            params = {"code": CODE}
            if how == "wrong":
                params["state"] = state[:-1] + ("A" if state[-1] != "A" else "B")
            elif how == "empty":
                params["state"] = ""
            r = callback(c, **params)
    assert r.status_code == 400
    assert fake_oauth.codes == [] and not ZenodoConnection.objects.exists()
    assert AccountAuditEvent.objects.filter(action="oauth_state_rejected").exists()
    assert "zenodo_oauth" not in c.session  # a failed attempt spends the state too


def test_an_error_response_with_a_bad_state_is_still_rejected(owner, fake_oauth):
    c = logged_in(owner)
    start(c)
    assert callback(c, error="access_denied", state="forged").status_code == 400


def test_an_expired_state_is_rejected(owner, fake_oauth):
    c = logged_in(owner)
    _, state = start(c)
    session = c.session
    session["zenodo_oauth"] = {**session["zenodo_oauth"], "at": 0}
    session.save()
    assert callback(c, code=CODE, state=state).status_code == 400
    assert fake_oauth.codes == []


def test_a_state_started_for_another_account_or_target_is_rejected(owner, fake_oauth, settings):
    c = logged_in(owner)
    _, state = start(c)
    session = c.session
    session["zenodo_oauth"] = {**session["zenodo_oauth"], "user": owner.pk + 1000}
    session.save()
    assert callback(c, code=CODE, state=state).status_code == 400
    _, state = start(c)
    settings.ZENODO_TARGET = "production"  # the deployment switched servers mid-flow
    assert callback(c, code=CODE, state=state).status_code == 400
    assert fake_oauth.codes == []


def test_one_researcher_cannot_finish_or_see_anothers_flow(owner, fake_oauth):
    other = make_user("other")
    a, b = logged_in(owner), logged_in(other)
    _, state_a = start(a)
    # B replays A's state in B's own session: B never started a flow, so it is refused.
    assert callback(b, code=CODE, state=state_a).status_code == 400
    assert not ZenodoConnection.objects.exists()
    assert callback(a, code=CODE, state=state_a).status_code == 302
    assert stored(owner).user_id == owner.pk and not ZenodoConnection.objects.filter(user=other)
    assert "Status: not connected" in b.get(reverse("zenodo-connection")).content.decode()


def test_a_failed_exchange_stores_nothing_and_does_not_echo_the_error_body(owner, monkeypatch):
    err = ZenodoOAuthError("Zenodo refused the authorization", code="invalid_grant", rejected=True)
    monkeypatch.setattr(connections, "oauth_client", lambda: FakeOAuth(error=err))
    c = logged_in(owner)
    _, state = start(c)
    r = callback(c, code=CODE, state=state)
    assert r.status_code == 302 and not ZenodoConnection.objects.exists()
    page = c.get(reverse("zenodo-connection")).content.decode()
    assert "Zenodo refused the authorization" in page
    assert AccountAuditEvent.objects.get(action="oauth_failed").details["error"] == "invalid_grant"
    no_secrets(page, str(list(AccountAuditEvent.objects.values())))


def test_callback_requires_login_and_a_code(owner, fake_oauth):
    assert "/login/" in Client().get(reverse("zenodo-oauth-callback"), {"code": "x"})["Location"]
    c = logged_in(owner)
    _, state = start(c)
    assert callback(c, state=state).status_code == 400
    assert fake_oauth.codes == []


def test_a_curator_connects_their_own_zenodo_through_oauth(fake_oauth):
    curator = make_user("cur", Role.CURATOR)
    c = logged_in(curator)
    _, state = start(c)
    assert callback(c, code=CODE, state=state).status_code == 302
    conn = stored(curator)
    assert conn.method == "oauth" and conn.user_id == curator.pk
    assert connections.token_for_archival(curator, SYSTEM).reveal() == ACCESS


def test_page_offers_oauth_first_and_keeps_the_token_fallback(owner, fake_oauth):
    c = logged_in(owner)
    page = c.get(reverse("zenodo-connection")).content.decode()
    assert "Connect to Zenodo" in page and reverse("zenodo-oauth-start") in page
    assert "Or paste a personal access token" in page and 'type="password"' in page
    r = c.post(reverse("zenodo-connection"), {"token": "pasted-token-0123456789"})
    assert r.status_code == 302 and stored(owner).method == "token"


def test_page_without_an_application_shows_only_the_token_form(owner, settings):
    settings.ZENODO_OAUTH = {"sandbox": {"client_id": "", "client_secret": ""}}
    page = logged_in(owner).get(reverse("zenodo-connection")).content.decode()
    assert "Connect to Zenodo" not in page and reverse("zenodo-oauth-start") not in page
    assert "Paste a personal access token" in page and "<details open>" in page


def test_a_half_configured_application_is_not_offered(owner, settings):
    settings.ZENODO_OAUTH = {"sandbox": {"client_id": CLIENT_ID, "client_secret": ""}}
    page = logged_in(owner).get(reverse("zenodo-connection")).content.decode()
    assert reverse("zenodo-oauth-start") not in page


def test_disconnecting_an_oauth_connection_explains_how_to_end_zenodo_access(owner):
    connections.connect_oauth(owner, human(owner), tokens())
    c = logged_in(owner)
    r = c.post(reverse("zenodo-connection"), {"action": "disconnect"}, follow=True)
    body = r.content.decode()
    assert "Authorized applications" in body and not ZenodoConnection.objects.exists()
    no_secrets(body)


def test_the_state_is_unpredictable_and_distinct_per_flow(owner):
    c = logged_in(owner)
    states = {start(c)[1] for _ in range(20)}
    assert len(states) == 20


def test_zenodo_oauth_module_is_pure_stdlib_http():
    # The adapter must not pull in a third-party HTTP client that could log request bodies.
    source = open(zenodo_oauth.__file__).read()
    assert "import requests" not in source and "import httpx" not in source
