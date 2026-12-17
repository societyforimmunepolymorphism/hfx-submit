# Account onboarding and delegated authentication

Status: proposed (issue #8). ORCID and Zenodo OAuth applications are registered by the operator, and their secrets live only in the server's `deploy/app.env`.

## Goals

- Researchers sign in without GitHub knowledge.
- The application acts on external systems only with delegated, revocable, least-privilege access.
- Credentials are encrypted and never logged.

## Identity: ORCID

Sign in with ORCID using OpenID Connect (authorization code flow). The ORCID iD is the stable
account key. Names and email come from the ORCID record when public, otherwise the user enters them.
HFX-tools already validates ORCID checksums and is reused for any manually entered iD.
Sandbox ORCID is used in development and CI. Production registration needs SIP approval.

## Zenodo

| Phase | Mechanism |
|---|---|
| R3 | The user pastes a personal Zenodo access token with `deposit:write` and `deposit:actions`. Stored encrypted, scoped to the submission workflow, deletable by the user at any time |
| R4 (issue #23) | **Connect to Zenodo**: OAuth 2.0 authorization code flow with a SIP-registered confidential application. Token paste stays as the fallback |

Deposits are created under the researcher's own Zenodo account so the researcher owns the record.
Neither connection method lets the app publish on its own: archiving needs the researcher's
authorization and the curator's approval of the same fingerprint (ADR 0012), whatever the method.
SIP curation of a Zenodo community is an open question (see `open-questions.md`).

### OAuth flow (issue #23)

Zenodo runs InvenioRDM, so its OAuth server is Invenio-OAuth2Server on both `zenodo.org` and
`sandbox.zenodo.org`. Checked on 2026-12-15 against the live servers and the server source:

| Endpoint | Result |
|---|---|
| `GET /oauth/authorize` | Redirects a signed-out visitor to Zenodo's login, then asks for approval. Used with `response_type=code` |
| `POST /oauth/token` | Form body with `client_id` and `client_secret`. Grants: `authorization_code` and `refresh_token`. An unknown `client_id` answers 404 |
| `/oauth/revoke` | Does not exist (404), and the server defines no revocation route |
| PKCE | Not enforced by the server, so not used. `state` protects the flow |

Steps:

1. **Connect to Zenodo** is a POST (CSRF-protected). The server makes a random `state` (256 bits), keeps
   it in the researcher's session with their account, the Zenodo target and the time, and redirects to
   `/oauth/authorize` with `client_id`, `response_type=code`, the fixed `redirect_uri`
   `https://submit.immunepolymorphismsociety.org/auth/zenodo/callback/` and the scopes
   `deposit:write deposit:actions`. These are the least that allow creating, uploading and publishing.
2. Zenodo redirects the researcher to the callback with `code` and `state` (or `error`).
3. The callback requires the same signed-in researcher. It removes the state from the session (one use,
   whatever the outcome), then checks it with a constant-time comparison, the account, the target and a
   10-minute limit. A failure answers 400, exchanges nothing and is audited. An `error` (the researcher
   said no) stores nothing.
4. The code is exchanged at `/oauth/token` from the server, with the client secret in the request body
   over TLS. The response must be a bearer token with a sane lifetime and, if Zenodo reports scopes,
   both required scopes. Anything else is refused and nothing is stored.
5. The access token and the refresh token are encrypted separately (AES-256-GCM, ADR 0008), each bound to
   the account and to its own label, so neither decrypts in the other's place or in another account's row.

**Separate applications.** SIP registers one confidential application on `sandbox.zenodo.org` and
one on `zenodo.org`, both with the redirect URI above. A deployment uses the application for its
`HFX_ZENODO_TARGET` (sandbox unless set to `production`). A stored connection is tied to the
target that issued it and is not used for the other.

**Expiry and refresh.** Zenodo states a lifetime with each access token. Two minutes before it ends,
the archival step refreshes it (one worker at a time, the row locked) and stores the new pair,
including a rotated refresh token. If Zenodo refuses the refresh, the connection is marked invalid
and the researcher connects again. An outage leaves it valid so a retry can work. A token with no
refresh token that has expired is also marked invalid.

**Disconnect.** Disconnecting deletes both ciphertexts here. Zenodo has no revocation endpoint, so the
page tells the researcher to remove the application under *Authorized applications* on Zenodo.

**Audit** (account audit log, never a token): `credential_connected` (method, scope, target),
`credential_refreshed`, `credential_invalid`, `credential_deleted`, `credential_used`,
`oauth_denied`, `oauth_state_rejected`, `oauth_failed`.

## GitHub

Contributors never need a GitHub account. A **GitHub App** owned by SIP creates the branch and pull
request for PHYCUS on their behalf. Installation tokens are short-lived and minted per use. App
permissions: contents and pull requests write on the PHYCUS submission repository only. The PR
credits the researcher by ORCID and name in its body. The App is installed on `societyforimmunepolymorphism/phycus`, where it opens the PRs.

## Privileges (issue #108)

One person has one ORCID identity and one account. Every account with a profile is a **researcher**.
Two privileges are added on top, each granted and revoked on its own:

| Privilege | Grants | Does not grant |
|---|---|---|
| (none) researcher | Own submissions, own Zenodo connection, validation, authorizing own submissions, withdrawing, own agent tokens | Anyone else's submissions |
| Curator | Curation pages; request fixes, reject (with a reason) or approve **other researchers'** submissions; retry failed steps | Curating own submissions |
| Administrator | Administration page and `manage.py hfx_privileges`; grant and revoke curator and administrator; view curation pages read-only; retry failed steps | Any curator authority |

Curators and administrators keep every researcher capability: they submit, connect Zenodo and
create agent tokens like anyone else, without switching accounts or roles.

Agent access is a separate token type. A token acts for its owner **as a researcher only**: it
never carries the owner's curator or administrator privileges and cannot authorize publication.

## Credential storage

- Encryption with a key from the environment (rotation supported by key IDs). Key never in the repo.
- Never returned by the API and never written to logs or audit details.
- Disconnecting an integration deletes the credential.
- Tokens are used server-side only, inside the integration adapters.

## Threats considered

Token theft from the database (encryption at rest), CSRF (Django middleware), open redirect in the
OAuth callback (state and fixed redirect URIs), account takeover through ORCID email (the ORCID iD
is the key, not email), confused deputy between researchers (every integration call is scoped to the
submission owner's credential).

## Privileges and capacity in code (issue #108, replaces the single role of issue #18)

**Storage.** Each privilege is membership of a standard Django `auth.Group`: `hfx-curators` and
`hfx-administrators` (`accounts/privileges.py`). Checks read the database every time and never use
`User.has_perm` or `is_superuser`, so a Django superuser flag or a cached permission confers nothing,
and a revocation takes effect on the next call.

**Privilege is not capacity.** An `Actor` (`submissions.states`) names the capacity of one call:

| Constructor | Capacity | Refused when |
|---|---|---|
| `accounts.services.actor_for_user` | researcher | the account has no profile |
| `accounts.services.curator_actor` | curator | no curator privilege |
| `accounts.services.administrator_actor` | administrator | no administrator privilege |
| `accounts.services.actor_for_agent` | agent for the owner, never human | the owner has no profile |

Browser pages and the REST API act as researcher. The curation pages act as curator (or, for an
administrator without curator, as read-only administrator). The administration page acts as
administrator. The submission services re-check privilege on every curator or administrator call
(`submissions.services.require_privilege`), so a hand-built `Actor` is not enough.

**Changing privileges.** `accounts.services.grant` / `revoke` (`set_privilege`): only an
administrator, or the server command line (`manage.py hfx_privileges`, recorded as `system`
`cli:<name>`). The last administrator cannot be removed. Each change writes `privilege_grant` or
`privilege_revoke` to the account audit log with the administrator, the account, the privilege and
the time. Earlier `role_grant` and `role_revoke` events are kept.

**Separation of duties.** See `state-machine.md`. Read-side checks live in
`submissions/permissions.py`.
