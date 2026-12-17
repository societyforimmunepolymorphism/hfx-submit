# Secrets and token storage policy

Status: proposed (issue #25, ADR 0008). Nothing here is implemented yet. It governs the R3 work
that stores credentials. Builds on `auth.md` and `architecture.md`.

## Inventory

| Secret | Holder | Storage | Lifetime |
|---|---|---|---|
| `DJANGO_SECRET_KEY` | Platform | Environment, no default in production | Until rotated |
| Database password | Platform | Environment | Until rotated |
| Credential encryption keys | Platform | Environment, keyed by key ID | Until retired |
| ORCID client secret | SIP | Environment | Until rotated |
| GitHub App private key | SIP | Environment or SSM, never the database | Until rotated |
| GitHub installation token | App, minted per use | Memory only, never persisted | About 1 hour |
| Zenodo personal token (R3) | Researcher | Database, encrypted | Until the user disconnects |
| Zenodo OAuth access and refresh tokens (R4) | Researcher | Database, encrypted, separate ciphertexts | Access token per Zenodo's stated lifetime, renewed through the refresh token until the user disconnects |
| Zenodo OAuth client secrets (sandbox and production) | SIP | Environment (`deploy/app.env`), never the database | Until rotated |
| OAuth `state` | Browser session | Django session, one use, 10 minutes | Until the callback |
| Agent API token (R5) | Researcher | Database, hash only | Expiring, revocable |
| Session cookie | Browser | Django session | Session |

## Platform secrets

- Supplied by environment variables from a service-user-readable file or AWS SSM Parameter Store
  (see `deployment.md`). Never committed. `.env` is git-ignored.
- The application fails to start in production if a required secret is missing.
- Development and CI use throwaway values and the ORCID sandbox. Real credentials never appear in CI.
- Secret scanning (for example gitleaks) runs in CI and as a pre-commit hook. A detected secret is
  treated as leaked: rotate it, do not just delete the commit.

## Encryption of stored tokens

- Authenticated encryption (AES-GCM, or Fernet) applied by a single `credentials` helper. Adapters
  call the helper. No other code reads or writes ciphertext.
- Each row stores ciphertext, a key ID and the owner. Keys are listed in an environment variable as
  `key_id:key` pairs. The first is used to encrypt, all are accepted to decrypt.
- Ciphertext is bound to the row (owner and provider as associated data), so a copied value does not
  decrypt for another account.
- The encryption key lives apart from the database and its backups. Backups therefore do not
  expose tokens.
- Use a vetted library (`cryptography`). No custom crypto.

## Rotation

| Secret | Trigger | Procedure |
|---|---|---|
| Encryption key | Annually, or on suspected exposure | Add the new key first, deploy, run a re-encrypt command over all rows, then remove the old key |
| `DJANGO_SECRET_KEY` | On exposure | Replace and deploy. Sessions are invalidated, which is acceptable |
| GitHub App private key | On exposure, or yearly | Generate a second key in GitHub, deploy, delete the old key |
| ORCID client secret | On exposure, or yearly | Issue a new one, deploy, revoke the old one |
| Researcher Zenodo token | Researcher's choice | Researcher pastes a new token or connects again, the old ciphertext is overwritten |
| Zenodo OAuth client secret | On exposure, or yearly | Generate a new secret in the Zenodo application, set it in `app.env`, redeploy. Researchers stay connected. On exposure also delete the application's authorizations or recreate it, then every researcher connects again |
| Database password | On exposure, or yearly | Change in PostgreSQL and the environment, restart |

Rotation steps are recorded in an operations runbook once the instance exists.

## Redaction in logs and audit events

- Credential fields use a wrapper type whose `repr` and `str` print `***`. Serializers exclude them.
- A logging filter masks known token patterns and the value of any field named `token`, `secret`,
  `password`, `authorization` or `key`. Request bodies and `Authorization` headers are not logged.
- Audit events record that a credential was connected, used or deleted, with the provider and a
  key ID. Never the value, not even a prefix.
- Error reports and exception messages from adapters are scrubbed. Third-party responses that echo
  a token are not stored raw.
- Tests assert that a known fake token never appears in captured logs, API responses or audit rows.

## Revocation and deletion

- A user can disconnect an integration at any time. This deletes the ciphertext row and, where the
  provider offers it, revokes the token at the provider.
- Deleting the account deletes all of its credentials.
- A provider rejecting a token (401 or 403) marks the credential invalid and prompts the user. It
  is not retried indefinitely.
- An administrator can disable a researcher's credentials and revoke all agent tokens.
- Privilege changes (curator, administrator) are made on the administration page or with
  `manage.py hfx_privileges`, never by editing the database, and every change is in the account
  audit log. The last administrator cannot be removed. Administrator privilege does not confer
  curator authority, and nobody curates their own submission (`state-machine.md`, Separation of
  duties). Agent tokens never carry their owner's privileges.
- Agent tokens are stored as a hash, shown once at creation, expire, and are individually revocable.

## Incident response

On suspected leak: rotate the affected secret, revoke dependent provider tokens, review audit events
for the window, and tell affected researchers so they can revoke Zenodo tokens at zenodo.org.
A leaked encryption key means every stored token is treated as exposed. Report vulnerabilities
privately to SIP maintainers.

## Access

- Only the integration adapters decrypt a token, and only for the submission owner's own
  credential. No admin screen displays token values.
- Production database and secret access is limited to named SIP operators.

## Open questions

- Environment file versus SSM Parameter Store for production (tied to the deployment decision).
- Zenodo has no narrower scope that allows publishing, so `deposit:write` and `deposit:actions` stay the minimum for both OAuth and pasted tokens.
- Zenodo has no token revocation endpoint. Disconnecting deletes the ciphertexts here and the researcher removes the application on Zenodo.
- Which person or role holds the GitHub App key and ORCID client secret for SIP.
