# Operations runbook: deploy, migrate, back up, restore, monitor

Status: proposed (issues #47, #48). Applies to the development server `hfx-submit-dev`
(issue #49). Builds on `deployment.md`, `secrets-policy.md`, ADR 0006, ADR 0008, ADR 0013 and
ADR 0016.

**Who runs this:** the operator (Martin). Deploys are authorized and run by hand. CI and AI
agents do not deploy, do not hold SSH keys for the server, are not in the `docker` group, and
have no sudo. Membership of the `docker` group is equivalent to root, so it is granted only to
the operator account. No AWS resources beyond the existing instance and static IP are needed.

## Server

| Item | Value |
|---|---|
| Instance | `hfx-submit-dev`, Lightsail, `us-east-1` |
| OS | Ubuntu 24.04 LTS, 2 vCPU, 2 GB RAM, 60 GB SSD |
| Address | Static IPv4. Host name `submit.immunepolymorphismsociety.org`: an A record in the SIP Route 53 zone points at it |
| Access | SSH by key. Operator alias on the Mac: `ssh hfx-submit` |
| Firewall | Lightsail: 22 (operator IP range only), 80, 443 TCP, 443 UDP. Nothing else |
| Runtime | Docker Engine with the compose plugin |

## Layout on the server

| Path | Content | Mode |
|---|---|---|
| `/srv/hfx-submit` | Git checkout of the repository; deploys check out a tag or commit | operator |
| `/srv/hfx-submit/.env` | `SITE_ADDRESS=submit.immunepolymorphismsociety.org` only. Do not set `HFX_VERSION` here | `600` |
| `/srv/hfx-submit/deploy/app.env` | App and database secrets, from `deploy/app.env.example` | `600` |
| `/srv/hfx-submit/backups/` | Database dumps and their `.sha256` files | `700` |
| `/srv/hfx-submit/.deploy/` | `current`, `previous`, `history` of deployed versions | operator |
| `/etc/hfx-submit/backup.env` | Optional cron settings for `backup.sh` (`KEEP_DAYS`, `HEALTHCHECK_URL`) | `600` |

Keep a copy of `app.env` in the SIP password manager. Never commit it or paste it into an issue.

## Services and limits (`compose.yaml`)

| Service | Role | Network | Published | Memory | CPU |
|---|---|---|---|---|---|
| `caddy` | TLS (Let's Encrypt) and reverse proxy | edge | 80, 443 | 96M | 0.5 |
| `web` | Gunicorn, 2 workers x 2 threads, WhiteNoise static | edge, backend | none | 448M | 1.0 |
| `worker` | procrastinate worker (ADR 0013) | backend, egress | none | 320M | 0.75 |
| `db` | PostgreSQL 16, tuned for 512M | backend (internal) | none | 512M | 1.0 |
| `migrate` | One-shot `manage.py migrate` | backend (internal) | none | 320M | 1.0 |

`backend` is an internal Docker network with no internet route, so PostgreSQL can be reached
only by the app containers. Django listens on `web:8000` inside Docker; only Caddy reaches it.
Health checks: `db` (`pg_isready`), `web` (`GET /healthz`, which also queries the database) and
`caddy` (admin endpoint). Logs rotate at 10 MB x 5 files per container.

Settings: the containers use `config.settings_prod`, which refuses to start with `DJANGO_DEBUG`,
without `DJANGO_ALLOWED_HOSTS` or without a PostgreSQL `DATABASE_URL`. Local development uses
`config.settings_dev` (`compose.dev.yaml`, `deploy/dev.env.example`). Tests use
`config.settings_test`.

## First-time setup (operator)

```
ssh hfx-submit
sudo mkdir -p /srv/hfx-submit && sudo chown "$USER": /srv/hfx-submit
git clone https://github.com/societyforimmunepolymorphism/hfx-submit.git /srv/hfx-submit
cd /srv/hfx-submit
cp deploy/app.env.example deploy/app.env && chmod 600 deploy/app.env
#   fill in DJANGO_SECRET_KEY, POSTGRES_PASSWORD (same in DATABASE_URL), host names, ORCID
printf 'SITE_ADDRESS=%s\n' submit.immunepolymorphismsociety.org > .env && chmod 600 .env
mkdir -m 700 backups
deploy/deploy.sh main            # or a release tag
```

Generate secrets with `python3 -c "import secrets; print(secrets.token_urlsafe(50))"`.
Use a different value for each secret. Until the production ORCID app is registered, keep
`ORCID_BASE_URL` on the sandbox.

## Privileges: first administrator and curators (issue #108)

Every account is a researcher. Curator and administrator are added on top, one at a time. Once an
administrator exists, use the **Administration** page. For the first administrator, or to recover
when nobody can sign in as one, use the command line on the server:

```
cd /srv/hfx-submit
docker compose exec web python manage.py hfx_privileges list
docker compose exec web python manage.py hfx_privileges grant administrator --orcid 0000-0000-0000-0000 --by martin
docker compose exec web python manage.py hfx_privileges grant curator --orcid 0000-0000-0000-0000 --by martin
```

The person signs in once first, so the account exists. Every change is in the account audit log
(`cli:<name>` for the command line). The last administrator cannot be removed. Administrator does
not include curator. A curator never reviews their own submission, so a single person cannot take a
dataset to publication alone: a second curator must approve it.

## Zenodo OAuth applications (issue #23)

One application per Zenodo server, registered by the operator. Agents never see these secrets.

1. Sign in to **sandbox.zenodo.org**, open **Account, Applications, Developer applications, New**
   (<https://sandbox.zenodo.org/account/settings/applications/>).
2. Name `HFX Submit (sandbox)`, website `https://submit.immunepolymorphismsociety.org`, redirect
   URI exactly `https://submit.immunepolymorphismsociety.org/auth/zenodo/callback/`,
   client type **Confidential**. Save, then copy the client id and secret.
3. On the server, put them in `/srv/hfx-submit/deploy/app.env` (mode 600):
   `HFX_ZENODO_SANDBOX_CLIENT_ID`, `HFX_ZENODO_SANDBOX_CLIENT_SECRET`, and
   `HFX_ZENODO_REDIRECT_URI` as above. Keep `HFX_ZENODO_TARGET=sandbox` and `HFX_CREDENTIAL_KEYS` set.
   Redeploy (`deploy/deploy.sh main`). Store the secret in the SIP password manager.
4. **Test on the sandbox first**: sign in as a researcher, open Zenodo connection, press
   *Connect to Zenodo*, approve on sandbox.zenodo.org, and check the page says connected. Run a
   submission to the archived step and confirm the draft appears in your *sandbox* Zenodo account
   (not published). Check expiry: the page shows the connection stays valid after the access token's
   lifetime (the next archival step refreshes it).
5. **Only after the sandbox works**, repeat on **zenodo.org** (`HFX Submit`), set
   `HFX_ZENODO_PRODUCTION_CLIENT_ID` and `HFX_ZENODO_PRODUCTION_CLIENT_SECRET`, and switch
   `HFX_ZENODO_TARGET=production`. Production also needs the PHYCUS and publication gates
   described elsewhere in this runbook. Researchers who connected on the sandbox connect again.
6. Rotate a secret: generate a new one in the Zenodo application, edit `app.env`, redeploy.

If `app.env` has an id without its secret, or a callback that is not `https://`, the production
settings refuse to start (a clear error in `docker compose logs web`).

## TLS

Caddy gets a Let's Encrypt certificate for `submit.immunepolymorphismsociety.org` on first start and renews it on its own. It
needs the A record to resolve to the static IP and ports 80 and 443 open. Certificates are kept
in the `caddy_data` volume, so restarts do not request new ones. Check DNS before the first
deploy: `dig +short submit.immunepolymorphismsociety.org` must print the static IP.

The host name is used for `DJANGO_ALLOWED_HOSTS`, `DJANGO_CSRF_TRUSTED_ORIGINS`,
`HFX_PUBLIC_BASE_URL` (API docs) and the ORCID callback `https://submit.immunepolymorphismsociety.org/auth/orcid/callback/`.

## Deploy

```
ssh hfx-submit
cd /srv/hfx-submit
deploy/deploy.sh v0.1.0          # a tag, branch or commit
```

`deploy.sh` refuses to run if tracked files were edited on the server. It records the running
version, takes a pre-deploy dump (`backups/hfxsubmit-*-predeploy-<version>.dump`), checks out
the ref, builds the image `hfx-submit:<commit>`, runs migrations, starts the stack and waits
for `/healthz`. It never rolls back on its own.

## Database migrations

1. Read the release's migrations before deploying: `git diff <old>..<new> -- '*/migrations/*'`.
2. Prefer additive migrations (new tables, nullable columns). The old code keeps running while
   `migrate` runs, so a migration must not break the running version.
3. `deploy.sh` runs `migrate` as its own one-shot service before restarting `web` and `worker`.
   If it fails, nothing is restarted and the old version keeps serving.
4. Destructive changes (dropping or renaming columns) ship in two releases: first stop using
   the column, then drop it.
5. To run by hand: `docker compose run --rm migrate`. To inspect:
   `docker compose run --rm migrate python manage.py showmigrations`.

## Rollback

```
deploy/rollback.sh               # back to .deploy/previous
deploy/rollback.sh <version>     # or a named earlier version whose image is on the server
```

Rollback re-uses the image already on the server and does not reverse migrations. If the failed
release changed the schema in a way the old code cannot use, restore its pre-deploy dump (below).

## Backups (ADR 0016)

- **What:** `deploy/backup.sh` runs `pg_dump -Fc` inside `db`, checks the dump with
  `pg_restore --list`, writes it and a SHA-256 file to `/srv/hfx-submit/backups/`, and deletes
  dumps older than `KEEP_DAYS` (default 14).
- **When:** nightly at 02:30 UTC from the operator's crontab, and before every deploy and restore:
  `30 2 * * * [ -f /etc/hfx-submit/backup.env ] && set -a && . /etc/hfx-submit/backup.env; /srv/hfx-submit/deploy/backup.sh >>/srv/hfx-submit/backups/backup.log 2>&1`
- **Second layer:** weekly Lightsail automatic snapshots of the instance (a Lightsail setting on
  the existing instance, no new resource).
- **Off-server copy:** the dumps live on the same disk as the database, so they do not protect
  against losing the instance. Snapshots cover that for now. An S3 copy (`BACKUP_BUCKET`) needs a
  bucket and an IAM identity, which are new AWS resources and need SIP approval first.
- **Keys apart (ADR 0008):** dumps hold encrypted token ciphertext only. `DJANGO_SECRET_KEY` and
  the credential encryption keys are in `app.env`, never in a dump.
- **Recovery point:** up to 24 hours. Recovery time target: 2 hours.

## Restore

Restore drill, before go-live and then quarterly. Safe: it uses a throwaway container.

```
deploy/restore-test.sh backups/<dump>
```

Record the date, dump name, counts and time taken in issue #48 (or its successor).

Production restore. Destructive: it replaces all data, after taking a `prerestore` dump.

```
deploy/restore.sh backups/<dump> --yes-replace-production-data
```

Undo: restore the `prerestore` dump the script just wrote the same way.

Instance lost: create an instance from the latest Lightsail snapshot (needs approval), attach the
static IP, then restore the newest dump if it is newer than the snapshot.

## Monitoring

| Signal | Check |
|---|---|
| Site up | `curl -fsS https://$SITE_ADDRESS/healthz`; an external uptime check when one is approved |
| Containers | `docker compose ps` (all `healthy` or `running`) |
| Backup ran | Last line of `backups/backup.log`; optional `HEALTHCHECK_URL` dead-man's switch |
| Disk | `df -h /` and `du -sh /srv/hfx-submit/backups`; act at 80% |
| Memory | `docker stats --no-stream`; a container at its limit is restarted by Docker |
| Instance | Lightsail metric alarms on CPU and status checks (settings on the existing instance) |

Logs: `docker compose logs --since 1h web worker caddy`. Logs never contain secrets.

Weekly operator check (10 minutes): `docker compose ps`, `df -h`, the backup log, `docker stats
--no-stream` and `apt list --upgradable`.

## Cost

The instance and static IP are already provisioned. This configuration adds no AWS resources.
Optional later items (S3 backup copy, an AWS Budget alert) need SIP approval.
