"""Guided Zenodo archival: the system steps after authorization (issues #22, #34).

`archive` runs `authorized -> archiving -> archived`: it creates a private Zenodo draft, uploads
the referenced data, and checks Zenodo's checksums against the hashes the researcher authorized.
`publish_record` runs `archived -> publishing` and publishes the draft. Both go through
`hfx_tools.api.ZenodoRelease`, with the owner's token passed as an argument.

Gates, checked before every step: researcher authorization and curator approval both exist and
both bind the submission's current fingerprint (ADR 0012). Progress is stored with
`services.record_step_progress` and failures with `services.record_failure`, so a crashed or
failed step resumes without a second deposition. Token text never reaches progress, errors or
audit rows. The PHYCUS pull request and the `publishing -> published` move belong to a later step.

Expected failures are recorded and the submission is returned. Unexpected exceptions propagate so
the worker's retry policy applies.
"""

import hashlib
import ipaddress
import re
import socket
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

from accounts import zenodo as connections
from accounts.credentials import CredentialError
from integrations.zenodo import ConfigError, ZenodoError, new_release, release_spec
from submissions import services
from submissions.models import Submission
from submissions.states import Actor, ActorType, State

SYSTEM = Actor(ActorType.SYSTEM, "task:archive-zenodo")
STEP = "zenodo"
# State keys worth keeping. All are stable once set, which record_step_progress requires.
PERSISTED = (
    "api_base",
    "deposition_id",
    "reserved_doi",
    "published",
    "doi",
    "record_id",
    "concept_doi",
    "concept_id",
    "doi_matches_reserved",
)
MAX_FETCH_BYTES = 50 * 10**9  # matches the hfx-tools default release limit
CHUNK = 1024 * 1024
SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class FetchError(Exception):
    """The referenced data could not be fetched or does not match the authorized hashes."""


# --- fetching the referenced data (ADR 0010: data is referenced, streamed, never stored) ---


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _check_public_https(url: str) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password:
        raise FetchError("the data reference must be an https URL without credentials")
    try:
        infos = socket.getaddrinfo(parts.hostname, parts.port or 443, type=socket.SOCK_STREAM)
    except OSError:
        raise FetchError("the data host does not resolve") from None
    if not infos or any(not ipaddress.ip_address(i[4][0]).is_global for i in infos):
        raise FetchError("the data host is not a public address")


def _entries(submission: Submission) -> list[dict]:
    entries = submission.data_hashes
    if not entries:
        raise FetchError("no data hashes to verify the download against")
    for e in entries:
        if not SAFE_NAME.match(str(e.get("name", ""))) or not e.get("sha256"):
            raise FetchError("each data file needs a plain name and a sha256")
    if len({e["name"] for e in entries}) != len(entries):
        raise FetchError("data file names must be unique")
    return entries


def download_files(submission: Submission, dest: Path, *, opener=None) -> list[str]:
    """Stream the referenced files into `dest` and check them against `data_hashes`.

    One hash entry means `data_reference` is the file URL. Several mean it is a base URL and each
    file is `<base>/<name>`. Redirects are refused and the host must resolve to public addresses.
    shortcut: DNS rebinding between this check and the request is not prevented. Run the worker
    without access to internal networks, or pin the resolved address, before opening this to
    untrusted submitters.
    """
    entries = _entries(submission)
    base = submission.data_reference
    open_url = opener or urllib.request.build_opener(_NoRedirects).open
    total = 0
    for e in entries:
        url = base if len(entries) == 1 else base.rstrip("/") + "/" + e["name"]
        if opener is None:
            _check_public_https(url)
        sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
        try:
            with open_url(url, timeout=60) as resp, (dest / e["name"]).open("wb") as out:
                while chunk := resp.read(CHUNK):
                    total += len(chunk)
                    if total > MAX_FETCH_BYTES:
                        raise FetchError("the data exceeds the size limit")
                    sha.update(chunk)
                    md5.update(chunk)
                    out.write(chunk)
        except OSError as exc:
            raise FetchError(f"could not fetch {e['name']}: {type(exc).__name__}") from None
        if sha.hexdigest() != e["sha256"] or (e.get("md5") and md5.hexdigest() != e["md5"]):
            raise FetchError(f"{e['name']} does not match the authorized hashes")
    return [e["name"] for e in entries]


# --- gates and bookkeeping ---


def _gate(submission: Submission) -> None:
    """Authorization and curator approval must both bind the current fingerprint."""
    fp = submission.fingerprint()
    if not (submission.authorized_by_id and submission.approved_by_id):
        raise services.GuardFailed(
            "researcher authorization and curator approval are both required"
        )
    if submission.authorized_fingerprint != fp or submission.approved_fingerprint != fp:
        raise services.GuardFailed("authorization or approval does not match the current content")
    if not submission.authorized_license or submission.authorized_license != submission.license:
        raise services.GuardFailed("authorized license does not match")
    services.require_separation_of_duties(submission)


def _creator(submission: Submission) -> dict:
    profile = submission.owner.profile
    producer = (submission.metadata.get("hfx") or {}).get("producer") or {}
    creator = {
        "name": producer.get("name") or profile.display_name or profile.orcid,
        "orcid": profile.orcid,
    }
    if producer.get("organisation"):
        creator["affiliation"] = producer["organisation"]
    return creator


def _persist(submission: Submission, request_id: str):
    def on_state_change(state: dict) -> None:
        data = {k: state[k] for k in PERSISTED if state.get(k) is not None}
        services.record_step_progress(submission, SYSTEM, STEP, data, request_id=request_id)

    return on_state_change


def _fail(submission: Submission, message: str, secret: str, request_id: str) -> Submission:
    message = message.replace(secret, "***") if secret else message
    return services.record_failure(submission, SYSTEM, message, request_id=request_id)


def _run(submission, request_id, release_factory, fetch, opener, step):
    """Fetch the data, build the release and call `step(release, plan)`. Records failures."""
    try:
        secret = connections.token_for_archival(submission.owner, SYSTEM)
    except (connections.NotConnected, CredentialError) as exc:
        return _fail(submission, str(exc), "", request_id)
    token = secret.reveal()
    try:
        with tempfile.TemporaryDirectory(prefix="hfx-archive-") as tmp:
            names = fetch(submission, Path(tmp))
            progress = dict(submission.step_progress.get(STEP, {}))
            stored_fp = progress.pop("release_fingerprint", None)
            release = release_factory(
                release_spec(submission, _creator(submission), names),
                Path(tmp),
                target=connections.configured_target(),
                token=token,
                state=progress,
                on_state_change=_persist(submission, request_id),
                opener=opener,
            )
            plan = release.plan()
            if stored_fp and stored_fp != plan["fingerprint"]:
                raise ZenodoError("the data or metadata changed since the draft was created")
            if not stored_fp:
                services.record_step_progress(
                    submission,
                    SYSTEM,
                    STEP,
                    {"release_fingerprint": plan["fingerprint"]},
                    request_id=request_id,
                )
            return step(release, plan)
    except (ZenodoError, ConfigError, FetchError, OSError) as exc:
        if isinstance(exc, ZenodoError) and getattr(exc, "status", None) in (401, 403):
            connections.mark_invalid(submission.owner, SYSTEM)
        return _fail(submission, f"{type(exc).__name__}: {exc}", token, request_id)


# --- the two system steps ---


def archive(
    submission: Submission,
    *,
    release_factory=new_release,
    fetch=download_files,
    opener=None,
    request_id: str = "",
) -> Submission:
    """authorized -> archiving -> archived: verified private draft, nothing public."""
    submission = Submission.objects.get(pk=submission.pk)
    if submission.state == State.ARCHIVED:
        return submission
    if submission.state not in (State.AUTHORIZED, State.ARCHIVING):
        raise services.InvalidTransition(f"nothing to archive in {submission.state}")
    _gate(submission)
    if submission.state == State.AUTHORIZED:
        submission = services.transition(submission, State.ARCHIVING, SYSTEM, request_id=request_id)

    def step(release, plan):
        release.draft()
        release.upload()
        problems = release.verify()
        if problems:
            raise ZenodoError("draft does not match the authorized data: " + "; ".join(problems))
        return services.transition(
            submission,
            State.ARCHIVED,
            SYSTEM,
            details={"hashes_verified": True},
            request_id=request_id,
        )

    return _run(submission, request_id, release_factory, fetch, opener, step)


def publish_record(
    submission: Submission,
    *,
    release_factory=new_release,
    fetch=download_files,
    opener=None,
    request_id: str = "",
) -> Submission:
    """archived -> publishing, then publish the verified draft on Zenodo. Public, irreversible.

    The submission stays in `publishing` until the PHYCUS pull request step completes.
    """
    submission = Submission.objects.get(pk=submission.pk)
    if submission.state not in (State.ARCHIVED, State.PUBLISHING):
        raise services.InvalidTransition(f"nothing to publish in {submission.state}")
    _gate(submission)
    if not submission.step_progress.get(STEP, {}).get("release_fingerprint"):
        raise services.GuardFailed("no verified draft to publish")
    if submission.state == State.ARCHIVED:
        submission = services.transition(
            submission, State.PUBLISHING, SYSTEM, request_id=request_id
        )

    def step(release, plan):
        # hfx-tools publishes only if the approval equals the fingerprint of the data it holds.
        release.publish(plan["fingerprint"])
        return Submission.objects.get(pk=submission.pk)

    return _run(submission, request_id, release_factory, fetch, opener, step)
