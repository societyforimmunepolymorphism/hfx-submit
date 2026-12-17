"""Coordinates the steps after authorization (issues #36, #37; ADR 0012, ADR 0015).

    authorized --archive--> archived --publish--> publishing --phycus_pr--> published

`archive` and `publish` live in `submissions.archival`. Each step, when it succeeds, enqueues the
next through `jobs.enqueue`. A curator's `retry_step` re-enqueues whichever step the submission is
waiting on (`step_for`).

The last hop is a hook for the PHYCUS pull request step (ADR 0015). `submissions/phycus.py`
provides it by adapting `phycus_pr.run_phycus_step`. If the module were missing, a submission would
stay in `publishing` after Zenodo has published, and `status` says so.

The PHYCUS step provides, in `submissions/phycus.py`:

    def open_pull_request(submission: Submission, *, request_id: str = "") -> str:
        '''Open (or find) the PHYCUS pull request and return its URL. Idempotent. Raise
        `pipeline.PhycusStepError` for an expected failure (it is recorded and retried).'''

The step calls `on_published(submission, phycus_pr)` with that URL. A module that opens the pull
request through another path can call `on_published` itself.
"""

import importlib

from . import services
from .models import Submission
from .states import Actor, ActorType, State

PHYCUS_STEP = "phycus_pr"
PHYCUS_MODULE = "submissions.phycus"
SYSTEM = Actor(ActorType.SYSTEM, "task:phycus-pr")


class PhycusStepError(Exception):
    """An expected failure of the PHYCUS step. The message is stored, so it must hold no secrets."""


def zenodo_published(submission: Submission) -> bool:
    return bool(submission.step_progress.get("zenodo", {}).get("published"))


def phycus_url(submission: Submission) -> str:
    return submission.step_progress.get(PHYCUS_STEP, {}).get("url", "")


def phycus_handler():
    """The PHYCUS step's `open_pull_request`, or None while that module does not exist."""
    try:
        module = importlib.import_module(PHYCUS_MODULE)
    except ModuleNotFoundError as exc:
        if exc.name == PHYCUS_MODULE:
            return None
        raise
    return module.open_pull_request


def step_for(submission: Submission) -> str | None:
    """The job that moves a submission in a system state forward, or None if there is none."""
    state = State(submission.state)
    if state == State.VALIDATING:
        return "validate"
    if state in (State.AUTHORIZED, State.ARCHIVING):
        return "archive"
    if state == State.ARCHIVED:
        return "publish"
    if state == State.PUBLISHING:
        if not zenodo_published(submission):
            return "publish"
        return PHYCUS_STEP if phycus_handler() else None
    return None


def enqueue_next(submission: Submission, *, request_id: str = "") -> str | None:
    """Enqueue the job `step_for` names and return its name.

    `jobs.enqueue` waits for the commit when the queue is on but runs inline when it is eager, so a
    caller inside a transaction wraps this in `transaction.on_commit`."""
    from . import jobs

    step = step_for(submission)
    if step:
        jobs.enqueue(step, submission.pk, request_id=request_id)
    return step


def both_approved(submission: Submission) -> bool:
    """Researcher authorization and independent curator approval both bind the current
    fingerprint (separation of duties, issue #108)."""
    from . import services

    fp = submission.fingerprint()
    if not (
        submission.authorized_by_id
        and submission.approved_by_id
        and submission.authorized_fingerprint == fp
        and submission.approved_fingerprint == fp
    ):
        return False
    try:
        services.require_separation_of_duties(submission)
    except services.GuardFailed:
        return False
    return True


def status(submission: Submission) -> dict:
    """A short, visible status for the publishing tail: {"stage", "label"}. Stage is stable."""
    state = State(submission.state)
    if state == State.PUBLISHING and zenodo_published(submission):
        if phycus_url(submission):
            return {"stage": "phycus_done", "label": "PHYCUS pull request opened"}
        label = "Published on Zenodo. Waiting for the PHYCUS pull request"
        if phycus_handler() is None:
            label += " (the PHYCUS step is not installed yet)"
        return {"stage": "awaiting_phycus", "label": label}
    labels = {
        State.AUTHORIZED: ("queued_archive", "Waiting to archive on Zenodo"),
        State.ARCHIVING: ("archiving", "Archiving on Zenodo"),
        State.ARCHIVED: ("queued_publish", "Archived. Waiting to publish"),
        State.PUBLISHING: ("publishing", "Publishing on Zenodo"),
        State.PUBLISHED: ("published", "Published"),
    }
    stage, label = labels.get(state, (state.value, state.label))
    if submission.last_error and state in labels:
        stage, label = "failed", f"{label}: failed, a curator can retry"
    return {"stage": stage, "label": label}


def phycus_step(submission_id: int, request_id: str = "") -> None:
    """The `phycus_pr` job: open the pull request through the handler, then `on_published`."""
    from . import jobs

    s = Submission.objects.get(pk=submission_id)
    if State(s.state) != State.PUBLISHING or not zenodo_published(s):
        return
    handler = phycus_handler()
    if handler is None:
        return  # not installed yet: stay in publishing
    try:
        url = handler(s, request_id=request_id)
    except PhycusStepError as exc:
        s = services.record_failure(s, SYSTEM, str(exc), request_id=request_id)
        raise jobs.StepFailed(s.last_error) from None
    on_published(s, url, request_id=request_id)


def on_published(submission: Submission, phycus_pr: str, *, request_id: str = "") -> Submission:
    """Move `publishing -> published`. Call it once the PHYCUS pull request exists.

    Idempotent: a submission that is already published is returned unchanged. Refuses unless
    Zenodo has published, because the transition guard requires both facts.
    """
    submission = Submission.objects.get(pk=submission.pk)
    if submission.state == State.PUBLISHED:
        return submission
    if not zenodo_published(submission):
        raise services.GuardFailed("Zenodo has not published this submission")
    if not phycus_pr:
        raise services.GuardFailed("the PHYCUS pull request reference is empty")
    if submission.state != State.PUBLISHING:
        raise services.InvalidTransition(f"nothing to complete in {submission.state}")
    submission = services.record_step_progress(
        submission, SYSTEM, PHYCUS_STEP, {"url": phycus_pr}, request_id=request_id
    )
    return services.transition(
        submission,
        State.PUBLISHED,
        SYSTEM,
        details={"zenodo_published": True, "phycus_pr": phycus_pr},
        request_id=request_id,
    )
