"""Submission services. Creation goes through `create`, all state changes through `transition`."""

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from accounts.privileges import Privilege, has_privilege

from .audit import AuditEvent
from .models import Submission
from .states import (
    EDIT_VOIDS_AUTHORIZATION,
    EDITABLE,
    SYSTEM_STATES,
    TRANSITIONS,
    Actor,
    ActorType,
    State,
)

# shortcut: placeholder until the HFX metadata schema is wired in (open question), upgrade then.
REQUIRED_METADATA = ("title", "description")
# Transition detail keys recorded in the audit log (no free-form passthrough, so no secrets).
AUDIT_DETAIL_KEYS = frozenset(
    {
        "issues",
        "validation_passed",
        "individual_level_data_detected",
        "individual_level_findings",
        "hashes_verified",
        "zenodo_published",
        "phycus_pr",
    }
)
EDITABLE_FIELDS = frozenset({"metadata", "data_reference", "data_hashes", "license"})


class TransitionError(Exception):
    """Base class. Messages never include secrets."""


class InvalidTransition(TransitionError):
    pass


class NotPermitted(TransitionError):
    pass


class GuardFailed(TransitionError):
    pass


def _audit(submission, actor, action, from_state, *, details=None, request_id=""):
    """Write the audit event. Callers run inside the same transaction as the change."""
    AuditEvent.objects.create(
        submission=submission,
        actor_type=actor.type,
        actor_id=actor.id,
        action=action,
        from_state=from_state,
        to_state=submission.state,
        fingerprint=submission.fingerprint(),
        details=details or {},
        request_id=request_id,
    )


def require_privilege(actor: Actor) -> None:
    """A curator or administrator actor must hold that privilege now (issue #108).

    Read from the database on every call, so a hand-built Actor, a stale session or a revoked
    privilege is refused. Other capacities carry no elevated privilege to check."""
    needed = {
        ActorType.CURATOR: Privilege.CURATOR,
        ActorType.ADMINISTRATOR: Privilege.ADMINISTRATOR,
    }.get(actor.type)
    if needed and not has_privilege(actor.id, needed):
        raise NotPermitted(f"{actor.type} privilege required")


def _not_own_submission(submission: Submission, actor: Actor) -> None:
    """Separation of duties 1: nobody curates their own submission."""
    if actor.id == str(submission.owner_id):
        raise NotPermitted("a curator cannot review their own submission")


def _check_actor(submission: Submission, actor: Actor, allowed: frozenset[ActorType]):
    if actor.type not in allowed:
        raise NotPermitted(f"{actor.type} may not perform this transition")
    owner = str(submission.owner_id)
    if actor.type == ActorType.RESEARCHER and actor.id != owner:
        raise NotPermitted("researcher is not the submission owner")
    if actor.type == ActorType.AGENT and actor.on_behalf_of != owner:
        raise NotPermitted("agent is not acting for the submission owner")
    require_privilege(actor)
    if actor.type == ActorType.CURATOR:
        _not_own_submission(submission, actor)


def _check_guard(submission: Submission, to: State, details: dict):
    current = State(submission.state)
    if (current, to) == (State.DRAFT, State.VALIDATING):
        missing = [k for k in REQUIRED_METADATA if not submission.metadata.get(k)]
        if missing:
            raise GuardFailed(f"required metadata missing: {', '.join(missing)}")
        if not submission.data_reference:
            raise GuardFailed("data reference is not set")
    elif (current, to) == (State.VALIDATING, State.READY_FOR_REVIEW):
        if details.get("validation_passed") is not True:
            raise GuardFailed("validation has not passed")
        detected = details.get("individual_level_data_detected")
        if not isinstance(detected, bool):
            raise GuardFailed("individual-level data check missing")
        # A flag keeps the submission reviewable, but the findings must travel with it so the
        # curator sees them (ADR 0011 layer 4). Rejections never reach this transition.
        if detected and not details.get("individual_level_findings"):
            raise GuardFailed("individual-level data flagged without findings")
    elif (current, to) == (State.VALIDATING, State.NEEDS_FIXES):
        if not details.get("issues"):
            raise GuardFailed("validation issues are required")
    elif (current, to) in {
        (State.AUTHORIZED, State.ARCHIVING),
        (State.ARCHIVED, State.PUBLISHING),
    }:
        # Irreversible steps follow: re-check both parties and their independence here too.
        _require_valid_authorization(submission, require_approval=True)
    elif (current, to) == (State.ARCHIVING, State.ARCHIVED):
        if details.get("hashes_verified") is not True:
            raise GuardFailed("upload not verified against hashes")
    elif (current, to) == (State.PUBLISHING, State.PUBLISHED):
        if details.get("zenodo_published") is not True or not details.get("phycus_pr"):
            raise GuardFailed("Zenodo publication and PHYCUS PR are required")
    elif (current, to) == (State.READY_FOR_REVIEW, State.AUTHORIZED):
        _require_valid_authorization(submission, require_approval=True)


def _require_valid_authorization(submission: Submission, require_approval: bool = False):
    fp = submission.fingerprint()
    if not submission.authorized_by_id or submission.authorized_fingerprint != fp:
        raise GuardFailed("authorization missing or fingerprint changed")
    if not submission.authorized_license or submission.authorized_license != submission.license:
        raise GuardFailed("authorized license does not match")
    if require_approval:
        if not submission.approved_by_id or submission.approved_fingerprint != fp:
            raise GuardFailed("curator approval missing or fingerprint changed")
        require_separation_of_duties(submission)


def require_separation_of_duties(submission: Submission) -> None:
    """The publication invariants (issue #108), checked from the stored record alone.

    The owner authorized; someone else approved; the two are different people. Called before every
    step towards publication, so a record made before these rules (or edited by hand) cannot
    publish. Privileges held today do not matter here: they cannot make a self-approval valid."""
    owner = submission.owner_id
    if submission.authorized_by_id != owner:
        raise GuardFailed("publication must be authorized by the submission owner")
    if submission.approved_by_id == owner:
        raise GuardFailed("the owner cannot approve their own submission")
    if submission.approved_by_id == submission.authorized_by_id:
        raise GuardFailed("the authorizing researcher and approving curator must differ")


def _safe(details: dict) -> dict:
    """Audit only what a reviewer needs from transition details."""
    return {k: v for k, v in details.items() if k in AUDIT_DETAIL_KEYS}


@transaction.atomic
def create(
    owner,
    actor: Actor,
    *,
    metadata: dict | None = None,
    data_reference: str = "",
    license: str = "",
    request_id: str = "",
) -> Submission:
    """Create a draft submission and its audit event in one transaction.

    The actor must be the owner (researcher) or an agent acting for the owner.
    """
    submission = Submission(
        owner=owner,
        state=State.DRAFT,
        metadata=metadata or {},
        data_reference=data_reference,
        license=license,
    )
    _check_actor(submission, actor, frozenset({ActorType.RESEARCHER, ActorType.AGENT}))
    submission.save()
    _audit(submission, actor, "create", State.DRAFT, request_id=request_id)
    return submission


@transaction.atomic
def transition(
    submission: Submission,
    to: State,
    actor: Actor,
    *,
    reason: str = "",
    details: dict | None = None,
    request_id: str = "",
    _internal: bool = False,
) -> Submission:
    """Move `submission` to state `to`, enforcing actor rules and guards.

    The row is locked for the duration so concurrent transitions serialize.
    """
    details = details or {}
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    current = State(submission.state)
    rule = TRANSITIONS.get((current, to))
    if rule is None:
        raise InvalidTransition(f"{current} -> {to} is not allowed")
    if (current, to) == (State.READY_FOR_REVIEW, State.AUTHORIZED) and not _internal:
        raise NotPermitted("use authorize() and approve() to reach authorized")
    if not _internal:
        _check_actor(submission, actor, rule.actors)
    if rule.reason_required and not reason.strip():
        raise GuardFailed("a reason is required")
    _check_guard(submission, to, details)

    submission.state = to
    if to == State.NEEDS_FIXES and current == State.VALIDATING:
        submission.validation_issues = details["issues"]
    if to == State.DRAFT:
        submission.clear_authorization()
        submission.step_progress = {}
    # Attempts and errors belong to the step that failed, so a new state starts clean.
    submission.attempt_count = 0
    submission.last_error = ""
    submission.save()
    _audit(
        submission,
        actor,
        "transition",
        current,
        details={**_safe(details), **({"reason": reason} if reason else {})},
        request_id=request_id,
    )
    return submission


@transaction.atomic
def authorize(
    submission: Submission,
    actor: Actor,
    *,
    license: str,
    consents: dict | None = None,
    request_id: str = "",
) -> Submission:
    """Record the researcher's authorization. Human sessions only, never agents.

    `consents` maps each confirmation the researcher ticked (licensing authority, metadata
    display) to True. It is stored in the audit event with the fingerprint that was authorized."""
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    if actor.type != ActorType.RESEARCHER or not actor.human_session:
        raise NotPermitted("authorization requires a human researcher session")
    if actor.id != str(submission.owner_id):
        raise NotPermitted("researcher is not the submission owner")
    if submission.approved_by_id and str(submission.approved_by_id) == actor.id:
        raise NotPermitted("the approving curator cannot also authorize")
    if submission.state != State.READY_FOR_REVIEW:
        raise InvalidTransition("authorization is only possible in ready_for_review")
    if not license or license != submission.license:
        raise GuardFailed("chosen license must match the submission license")
    submission.authorized_by_id = int(actor.id)
    submission.authorized_at = timezone.now()
    submission.authorized_license = license
    submission.authorized_fingerprint = submission.fingerprint()
    submission.save()
    _audit(
        submission,
        actor,
        "authorize",
        submission.state,
        details={"license": license, **({"consents": consents} if consents else {})},
        request_id=request_id,
    )
    return _complete_if_both(submission, actor, request_id)


@transaction.atomic
def approve(submission: Submission, actor: Actor, *, request_id: str = "") -> Submission:
    """Record the curator's approval. A human curator session, never the owner or the researcher
    who authorized it (separation of duties, issue #108)."""
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    if actor.type != ActorType.CURATOR or not actor.human_session:
        raise NotPermitted("approval requires a human curator session")
    require_privilege(actor)
    _not_own_submission(submission, actor)
    if submission.authorized_by_id and str(submission.authorized_by_id) == actor.id:
        raise NotPermitted("the authorizing researcher cannot also approve")
    if submission.state != State.READY_FOR_REVIEW:
        raise InvalidTransition("approval is only possible in ready_for_review")
    submission.approved_by_id = int(actor.id)
    submission.approved_at = timezone.now()
    submission.approved_fingerprint = submission.fingerprint()
    submission.save()
    _audit(submission, actor, "approve", submission.state, request_id=request_id)
    return _complete_if_both(submission, actor, request_id)


def _complete_if_both(submission: Submission, actor: Actor, request_id: str) -> Submission:
    fp = submission.fingerprint()
    if (
        submission.authorized_by_id
        and submission.approved_by_id
        and submission.authorized_fingerprint == fp
        and submission.approved_fingerprint == fp
    ):
        require_separation_of_duties(submission)
        submission = transition(
            submission, State.AUTHORIZED, actor, request_id=request_id, _internal=True
        )
        _enqueue_next(submission, request_id)  # archive; both parties are done, in either order
    return submission


def _enqueue_next(submission: Submission, request_id: str) -> None:
    """Start the job the submission waits on, after the surrounding transaction commits."""
    from . import pipeline

    transaction.on_commit(lambda: pipeline.enqueue_next(submission, request_id=request_id))


@transaction.atomic
def edit(
    submission: Submission,
    actor: Actor,
    *,
    request_id: str = "",
    only_in: frozenset | None = None,
    **fields,
) -> Submission:
    """Edit content. After ready_for_review this returns the submission to draft and voids
    authorization. Later states are not editable. `only_in` narrows the states that may edit (the
    REST API passes `EDITABLE`, so it never voids an authorization as a side effect)."""
    unknown = set(fields) - EDITABLE_FIELDS
    if unknown:
        raise ValueError(f"not editable: {', '.join(sorted(unknown))}")
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    _check_actor(submission, actor, frozenset({ActorType.RESEARCHER, ActorType.AGENT}))
    current = State(submission.state)
    allowed = EDITABLE | EDIT_VOIDS_AUTHORIZATION
    if current not in (allowed if only_in is None else only_in & allowed):
        raise InvalidTransition(f"submission cannot be edited in {current}")
    for name, value in fields.items():
        setattr(submission, name, value)
    if current in EDIT_VOIDS_AUTHORIZATION:
        submission.state = State.DRAFT
        submission.clear_authorization()
        submission.step_progress = {}
        submission.attempt_count = 0
        submission.last_error = ""
    submission.save()
    # Field names only: values (metadata) can be large and are covered by the fingerprint.
    _audit(
        submission,
        actor,
        "edit",
        current,
        details={
            "fields": sorted(fields),
            "authorization_voided": current in EDIT_VOIDS_AUTHORIZATION,
        },
        request_id=request_id,
    )
    return submission


MAX_ERROR_LENGTH = 2000


def _require_system_state(submission: Submission):
    if State(submission.state) not in SYSTEM_STATES:
        raise InvalidTransition(f"no system step is pending in {submission.state}")


@transaction.atomic
def record_step_progress(
    submission: Submission, actor: Actor, step: str, data: dict, *, request_id: str = ""
) -> Submission:
    """Store progress of a system step (for example the Zenodo deposition id).

    Idempotent: a stored value is never overwritten with a different one, so a restarted
    step reuses it instead of creating a second deposition. Repeating the same call is a no-op.
    """
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    if actor.type != ActorType.SYSTEM:
        raise NotPermitted("only the system records step progress")
    _require_system_state(submission)
    current = submission.step_progress.get(step, {})
    for key, value in data.items():
        if key in current and current[key] != value:
            raise GuardFailed(f"step {step} already recorded a different {key}")
    merged = {**current, **data}
    if merged == current and step in submission.step_progress:
        return submission
    submission.step_progress = {**submission.step_progress, step: merged}
    submission.save()
    _audit(
        submission,
        actor,
        "step_progress",
        submission.state,
        details={"step": step, "keys": sorted(data)},
        request_id=request_id,
    )
    return submission


@transaction.atomic
def record_failure(
    submission: Submission, actor: Actor, error: str, *, request_id: str = ""
) -> Submission:
    """A failed system step keeps its state, stores the error and counts the attempt."""
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    if actor.type != ActorType.SYSTEM:
        raise NotPermitted("only the system records step failures")
    _require_system_state(submission)
    submission.last_error = error[:MAX_ERROR_LENGTH]
    submission.attempt_count += 1
    submission.save()
    _audit(
        submission,
        actor,
        "step_failed",
        submission.state,
        details={"attempt": submission.attempt_count},
        request_id=request_id,
    )
    return submission


@transaction.atomic
def record_reconcile_finding(submission: Submission, actor: Actor, kind: str, detail: str) -> bool:
    """Show a curator a mismatch the nightly reconcile found. State and progress stay as they are.

    Writes one `reconcile_mismatch` audit event, unless the latest one for this submission says the
    same thing (the job runs every night and must not repeat itself). Returns True when it wrote."""
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    if actor.type != ActorType.SYSTEM:
        raise NotPermitted("only the system records reconcile findings")
    details = {"kind": kind, "detail": detail[:MAX_ERROR_LENGTH]}
    last = submission.audit_events.filter(action="reconcile_mismatch").last()
    if last and last.details == details:
        return False
    _audit(submission, actor, "reconcile_mismatch", submission.state, details=details)
    return True


@transaction.atomic
def retry_step(submission: Submission, actor: Actor, *, request_id: str = "") -> Submission:
    """Curator or administrator re-arms a failed step. Stored progress is kept so it resumes."""
    submission = Submission.objects.select_for_update().get(pk=submission.pk)
    if actor.type not in {ActorType.CURATOR, ActorType.ADMINISTRATOR}:
        raise NotPermitted("only a curator or administrator may retry a step")
    require_privilege(actor)
    _require_system_state(submission)
    if not submission.last_error:
        raise GuardFailed("the step has not failed")
    submission.last_error = ""
    submission.save()
    _audit(
        submission,
        actor,
        "retry",
        submission.state,
        details={"attempt": submission.attempt_count},
        request_id=request_id,
    )
    _enqueue_next(submission, request_id)
    return submission


def stuck_submissions(older_than):
    """Submissions in a system state with a recorded failure, or not touched since `older_than`
    (a datetime). Used by curators and administrators to find work to retry."""
    return Submission.objects.filter(state__in=SYSTEM_STATES).filter(
        Q(last_error__gt="") | Q(updated_at__lt=older_than)
    )
