"""Read-side permission checks shared by UI and API (docs/state-machine.md, Actors)."""

from django.db.models import Q

from accounts.privileges import Privilege, has_privilege

from .models import Submission
from .states import TERMINAL, Actor, ActorType

STAFF = frozenset({ActorType.CURATOR, ActorType.ADMINISTRATOR})
_NEEDS = {ActorType.CURATOR: Privilege.CURATOR, ActorType.ADMINISTRATOR: Privilege.ADMINISTRATOR}


def _is_staff(actor: Actor) -> bool:
    """A curator or administrator capacity, backed by the privilege in the database now."""
    return actor.type in STAFF and has_privilege(actor.id, _NEEDS[actor.type])


def _owner_id(actor: Actor) -> str | None:
    if actor.type == ActorType.RESEARCHER:
        return actor.id
    if actor.type == ActorType.AGENT:
        return actor.on_behalf_of
    return None


def can_view(actor: Actor, submission: Submission) -> bool:
    if _is_staff(actor) or actor.type == ActorType.SYSTEM:
        return True
    return _owner_id(actor) == str(submission.owner_id)


def can_view_audit_log(actor: Actor, submission: Submission) -> bool:
    """Staff see any log. Owners see their own submission's log."""
    return can_view(actor, submission)


def visible_submissions(actor: Actor):
    if _is_staff(actor) or actor.type == ActorType.SYSTEM:
        return Submission.objects.all()
    owner = _owner_id(actor)
    if owner is None:
        return Submission.objects.none()
    return Submission.objects.filter(owner_id=owner)


def resumable_submissions(actor: Actor):
    """Owner's unfinished submissions, newest first, for resuming."""
    owner = _owner_id(actor)
    if owner is None:
        return Submission.objects.none()
    return (
        Submission.objects.filter(Q(owner_id=owner))
        .exclude(state__in=TERMINAL)
        .order_by("-updated_at")
    )


def can_manage_privileges(actor: Actor) -> bool:
    return actor.type == ActorType.ADMINISTRATOR and _is_staff(actor)
