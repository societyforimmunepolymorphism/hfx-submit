"""Curator review dashboard (issue #32). Views call the submission services and nothing else.

Curators review and act, but never on their own submissions. Administrators see the same pages
read-only and may retry a failed step: administrator privilege is not curator authority
(docs/state-machine.md, Separation of duties). Everyone else gets 403, anonymous users go to login.
The services check all of this again; hiding a button is not the control.
"""

from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from accounts.models import Profile
from accounts.privileges import Privilege, has_privilege
from accounts.services import administrator_actor, curator_actor
from submissions import services
from submissions.models import Submission
from submissions.states import SYSTEM_STATES, Actor, ActorType, State

# shortcut: fixed threshold, make it a setting when operations needs to tune it.
STUCK_AFTER = timedelta(minutes=30)
VALIDATION_STEP = "validation"


def _staff_actor(request, allowed=(ActorType.CURATOR, ActorType.ADMINISTRATOR)) -> Actor:
    """The capacity this request acts in: curator if allowed and held, else administrator."""
    makers = {ActorType.CURATOR: curator_actor, ActorType.ADMINISTRATOR: administrator_actor}
    try:
        for kind in allowed:
            privilege = Privilege.CURATOR if kind == ActorType.CURATOR else Privilege.ADMINISTRATOR
            if has_privilege(request.user, privilege):
                return makers[kind](request.user, human_session=True)
    except Profile.DoesNotExist:
        raise PermissionDenied from None
    raise PermissionDenied


def _back(request, pk):
    return redirect("curation:detail", pk=pk)


@login_required
def queue(request):
    actor = _staff_actor(request)
    return render(
        request,
        "curation/queue.html",
        {
            # Own submissions stay listed, marked, so a curator sees them but cannot act on them.
            "awaiting": Submission.objects.filter(state=State.READY_FOR_REVIEW)
            .select_related("owner")
            .order_by("updated_at"),
            "me": request.user.pk,
            "stuck": services.stuck_submissions(timezone.now() - STUCK_AFTER).order_by(
                "updated_at"
            ),
            "can_act": actor.type == ActorType.CURATOR,
        },
    )


@login_required
def detail(request, pk):
    actor = _staff_actor(request)
    s = get_object_or_404(Submission, pk=pk)
    validation = s.step_progress.get(VALIDATION_STEP, {})
    return render(
        request,
        "curation/detail.html",
        {
            "s": s,
            "fingerprint": s.fingerprint(),
            "validation": validation,
            "audit_events": s.audit_events.all(),
            "is_own": s.owner_id == request.user.pk,
            "can_review": actor.type == ActorType.CURATOR
            and s.state == State.READY_FOR_REVIEW
            and s.owner_id != request.user.pk,
            "can_retry": s.state in SYSTEM_STATES and bool(s.last_error),
        },
    )


def _act(request, pk, call, ok_message, *, allowed=(ActorType.CURATOR,)):
    actor = _staff_actor(request, allowed)
    s = get_object_or_404(Submission, pk=pk)
    try:
        call(s, actor, request.headers.get("X-Request-ID", ""))
    except services.TransitionError as exc:
        messages.error(request, str(exc))
        return _back(request, pk)
    messages.success(request, ok_message)
    return _back(request, pk)


@login_required
@require_POST
def approve(request, pk):
    # Approval is bound to the fingerprint the curator saw: refuse if content changed since.
    seen = request.POST.get("fingerprint", "")

    def call(s, actor, rid):
        if seen != s.fingerprint():
            raise services.GuardFailed("the submission changed since you opened it, review again")
        services.approve(s, actor, request_id=rid)

    return _act(request, pk, call, "Approved.")


@login_required
@require_POST
def request_fixes(request, pk):
    reason = request.POST.get("reason", "").strip()

    def call(s, actor, rid):
        services.transition(s, State.NEEDS_FIXES, actor, reason=reason, request_id=rid)

    return _act(request, pk, call, "Returned to the researcher for fixes.")


@login_required
@require_POST
def reject(request, pk):
    reason = request.POST.get("reason", "").strip()

    def call(s, actor, rid):
        services.transition(s, State.REJECTED, actor, reason=reason, request_id=rid)

    return _act(request, pk, call, "Submission rejected.")


@login_required
@require_POST
def retry(request, pk):
    def call(s, actor, rid):
        services.retry_step(s, actor, request_id=rid)

    return _act(
        request,
        pk,
        call,
        "Step re-armed.",
        allowed=(ActorType.CURATOR, ActorType.ADMINISTRATOR),
    )
