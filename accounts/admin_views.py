"""Administration page (issue #108): grant and revoke curator and administrator privileges.

Administrators only, checked on every request. Changes go through `services.set_privilege`, which
checks the privilege again, keeps the last administrator, and writes the account audit log.
"""

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_http_methods

from .audit import AccountAuditEvent
from .models import Profile
from .privileges import GROUP_NAMES, Privilege
from .services import administrator_actor, set_privilege

PRIVILEGE_ACTIONS = ("privilege_grant", "privilege_revoke", "role_grant", "role_revoke")


def _admin(request):
    try:
        return administrator_actor(request.user, human_session=True)
    except Profile.DoesNotExist:
        raise PermissionDenied from None


@login_required
@require_http_methods(["GET", "POST"])
def administration(request):
    actor = _admin(request)
    if request.method == "POST":
        target = get_object_or_404(Profile, pk=request.POST.get("profile")).user
        privilege = request.POST.get("privilege", "")
        action = request.POST.get("action", "")
        if privilege not in Privilege.values or action not in ("grant", "revoke"):
            messages.error(request, "Unknown privilege or action.")
            return redirect("administration")
        try:
            changed = set_privilege(
                actor,
                target,
                privilege,
                action == "grant",
                request_id=request.headers.get("X-Request-ID", "")[:100],
            )
        except PermissionDenied as exc:
            messages.error(request, str(exc))
            return redirect("administration")
        label = Privilege(privilege).label.lower()
        if changed:
            verb = "granted to" if action == "grant" else "removed from"
            messages.success(request, f"The {label} privilege was {verb} {target.profile}.")
        else:
            messages.info(request, "Nothing changed.")
        return redirect("administration")

    profiles = Profile.objects.select_related("user").prefetch_related("user__groups")
    rows = []
    for p in profiles.order_by("display_name", "orcid"):
        names = {g.name for g in p.user.groups.all()}
        rows.append(
            {
                "profile": p,
                "curator": GROUP_NAMES[Privilege.CURATOR] in names,
                "administrator": GROUP_NAMES[Privilege.ADMINISTRATOR] in names,
                "is_me": p.user_id == request.user.pk,
            }
        )
    events = (
        AccountAuditEvent.objects.filter(action__in=PRIVILEGE_ACTIONS)
        .select_related("target__profile")
        .order_by("-pk")[:50]
    )
    return render(request, "accounts/administration.html", {"rows": rows, "events": events})
