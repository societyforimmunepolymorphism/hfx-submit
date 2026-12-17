"""Template context for the shared layout: who is signed in and what the nav may show.

Visibility only. Every page and service checks the privilege again on the server (issue #108).
"""

from django.conf import settings

from accounts.models import Profile
from accounts.privileges import Privilege, privileges_of


def layout(request):
    user = getattr(request, "user", None)
    profile = None
    privileges: set[str] = set()
    if user is not None and user.is_authenticated:
        profile = Profile.objects.filter(user=user).first()
        if profile:
            privileges = privileges_of(user)
    curator = Privilege.CURATOR in privileges
    admin = Privilege.ADMINISTRATOR in privileges
    labels = [p.label for p in Privilege if p in privileges]
    return {
        "nav_profile": profile,
        # Every account with a profile is a researcher and may submit (services.create).
        "nav_can_submit": bool(profile),
        "nav_is_curator": curator,
        "nav_is_admin": admin,
        # Curation pages: curators act there; administrators see them read-only.
        "nav_can_view_curation": curator or admin,
        "nav_privileges": ", ".join(["Researcher", *labels]) if profile else "",
        "orcid_sandbox": "sandbox" in settings.ORCID_BASE_URL,
    }
