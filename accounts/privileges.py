"""Additive account privileges (issue #108).

Every account with a profile is a researcher. Two extra privileges can be granted on top, each on
its own: curator and administrator. They are stored as membership of a standard Django
`auth.Group`, one group per privilege.

Checks always read the database. They never use `User.has_perm` or `is_superuser`, so a Django
superuser or a cached permission never confers curator or administrator authority, and a
revocation takes effect on the next request.

Privilege is not capacity. An `Actor` (submissions.states) says in which capacity a user acts for
one call: a curator who submits a dataset acts as a researcher, and the service layer separates the
two (docs/state-machine.md, Separation of duties).
"""

from django.contrib.auth.models import Group
from django.db import models


class Privilege(models.TextChoices):
    CURATOR = "curator", "Curator"
    ADMINISTRATOR = "administrator", "Administrator"


GROUP_NAMES = {
    Privilege.CURATOR: "hfx-curators",
    Privilege.ADMINISTRATOR: "hfx-administrators",
}


def group(privilege: str) -> Group:
    return Group.objects.get_or_create(name=GROUP_NAMES[Privilege(privilege)])[0]


def _user_id(user_or_id) -> int | None:
    value = getattr(user_or_id, "pk", user_or_id)
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def has_privilege(user_or_id, privilege: str) -> bool:
    """Fresh check against the database. Accepts a user or a user pk (as str or int)."""
    uid = _user_id(user_or_id)
    if uid is None:
        return False
    return Group.objects.filter(name=GROUP_NAMES[Privilege(privilege)], user__pk=uid).exists()


def privileges_of(user_or_id) -> set[str]:
    uid = _user_id(user_or_id)
    if uid is None:
        return set()
    names = {v: k for k, v in GROUP_NAMES.items()}
    return {
        str(names[n])
        for n in Group.objects.filter(user__pk=uid, name__in=GROUP_NAMES.values()).values_list(
            "name", flat=True
        )
    }


def holders(privilege: str):
    """User ids that hold `privilege`."""
    return group(privilege).user_set.values_list("pk", flat=True)
