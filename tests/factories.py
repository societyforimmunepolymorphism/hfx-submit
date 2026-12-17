"""Test helpers for accounts with additive privileges (issue #108)."""

from django.contrib.auth import get_user_model

from accounts.models import Profile
from accounts.privileges import Privilege, group


def valid_orcid(n: int) -> str:
    """A well-formed ORCID iD with a correct ISO 7064 mod 11-2 checksum for any number."""
    base = f"{n:015d}"
    total = 0
    for ch in base:
        total = (total + int(ch)) * 2
    check = (12 - total % 11) % 11
    digits = base + ("X" if check == 10 else str(check))
    return "-".join(digits[i : i + 4] for i in range(0, 16, 4))


def give(user, *privileges) -> None:
    """Add privileges directly (test setup only; real changes go through services.set_privilege)."""
    for p in privileges:
        group(Privilege(p)).user_set.add(user)


def make_user(name, *privileges, orcid=None, onboarded=True, profile=True):
    user = get_user_model().objects.create_user(name)
    if profile:
        Profile.objects.create(user=user, orcid=orcid or valid_orcid(user.pk), onboarded=onboarded)
    give(user, *privileges)
    return user


CURATOR = Privilege.CURATOR
ADMIN = Privilege.ADMINISTRATOR


def curator_of(user):
    """A human curator session for `user`, granting the privilege first (test setup)."""
    from submissions.states import Actor, ActorType

    give(user, CURATOR)
    return Actor(ActorType.CURATOR, str(user.pk), human_session=True)


def admin_of(user):
    from submissions.states import Actor, ActorType

    give(user, ADMIN)
    return Actor(ActorType.ADMINISTRATOR, str(user.pk), human_session=True)


class LegacyRole:
    """The old single roles, for older tests: each maps to the privileges it now means."""

    RESEARCHER = "researcher"
    CURATOR = "curator"
    ADMINISTRATOR = "administrator"


def privileges_for(role) -> tuple:
    return {
        LegacyRole.RESEARCHER: (),
        LegacyRole.CURATOR: (CURATOR,),
        LegacyRole.ADMINISTRATOR: (ADMIN,),
    }[role]
