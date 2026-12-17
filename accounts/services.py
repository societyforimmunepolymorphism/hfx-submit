"""Account business logic. Views call these; they never touch ORCID tokens.

Privilege versus capacity (issue #108): an account holds privileges (accounts.privileges), and an
`Actor` names the capacity in which it performs one call. Every account can act as a researcher.
`curator_actor` and `administrator_actor` refuse an account without that privilege. The submission
services check privileges again on every call, so a hand-built `Actor` is not enough.
"""

from django.contrib.auth import get_user_model
from django.core.exceptions import PermissionDenied
from django.db import transaction

from integrations.orcid import OrcidIdentity
from submissions.states import Actor, ActorType

from .audit import AccountAuditEvent
from .models import Profile
from .privileges import GROUP_NAMES, Privilege, group, has_privilege, holders


@transaction.atomic
def get_or_create_user(identity: OrcidIdentity):
    """Return (user, created) keyed on the ORCID iD only."""
    try:
        return Profile.objects.select_related("user").get(orcid=identity.orcid).user, False
    except Profile.DoesNotExist:
        pass
    user = get_user_model().objects.create_user(username=f"orcid:{identity.orcid}")
    user.set_unusable_password()
    user.save(update_fields=["password"])
    Profile.objects.create(user=user, orcid=identity.orcid, display_name=identity.name)
    return user, True


def complete_onboarding(profile: Profile, display_name: str, email: str) -> Profile:
    profile.display_name = display_name.strip()
    profile.email = email.strip()
    profile.onboarded = True
    profile.save(update_fields=["display_name", "email", "onboarded"])
    return profile


def actor_for_user(user, *, human_session: bool) -> Actor:
    """The account acting as a researcher, which every account with a profile may do.

    `human_session` must be True only for an interactive browser session. Only a human
    researcher session can authorize publication.
    """
    Profile.objects.get(user=user)  # raises Profile.DoesNotExist for an account with no profile
    return Actor(ActorType.RESEARCHER, str(user.pk), human_session=human_session)


def curator_actor(user, *, human_session: bool) -> Actor:
    """The account acting as a curator. Refused without the curator privilege."""
    Profile.objects.get(user=user)
    if not has_privilege(user, Privilege.CURATOR):
        raise PermissionDenied("curator privilege required")
    return Actor(ActorType.CURATOR, str(user.pk), human_session=human_session)


def administrator_actor(user, *, human_session: bool) -> Actor:
    """The account acting as an administrator. Refused without the administrator privilege.
    Administrator authority never includes curator authority."""
    Profile.objects.get(user=user)
    if not has_privilege(user, Privilege.ADMINISTRATOR):
        raise PermissionDenied("administrator privilege required")
    return Actor(ActorType.ADMINISTRATOR, str(user.pk), human_session=human_session)


def actor_for_agent(owner, agent_id: str) -> Actor:
    """An agent token acts for exactly one account, as a researcher, never as a human session.
    It has none of its owner's elevated privileges."""
    Profile.objects.get(user=owner)
    return Actor(ActorType.AGENT, agent_id, on_behalf_of=str(owner.pk))


# Recovery path for initial setup and emergencies (`manage.py hfx_privileges`). A person with shell
# access to the server is already trusted with the database; this makes their changes audited.
CLI_PREFIX = "cli:"


def _check_manager(by: Actor) -> None:
    if by.type == ActorType.ADMINISTRATOR:
        if not has_privilege(by.id, Privilege.ADMINISTRATOR):
            raise PermissionDenied("administrator privilege required")
        return
    if by.type == ActorType.SYSTEM and by.id.startswith(CLI_PREFIX):
        return
    raise PermissionDenied("only an administrator may change privileges")


@transaction.atomic
def set_privilege(
    by: Actor, target_user, privilege: str, granted: bool, *, request_id: str = ""
) -> bool:
    """Grant or revoke one privilege. Returns True if anything changed.

    Only an administrator (or the server command line) may do this. The last administrator cannot
    be removed. Every change writes `privilege_grant` or `privilege_revoke` to the account audit
    log, in the same transaction, with the administrator, the account, the privilege and the time.
    Repeating the current state changes nothing and writes nothing.
    """
    _check_manager(by)
    privilege = Privilege(privilege)
    Profile.objects.get(user=target_user)
    # Lock the privilege's group row so two concurrent revocations cannot both pass the
    # last-administrator check.
    g = type(group(privilege)).objects.select_for_update().get(name=GROUP_NAMES[privilege])
    has = g.user_set.filter(pk=target_user.pk).exists()
    if has == granted:
        return False
    if not granted and privilege == Privilege.ADMINISTRATOR:
        if not holders(Privilege.ADMINISTRATOR).exclude(pk=target_user.pk).exists():
            raise PermissionDenied("cannot remove the last administrator")
    if granted:
        g.user_set.add(target_user)
    else:
        g.user_set.remove(target_user)
    AccountAuditEvent.objects.create(
        target_id=target_user.pk,
        actor_type=by.type,
        actor_id=by.id,
        action="privilege_grant" if granted else "privilege_revoke",
        details={"privilege": str(privilege)},
        request_id=request_id,
    )
    return True


def grant(by: Actor, target_user, privilege: str, *, request_id: str = "") -> bool:
    return set_privilege(by, target_user, privilege, True, request_id=request_id)


def revoke(by: Actor, target_user, privilege: str, *, request_id: str = "") -> bool:
    return set_privilege(by, target_user, privilege, False, request_id=request_id)
