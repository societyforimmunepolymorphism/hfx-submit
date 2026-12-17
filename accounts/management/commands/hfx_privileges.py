"""Grant, revoke or list privileges from the server's command line (issue #108).

For initial setup (the first administrator) and emergency recovery. Every change is written to the
account audit log with actor `system` and id `cli:<name>`. The last-administrator rule still holds.

    manage.py hfx_privileges list
    manage.py hfx_privileges grant  --orcid 0000-0002-1825-0097 administrator --by martin
    manage.py hfx_privileges revoke --orcid 0000-0002-1825-0097 curator --by martin
"""

from django.core.exceptions import PermissionDenied
from django.core.management.base import BaseCommand, CommandError

from accounts.models import Profile
from accounts.privileges import Privilege, privileges_of
from accounts.services import CLI_PREFIX, set_privilege
from submissions.states import Actor, ActorType


class Command(BaseCommand):
    help = "List, grant or revoke the curator and administrator privileges."

    def add_arguments(self, parser):
        parser.add_argument("action", choices=["list", "grant", "revoke"])
        parser.add_argument("privilege", nargs="?", choices=Privilege.values)
        parser.add_argument("--orcid", help="ORCID iD of the account to change")
        parser.add_argument(
            "--by", default="operator", help="Who is making the change (recorded in the audit)"
        )

    def handle(self, *args, action, privilege, orcid, by, **options):
        if action == "list":
            for p in Profile.objects.select_related("user").order_by("orcid"):
                extra = sorted(privileges_of(p.user_id))
                self.stdout.write(
                    f"{p.orcid}  {p.display_name or '-'}  researcher {' '.join(extra)}"
                )
            return
        if not privilege or not orcid:
            raise CommandError("grant and revoke need a privilege and --orcid")
        try:
            profile = Profile.objects.select_related("user").get(orcid=orcid)
        except Profile.DoesNotExist:
            raise CommandError(f"no account with ORCID iD {orcid}; sign in once first") from None
        actor = Actor(ActorType.SYSTEM, f"{CLI_PREFIX}{by}"[:100])
        try:
            changed = set_privilege(actor, profile.user, privilege, action == "grant")
        except PermissionDenied as exc:
            raise CommandError(str(exc)) from None
        state = "changed" if changed else "unchanged"
        held = " ".join(sorted(privileges_of(profile.user_id))) or "(researcher only)"
        self.stdout.write(f"{orcid}: {action} {privilege} {state}; now {held}")
