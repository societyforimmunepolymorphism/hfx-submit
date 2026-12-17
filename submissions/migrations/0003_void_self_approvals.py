"""Review existing approvals for separation of duties (issue #108).

Under the old single-role model a researcher whose role later changed to curator could approve
their own submission. This finds every unfinished submission whose approval does not meet the new
rules (approved by its owner, or approved by the person who authorized it).

* Still in review (`ready_for_review`): the approval is cleared, so another curator must review.
  The researcher's authorization is kept.
* Further along: nothing is changed, so the history stays as it happened. The publication guard
  (`services.require_separation_of_duties`) now refuses the next step for these, and a curator
  sees why in the audit log.

Each finding writes one `separation_of_duties_review` audit event. Published, rejected and
withdrawn submissions are left alone. There is nothing to undo on the way back.
"""

from django.db import migrations
from django.db.models import F, Q

OPEN_STATES = ("ready_for_review", "authorized", "archiving", "archived", "publishing")


def review(apps, schema_editor):
    Submission = apps.get_model("submissions", "Submission")
    AuditEvent = apps.get_model("submissions", "AuditEvent")
    bad = Submission.objects.filter(state__in=OPEN_STATES, approved_by__isnull=False).filter(
        Q(approved_by=F("owner")) | Q(approved_by=F("authorized_by"))
    )
    for s in bad:
        cleared = s.state == "ready_for_review"
        details = {"approved_by": s.approved_by_id, "approval_cleared": cleared}
        if cleared:
            s.approved_by = None
            s.approved_at = None
            s.approved_fingerprint = ""
            s.save(update_fields=["approved_by", "approved_at", "approved_fingerprint"])
        AuditEvent.objects.create(
            submission=s,
            actor_type="system",
            actor_id="migration:0003_void_self_approvals",
            action="separation_of_duties_review",
            from_state=s.state,
            to_state=s.state,
            fingerprint=s.authorized_fingerprint,
            details=details,
        )


class Migration(migrations.Migration):
    dependencies = [
        ("submissions", "0002_auditevent"),
        ("accounts", "0007_additive_privileges"),
    ]

    operations = [migrations.RunPython(review, migrations.RunPython.noop)]
