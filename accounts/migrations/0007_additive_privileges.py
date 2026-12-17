"""Replace the single `Profile.role` with additive privileges (issue #108). Nondestructive.

Forward: every profile stays a researcher. `curator` joins the curators group, `administrator`
joins the administrators group. Administrators are not made curators. Then the column is dropped.
Accounts, ORCID iDs, submissions, Zenodo connections, agent tokens and audit history are untouched.

Backward: the column comes back and each account gets its highest privilege as its role
(administrator, then curator, then researcher). Someone holding both becomes administrator.
"""

from django.db import migrations

CURATORS = "hfx-curators"
ADMINISTRATORS = "hfx-administrators"


def roles_to_groups(apps, schema_editor):
    Group = apps.get_model("auth", "Group")
    Profile = apps.get_model("accounts", "Profile")
    curators, _ = Group.objects.get_or_create(name=CURATORS)
    admins, _ = Group.objects.get_or_create(name=ADMINISTRATORS)
    for profile in Profile.objects.exclude(role="researcher").select_related("user"):
        if profile.role == "curator":
            curators.user_set.add(profile.user)
        elif profile.role == "administrator":
            admins.user_set.add(profile.user)


def groups_to_roles(apps, schema_editor):
    Group = apps.get_model("auth", "Group")
    Profile = apps.get_model("accounts", "Profile")
    for name, role in ((CURATORS, "curator"), (ADMINISTRATORS, "administrator")):
        group = Group.objects.filter(name=name).first()
        if group is not None:
            Profile.objects.filter(user__in=group.user_set.all()).update(role=role)


class Migration(migrations.Migration):
    dependencies = [
        ("accounts", "0006_zenodo_oauth"),
        ("auth", "0012_alter_user_first_name_max_length"),
    ]

    operations = [
        migrations.RunPython(roles_to_groups, groups_to_roles),
        migrations.RemoveField(model_name="profile", name="role"),
    ]
