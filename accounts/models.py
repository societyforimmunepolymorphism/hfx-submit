from django.conf import settings
from django.db import models

from .audit import AccountAuditEvent  # noqa: F401  (registers the model)
from .token_models import ApiToken  # noqa: F401  (registers the model)
from .zenodo_models import ZenodoConnection  # noqa: F401  (registers the model)


class Profile(models.Model):
    """ORCID identity and onboarding state. The ORCID iD is the account key, not email.

    Every profile is a researcher. Curator and administrator are additive privileges held as
    group membership (accounts.privileges), not a field here (issue #108).
    """

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    orcid = models.CharField(max_length=19, unique=True)
    display_name = models.CharField(max_length=200, blank=True)
    email = models.EmailField(blank=True)
    onboarded = models.BooleanField(default=False)

    def __str__(self):
        return self.orcid

    @property
    def is_curator(self) -> bool:
        from .privileges import Privilege, has_privilege

        return has_privilege(self.user_id, Privilege.CURATOR)

    @property
    def is_administrator(self) -> bool:
        from .privileges import Privilege, has_privilege

        return has_privilege(self.user_id, Privilege.ADMINISTRATOR)

    @property
    def privileges(self) -> set[str]:
        from .privileges import privileges_of

        return privileges_of(self.user_id)
