"""API token services (issue #41). Tokens are created and revoked by a human session only."""

import hashlib
import secrets
from datetime import timedelta

from django.core.exceptions import PermissionDenied, ValidationError
from django.db import transaction
from django.utils import timezone

from submissions.states import Actor, ActorType

from .audit import AccountAuditEvent
from .models import ApiToken, Profile

SCOPE_SUBMISSIONS_READ = "submissions:read"
SCOPE_SUBMISSIONS_WRITE = "submissions:write"
SCOPE_AUDIT_READ = "audit:read"
# There is deliberately no scope for authorization or approval (ADR 0012).
SCOPES = (SCOPE_SUBMISSIONS_READ, SCOPE_SUBMISSIONS_WRITE, SCOPE_AUDIT_READ)
DEFAULT_LIFETIME = timedelta(days=90)
MAX_LIFETIME = timedelta(days=365)
MAX_ACTIVE_PER_USER = 20
PREFIX = "hfx_"
LAST_USED_GRANULARITY = timedelta(minutes=5)


def hash_secret(secret: str) -> str:
    # shortcut: unsalted SHA-256 is fine for 256-bit random secrets. Not for passwords.
    return hashlib.sha256(secret.encode()).hexdigest()


def _require_human_researcher(actor: Actor) -> None:
    if actor.type != ActorType.RESEARCHER or not actor.human_session:
        raise PermissionDenied("API tokens are managed by a researcher in a signed-in session")


@transaction.atomic
def create_token(
    actor: Actor,
    user,
    *,
    name: str,
    scopes: list[str],
    lifetime: timedelta = DEFAULT_LIFETIME,
    request_id: str = "",
) -> tuple[ApiToken, str]:
    """Return (token, secret). The secret cannot be read again."""
    _require_human_researcher(actor)
    if actor.id != str(user.pk):
        raise PermissionDenied("tokens can only be created for yourself")
    # Any account may hold agent tokens for its own research (issue #108). The token acts as a
    # researcher only: it never carries the owner's curator or administrator privileges.
    Profile.objects.get(user=user)
    name = name.strip()
    if not name or len(name) > 100:
        raise ValidationError("name is required and at most 100 characters")
    scopes = sorted(set(scopes))
    if not scopes or not set(scopes) <= set(SCOPES):
        raise ValidationError(f"scopes must be a non-empty subset of {', '.join(SCOPES)}")
    if not timedelta(0) < lifetime <= MAX_LIFETIME:
        raise ValidationError("lifetime must be positive and at most 365 days")
    active = ApiToken.objects.filter(
        user=user, revoked_at__isnull=True, expires_at__gt=timezone.now()
    ).count()
    if active >= MAX_ACTIVE_PER_USER:
        raise ValidationError("too many active tokens; revoke one first")
    secret = PREFIX + secrets.token_urlsafe(32)
    token = ApiToken.objects.create(
        user=user,
        name=name,
        prefix=secret[:12],
        token_hash=hash_secret(secret),
        scopes=scopes,
        expires_at=timezone.now() + lifetime,
    )
    AccountAuditEvent.objects.create(
        target=user,
        actor_type=actor.type,
        actor_id=actor.id,
        action="api_token_create",
        details={"id": token.pk, "prefix": token.prefix, "scopes": scopes},
        request_id=request_id,
    )
    return token, secret


@transaction.atomic
def revoke_token(actor: Actor, token: ApiToken, *, request_id: str = "") -> ApiToken:
    _require_human_researcher(actor)
    token = ApiToken.objects.select_for_update().get(pk=token.pk)
    if actor.id != str(token.user_id):
        raise PermissionDenied("not your token")
    if token.revoked_at is None:
        token.revoked_at = timezone.now()
        token.save(update_fields=["revoked_at"])
        AccountAuditEvent.objects.create(
            target_id=token.user_id,
            actor_type=actor.type,
            actor_id=actor.id,
            action="api_token_revoke",
            details={"id": token.pk, "prefix": token.prefix},
            request_id=request_id,
        )
    return token


def lookup(secret: str) -> ApiToken | None:
    """The usable token for `secret`, else None (unknown, revoked, expired, inactive, or an owner
    with no profile)."""
    token = ApiToken.objects.select_related("user").filter(token_hash=hash_secret(secret)).first()
    if token is None or not token.is_active or not token.user.is_active:
        return None
    if not Profile.objects.filter(user=token.user).exists():
        return None
    now = timezone.now()
    if token.last_used_at is None or now - token.last_used_at > LAST_USED_GRANULARITY:
        ApiToken.objects.filter(pk=token.pk).update(last_used_at=now)
    return token
