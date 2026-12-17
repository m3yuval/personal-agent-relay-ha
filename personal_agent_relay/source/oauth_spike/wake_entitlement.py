"""Wake-only projection of a verified OAuth grant. No bearer capability."""
from datetime import timedelta
import hashlib
from uuid import UUID

from django.conf import settings
from django.db import DatabaseError, transaction
from django.db.models import Exists, F, OuterRef, Q
from django.utils import timezone
from oauth2_provider.models import get_refresh_token_model, refresh_token_expire_timedelta
from oauth2_provider.settings import oauth2_settings

from relay.queue import Agent

from .models import AgentBinding, ReceiveWakeEntitlement

_SCOPE = "relay:receive"
_HARD_LIMIT = timedelta(days=7)


def _refresh_window():
    # Match documented Toolkit expiry and reuse policy. Do not project when the
    # toolkit configuration cannot reliably enforce active rotating families.
    if (oauth2_settings.ROTATE_REFRESH_TOKEN is not True
            or oauth2_settings.REFRESH_TOKEN_REUSE_PROTECTION is not True
            or oauth2_settings.REFRESH_TOKEN_GRACE_PERIOD_SECONDS != 0):
        return None
    window = refresh_token_expire_timedelta()
    return window if window and window > timedelta(0) else None


def _live_rows(when, window):
    # Query only metadata; neither bearer nor refresh secret/checksum is loaded.
    # Paired access row need not be unexpired; its expiry bounds Toolkit refresh
    # idle validity. Orphans and the exact deadline are rejected.
    return get_refresh_token_model().objects.filter(
        revoked__isnull=True, token_family__isnull=False, access_token_id__isnull=False,
        resource=[settings.RELAY_RESOURCE], access_token__resource=[settings.RELAY_RESOURCE],
        access_token__expires__gt=when-window,
        access_token__scope__regex=r"(^|[ ])relay:receive([ ]|$)",
    )


def record_initial_receive_grant(*, binding, issued_refresh):
    """Called solely inside validator's successful auth-code issuance transaction."""
    when = timezone.now()
    window = _refresh_window()
    if window is None or not isinstance(issued_refresh, str) or len(issued_refresh) > 1024:
        return
    b = binding
    if b is None or _SCOPE not in b.allowed_scopes:
        return
    digest = hashlib.sha256(issued_refresh.encode()).hexdigest()
    rows = list(_live_rows(when, window).filter(
        token_checksum=digest, application_id=b.application_id, user_id=b.owner_id,
        access_token__application_id=b.application_id, access_token__user_id=b.owner_id,
        access_token__source_refresh_token_id__isnull=True,
        access_token__expires__gt=when,
    ).values_list("token_family", "access_token__scope")[:2])
    if (len(rows) != 1 or rows[0][0] is None
            or not set(rows[0][1].split()).issubset(b.allowed_scopes)):
        return
    ReceiveWakeEntitlement.objects.get_or_create(family=rows[0][0], defaults={
        "binding": b, "owner_ref": b.owner_ref, "agent_ref": b.agent_ref,
        "resource": settings.RELAY_RESOURCE, "issued_at": when,
        "expires_at": when + _HARD_LIMIT,
    })


def _exact_binding(actor):
    from .provider import active_binding

    application = AgentBinding.objects.filter(owner_ref=actor.owner_id, agent_ref=actor.agent_id,
                                               revoked=False).values_list("application_id", flat=True).first()
    if application is None:
        return None
    b = active_binding(application_id=application)
    if (b is None or b.owner_ref != actor.owner_id or b.agent_ref != actor.agent_id
            or not isinstance(b.allowed_scopes, list) or _SCOPE not in b.allowed_scopes):
        return None
    return b


def _authorities(actor, *, family=None, presented_access_pk=None):
    when = timezone.now()
    window = _refresh_window()
    if (type(actor) is not Agent or window is None
            or not getattr(settings, "RELAY_RECEIVE_WAKE_ENTITLEMENTS", False)):
        return ()
    b = _exact_binding(actor)
    if b is None:
        return ()
    ent = ReceiveWakeEntitlement.objects.filter(binding=b, owner_ref=actor.owner_id, agent_ref=actor.agent_id,
           issued_at__lte=when, issued_at__gt=when-_HARD_LIMIT, expires_at__gt=when,
           resource=settings.RELAY_RESOURCE)
    if family is not None:
        ent = ent.filter(family=family)
    rows = _live_rows(when, window).filter(
        application_id=b.application_id, user_id=b.owner_id,
        access_token__application_id=b.application_id, access_token__user_id=b.owner_id,
        token_family__in=ent.values("family"),
    )
    if presented_access_pk is not None:
        rows = rows.filter(access_token_id=presented_access_pk, access_token__expires__gt=when)
    # A specific credential or family must be unambiguous. A discovery gate
    # may see multiple separately-approved families; it never selects a route.
    exact = family is not None or presented_access_pk is not None
    limit = 1 if exact else 32
    result = list(rows.order_by("token_family").values_list(
        "token_family", "access_token__scope")[:limit+1])
    if len(result) > limit:
        return ()
    gens = [g for g, scope in result if set(scope.split()).issubset(b.allowed_scopes)]
    return tuple(g.hex for g in gens if gens.count(g) == 1)


def authority_for_bearer(actor, access_pk):
    """Resolve the authenticated event registration bearer's own family."""
    if type(access_pk) is not int:
        return None
    try:
        items = _authorities(actor, presented_access_pk=access_pk)
        return items[0] if items else None
    except (DatabaseError, TypeError, ValueError):
        return None


def receive_entitled(actor, family):
    """A wake-only test; an explicit opaque family is never a bearer credential."""
    try:
        if family is not None and (type(family) is not str or UUID(hex=family).hex != family):
            return False
        return bool(_authorities(actor, family=family))
    except (DatabaseError, TypeError, ValueError):
        return False


def prune_entitlements(*, limit=64):
    """Bounded private maintenance: hard-expired/disabled/orphaned/revoked/scope-lost."""
    if type(limit) is not int or not 1 <= limit <= 256:
        raise ValueError("invalid maintenance limit")
    when = timezone.now()
    window = _refresh_window()
    if window is None:
        return 0
    with transaction.atomic():
        live = _live_rows(when, window).filter(
            token_family=OuterRef("family"), application_id=OuterRef("binding__application_id"),
            user_id=OuterRef("binding__owner_id"), access_token__application_id=OuterRef("binding__application_id"),
            access_token__user_id=OuterRef("binding__owner_id"),
        )
        stale = ReceiveWakeEntitlement.objects.annotate(active_family=Exists(live)).filter(
            Q(expires_at__lte=when) | Q(issued_at__lte=when-_HARD_LIMIT) | Q(active_family=False)
            | Q(binding__revoked=True)
            | Q(binding__owner__is_active=False)
            | ~Q(owner_ref=F("binding__owner_ref")) | ~Q(agent_ref=F("binding__agent_ref"))
            | ~Q(resource=settings.RELAY_RESOURCE))
        dead = list(stale.order_by("family").values_list("family", flat=True)[:limit])
        return ReceiveWakeEntitlement.objects.filter(family__in=dead).delete()[0]
