"""Resolve an already authenticated Passkey session; never check passwords."""
import re

from django.contrib.auth import get_user_model
from django.contrib.auth.backends import BaseBackend
from django.db import transaction

from .models import OwnerPrincipal

OWNER_BACKEND = "owner_web.backends.PasskeySessionBackend"
_OWNER_REF = re.compile(r"[A-Za-z0-9_-]{43}")


class OwnerProjectionDenied(Exception):
    pass


def session_owner_allowed(user) -> bool:
    return (user.is_active and not user.is_staff and not user.is_superuser
            and not user.has_usable_password())


def provision_verified_owner(owner_ref: str):
    """Call only after signature, challenge, origin, and user handle verification."""
    if not isinstance(owner_ref, str) or _OWNER_REF.fullmatch(owner_ref) is None:
        raise OwnerProjectionDenied("owner unavailable")
    with transaction.atomic():
        current = OwnerPrincipal.objects.select_related("user").filter(pk=owner_ref).first()
        if current is None:
            # Never adopt a previous username collision or let caller data bind
            # a higher-privilege account. The mapping, not username, is authority.
            user = get_user_model()(username="relay-owner-" + owner_ref)
            user.set_unusable_password()
            user.save(force_insert=True)
            OwnerPrincipal.objects.create(owner_ref=owner_ref, user=user)
        else:
            user = current.user
        if not session_owner_allowed(user):
            raise OwnerProjectionDenied("owner unavailable")
        return user


class PasskeySessionBackend(BaseBackend):
    def get_user(self, user_id):
        principal = OwnerPrincipal.objects.select_related("user").filter(user_id=user_id).first()
        if principal is None or not session_owner_allowed(principal.user):
            return None
        return principal.user

