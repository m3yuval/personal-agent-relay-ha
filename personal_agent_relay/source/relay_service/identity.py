"""Verified owner projection for Relay agent OAuth. No public provisioning path."""
import sqlite3
from urllib.parse import urlsplit

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import DatabaseError, transaction
from oauth2_provider.models import get_application_model

from oauth_spike.models import AgentBinding
from owner_web.backends import session_owner_allowed
from owner_web.models import OwnerPrincipal
from relay.queue import Agent
from relay.directory import DirectoryError

from .identity_context import current_runtime


class ProvisioningDenied(ValueError):
    pass


def _projection(user_id, owner_ref):
    projection = OwnerPrincipal.objects.select_related("user").filter(
        owner_ref=owner_ref, user_id=user_id).first()
    return projection if projection is not None and session_owner_allowed(projection.user) else None


def project_verified_owner(runtime, *, user, owner_ref):
    if _projection(user.pk, owner_ref) is None:
        raise ProvisioningDenied("verified owner unavailable")
    runtime.directory.ensure_verified_owner(owner_ref)


def current_binding_allowed(binding):
    """Also used on token exchange, refresh and bearer validation; fail closed."""
    state = current_runtime.get()
    if state is None or not state._active:
        return False
    try:
        if _projection(binding.owner_id, binding.owner_ref) is None:
            return False
        principal = Agent(binding.owner_ref, binding.agent_ref)
        return state.directory.owned_active_handle(owner_id=binding.owner_ref, agent=principal) == binding.consent_label
    except (DatabaseError, sqlite3.Error, DirectoryError, OSError, RuntimeError, TypeError, ValueError):
        return False


def _exact_redirect(uri):
    if (not isinstance(uri, str) or len(uri) > 1024 or not uri.startswith("https://")
            or any(ord(ch) <= 32 or ord(ch) >= 127 or ch in ("\\", "*") for ch in uri)):
        return False
    try:
        parts = urlsplit(uri)
        return (parts.scheme == "https" and bool(parts.hostname)
                and parts.username is parts.password is None and not parts.fragment and "#" not in uri
                and (parts.port is None or 0 < parts.port <= 65535))
    except ValueError:
        return False


def provision_agent_application(runtime, *, user, agent, client_label, redirect_uri, scopes):
    """Privileged local pre-registration, not authorization and never an HTTP endpoint."""
    if (type(agent) is not Agent or not runtime._active or not _exact_redirect(redirect_uri)
            or not isinstance(client_label, str) or not 1 <= len(client_label) <= 80
            or not isinstance(scopes, (tuple, list)) or not scopes
            or any(type(scope) is not str or scope not in settings.OAUTH2_PROVIDER["SCOPES"] for scope in scopes)
            or len(set(scopes)) != len(scopes)
            or _projection(user.pk, agent.owner_id) is None
            or not runtime.directory.agent_enabled(agent)):
        raise ProvisioningDenied("verified owner and exact agent configuration required")
    model = get_application_model()
    try:
        agent_label = runtime.directory.owned_active_handle(owner_id=agent.owner_id, agent=agent)
        with transaction.atomic():
            if AgentBinding.objects.filter(owner_ref=agent.owner_id, agent_ref=agent.agent_id).exists():
                raise ProvisioningDenied("agent already has a registered client")
            application = model(user=user, name=client_label, client_type=model.CLIENT_PUBLIC,
                authorization_grant_type=model.GRANT_AUTHORIZATION_CODE, redirect_uris=redirect_uri,
                skip_authorization=False)
            application.full_clean()
            application.save()
            return AgentBinding.objects.create(application=application, owner=user, owner_ref=agent.owner_id,
                agent_ref=agent.agent_id, consent_label=agent_label, allowed_scopes=list(scopes))
    except (ValidationError, DatabaseError, DirectoryError, sqlite3.Error):
        raise ProvisioningDenied("registration unavailable") from None
