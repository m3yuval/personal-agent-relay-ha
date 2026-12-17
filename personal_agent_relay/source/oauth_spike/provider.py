"""Relay's binding/least-privilege hooks around Toolkit-owned OAuth protocol."""
import hashlib

from django.conf import settings
from django.utils.module_loading import import_string
from oauth2_provider.oauth2_validators import OAuth2Validator
from oauth2_provider.models import get_application_model, get_grant_model, get_refresh_token_model

from .models import AgentBinding


def exact_audience(request_uri, audiences):
    return request_uri == settings.RELAY_RESOURCE and audiences == [settings.RELAY_RESOURCE]


def active_binding(*, client_id=None, application_id=None):
    filters = {"revoked": False, "owner__is_active": True, "application__skip_authorization": False,
               "application__client_type": get_application_model().CLIENT_PUBLIC,
               "application__authorization_grant_type": get_application_model().GRANT_AUTHORIZATION_CODE}
    if client_id is not None:
        filters["application__client_id"] = client_id
    elif application_id is not None:
        filters["application_id"] = application_id
    else:
        return None
    binding = AgentBinding.objects.filter(**filters).select_related("application").first()
    policy = getattr(settings, "RELAY_OAUTH_BINDING_POLICY", None)
    if binding is not None and policy is not None and import_string(policy)(binding) is not True:
        return None
    return binding


class RelayOAuthValidator(OAuth2Validator):
    def _save_bearer_token(self, token, request, *args, **kwargs):
        # Toolkit's wrapper and RelayTokenView already hold the same SQLite
        # transaction. Recording a wake entitlement cannot outlive a failed code exchange.
        result = super()._save_bearer_token(token, request, *args, **kwargs)
        if (getattr(settings, "RELAY_RECEIVE_WAKE_ENTITLEMENTS", False)
                and request.grant_type == "authorization_code" and "refresh_token" in token
                and "relay:receive" in token.get("scope", "").split()):
            from .wake_entitlement import record_initial_receive_grant
            record_initial_receive_grant(
                binding=active_binding(application_id=request.client.pk),
                issued_refresh=token["refresh_token"],
            )
        return result

    def validate_scopes(self, client_id, scopes, client, request, *args, **kwargs):
        binding = active_binding(client_id=client_id)
        return (binding is not None and bool(scopes)
                and set(scopes).issubset(binding.allowed_scopes)
                and super().validate_scopes(client_id, scopes, client, request, *args, **kwargs))

    def validate_code(self, client_id, code, client, request, *args, **kwargs):
        if not super().validate_code(client_id, code, client, request, *args, **kwargs):
            return False
        binding = active_binding(application_id=client.pk)
        grant = get_grant_model().objects.filter(code=code, application=client).first()
        return (binding is not None and grant is not None
                and grant.user_id == binding.owner_id
                and grant.resource == [settings.RELAY_RESOURCE]
                and set(grant.scope.split()).issubset(binding.allowed_scopes))

    def validate_refresh_token(self, refresh_token, client, request, *args, **kwargs):
        binding = active_binding(application_id=client.pk)
        # Scope reuse detection to this writer/client before asking the provider
        # to consider rotating or revoking a refresh family.
        checksum = hashlib.sha256(refresh_token.encode("utf-8")).hexdigest()
        if binding is None or not get_refresh_token_model().objects.filter(
            token_checksum=checksum, application_id=client.pk, user_id=binding.owner_id,
        ).exists():
            return False
        if not super().validate_refresh_token(refresh_token, client, request, *args, **kwargs):
            return False
        refresh = getattr(request, "refresh_token_instance", None)
        return (binding is not None and request.user.pk == binding.owner_id and
                refresh is not None and refresh.resource == [settings.RELAY_RESOURCE])

    def validate_bearer_token(self, token, scopes, request):
        if not super().validate_bearer_token(token, scopes, request):
            return False
        app = request.access_token.application_id
        binding = active_binding(application_id=app)
        if (binding is None or request.access_token.user_id != binding.owner_id
                or not exact_audience(request.uri.split("?", 1)[0], request.access_token.resource)
                or not set(request.scopes).issubset(binding.allowed_scopes)):
            request.oauth2_error = {"error": "invalid_token"}
            return False
        # Set only from the stored authorization binding, never request JSON.
        request.relay_binding = binding
        return True
