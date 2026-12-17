"""Small local policy layer; Django OAuth Toolkit owns grant/token semantics."""
from django.conf import settings
from django.contrib.auth import SESSION_KEY as AUTH_USER_SESSION_KEY
from django.db import transaction
from django.http import JsonResponse
from django.utils import timezone
from oauth2_provider.views import AuthorizationView, RevokeTokenView, TokenView

from .provider import active_binding

_CONSENT_PARAMETERS = ("client_id", "state", "redirect_uri", "code_challenge",
                       "code_challenge_method", "response_type", "scope", "resource")


def _error(code, status=400):
    response = JsonResponse({"error": code}, status=status)
    response["Cache-Control"] = "no-store"
    return response


class OwnerConsent(AuthorizationView):
    template_name = "oauth_spike/consent.html"

    def dispatch(self, request, *args, **kwargs):
        if not request.is_secure() or not request.user.is_authenticated:
            return _error("access_denied", 403)
        if request.method not in ("GET", "POST"):
            return _error("invalid_request", 405)
        params = request.GET if request.method == "GET" else request.POST
        if request.method == "POST":
            if (getattr(settings, "RELAY_OAUTH_BINDING_POLICY", None)
                    and request.headers.get("Origin") != settings.RELAY_ORIGIN):
                return _error("access_denied", 403)
            choices = params.getlist("allow"), params.getlist("deny")
            if choices not in ((["true"], []), ([], ["true"])):
                return _error("invalid_request")
        if params.getlist("resource") != [settings.RELAY_RESOURCE]:
            return _error("invalid_target")
        if any(len(params.getlist(p)) != 1 or not params[p] for p in _CONSENT_PARAMETERS):
            return _error("invalid_request")
        if (params["code_challenge_method"] != "S256" or params["response_type"] != "code"
                or params.get("approval_prompt", "force") != "force"
                or params.get("prompt") or len(params["state"]) > 512):
            return _error("invalid_request")
        binding = active_binding(client_id=params["client_id"])
        if binding is None or binding.owner_id != request.user.pk:
            return _error("access_denied", 403)
        submitted = [params[p] if p != "scope" else sorted(params[p].split())
                     for p in _CONSENT_PARAMETERS]
        self.consent_label = binding.consent_label
        key = "relay_verified_consent"
        if request.method == "POST":
            with transaction.atomic():
                # Lock the DB-backed session for this one synthetic flow before
                # consuming it; avoid trusting a stale request.session cache if
                # two POSTs loaded cookie/session state concurrently.
                from django.contrib.sessions.backends.db import SessionStore
                session = SessionStore(session_key=request.session.session_key)
                record = session.pop(key, None)
                if (session.get(AUTH_USER_SESSION_KEY) != str(request.user.pk)
                        or not record or record["fields"] != submitted or
                        record["owner"] != request.user.pk or
                        record["binding"] != binding.pk or
                        timezone.now().timestamp() >= record["expires"]):
                    return _error("access_denied", 403)
                session.save(must_create=False)
                request.session.pop(key, None)
                return self._private_response(super().dispatch(request, *args, **kwargs))
        response = self._private_response(super().dispatch(request, *args, **kwargs))
        if response.status_code == 200 and hasattr(response, "context_data"):
            request.session[key] = {"fields": submitted, "owner": request.user.pk,
                                    "binding": binding.pk, "expires": timezone.now().timestamp() + 180}
        return response

    @staticmethod
    def _private_response(response):
        response["Cache-Control"] = "no-store"
        response["Referrer-Policy"] = "no-referrer"
        response["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        response["X-Content-Type-Options"] = "nosniff"
        return response

    def get_context_data(self, **kwargs):
        context = super().get_context_data(**kwargs)
        context["relay_agent"] = self.consent_label
        return context


def _public_tokens_only(request):
    return (request.is_secure() and request.content_type == "application/x-www-form-urlencoded"
            and not request.GET and not request.headers.get("Authorization")
            and "client_secret" not in request.POST
            and len(request.POST.getlist("client_id")) == 1)


class RelayTokenView(TokenView):
    def post(self, request, *args, **kwargs):
        if not _public_tokens_only(request):
            return _error("invalid_request")
        if request.POST.getlist("resource") != [settings.RELAY_RESOURCE]:
            return _error("invalid_target")
        if request.POST.getlist("grant_type") not in (["authorization_code"], ["refresh_token"]):
            return _error("unsupported_grant_type")
        with transaction.atomic():
            if active_binding(client_id=request.POST["client_id"]) is None:
                return _error("invalid_client", 401)
            # The outer IMMEDIATE transaction covers Toolkit code validation and
            # consumption, not only the nested token write.
            return super().post(request, *args, **kwargs)


class RelayRevokeView(RevokeTokenView):
    def post(self, request, *args, **kwargs):
        if not _public_tokens_only(request):
            return _error("invalid_request")
        with transaction.atomic():
            return super().post(request, *args, **kwargs)
