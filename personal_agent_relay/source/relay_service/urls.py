"""Guarded owner, OAuth, Relay, and readiness routes; no test probe or admin."""
from django.http import HttpResponse, JsonResponse
from django.urls import include, path
from django.views.decorators.csrf import csrf_exempt

from oauth_spike.urls import provider
from relay_api.views import RelayTools


def _shell(request):
    return getattr(request, "scope", {}).get("relay.staging.shell")


def _runtime(request):
    shell = _shell(request)
    return shell.api if shell is not None and shell.active else None


@csrf_exempt  # Safe: only static GET/HEAD status; all mutations are rejected.
def health(request):
    if request.method not in ("GET", "HEAD"):
        denied = HttpResponse(status=405)
        denied["Allow"] = "GET, HEAD"
        denied["Cache-Control"] = "no-store"
        return denied
    shell = _shell(request)
    ok = shell is not None and shell.active and shell.state.ready()
    reply = JsonResponse({"status": "ok" if ok else "unavailable"}, status=200 if ok else 503)
    reply["Cache-Control"] = "no-store"
    return reply


urlpatterns = [
    path("", include((provider, "oauth2_provider"), namespace="oauth2_provider")),
    path("", include("owner_web.urls")),
    path("mcp", RelayTools.as_view(runtime_provider=_runtime)),
    path("healthz", health),
]
