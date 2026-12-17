"""First-party owner onboarding page and fixed local assets; no new runtime."""
from importlib.resources import files

from django.http import HttpResponse
from django.shortcuts import render

from .responses import deny
from .views import _canonical_request, _reply_method

_ASSETS = {
    "owner.css": "text/css; charset=utf-8",
    "owner_page.mjs": "text/javascript; charset=utf-8",
    "passkey_helpers.mjs": "text/javascript; charset=utf-8",
}


def _private_ui(response):
    response["Cache-Control"] = "no-store"
    response["Content-Security-Policy"] = (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
    )
    response["Referrer-Policy"] = "no-referrer"
    response["X-Content-Type-Options"] = "nosniff"
    response["Cross-Origin-Resource-Policy"] = "same-origin"
    response["Permissions-Policy"] = "publickey-credentials-get=(self), publickey-credentials-create=(self)"
    return response


def owner_page(request):
    if request.method != "GET":
        return _reply_method("GET")
    if not _canonical_request(request, post=False):
        return deny()
    return _private_ui(render(request, "owner_web/onboard.html", {
        "owner_authenticated": request.user.is_authenticated,
    }))


def owner_asset(request, asset):
    if request.method != "GET":
        return _reply_method("GET")
    if not _canonical_request(request, post=False):
        return deny()
    mime = _ASSETS.get(asset)
    if mime is None:
        return deny(404)
    body = files("owner_web").joinpath("static", "owner_web", asset).read_bytes()
    return _private_ui(HttpResponse(body, content_type=mime))

