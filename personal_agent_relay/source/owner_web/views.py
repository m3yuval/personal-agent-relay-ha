"""Synthetic browser-session adapter for owner Passkeys, with no default runtime."""
from __future__ import annotations

import json
import secrets
import sqlite3
from urllib.parse import urlsplit

from django.conf import settings
from django.contrib.auth import login, logout, SESSION_KEY
from django.contrib.sessions.backends.db import SessionStore, UpdateError
from django.core.exceptions import RequestDataTooBig
from django.db import DatabaseError, transaction
from django.middleware.csrf import get_token, rotate_token

from relay.owner_auth import OwnerAuth, OwnerAuthError

from .backends import OWNER_BACKEND, OwnerProjectionDenied, provision_verified_owner
from .responses import deny, owner_response

_FLOW = "relay_owner_passkey_flow"
_MAX_PACKET = 98_304


def get_owner_auth() -> OwnerAuth | None:
    """Staging injects an isolated store. There is no live default path."""
    return None


def _canonical_request(request, *, post: bool) -> bool:
    origin = settings.RELAY_OWNER_ORIGIN
    configured = urlsplit(origin)
    if (configured.scheme != "https" or not configured.netloc or configured.path
            or configured.query or configured.fragment):
        return False
    if (not request.is_secure() or request.META.get("HTTP_HOST") != configured.netloc
            or request.META.get("QUERY_STRING") or settings.SESSION_ENGINE != "django.contrib.sessions.backends.db"
            or settings.AUTHENTICATION_BACKENDS != [OWNER_BACKEND]):
        return False
    if not (settings.SESSION_COOKIE_SECURE and settings.SESSION_COOKIE_HTTPONLY
            and settings.CSRF_COOKIE_SECURE and settings.CSRF_COOKIE_HTTPONLY
            and settings.SESSION_COOKIE_PATH == settings.CSRF_COOKIE_PATH == "/"
            and settings.SESSION_COOKIE_DOMAIN is settings.CSRF_COOKIE_DOMAIN is None
            and settings.SESSION_COOKIE_SAMESITE in {"Lax", "Strict"}
            and settings.CSRF_COOKIE_SAMESITE in {"Lax", "Strict"}):
        return False
    caller = request.headers.get("Origin")
    if (post and caller != origin) or (not post and caller is not None and caller != origin):
        return False
    supplied_context = request.headers.get("Sec-Fetch-Site")
    return supplied_context in (None, "same-origin") or (not post and supplied_context == "none")


def _reply_method(allowed):
    response = deny(405)
    response["Allow"] = allowed
    return response


def bootstrap(request):
    if request.method != "GET":
        return _reply_method("GET")
    if not _canonical_request(request, post=False):
        return deny()
    return owner_response({"csrf_token": get_token(request),
                           "authenticated": request.user.is_authenticated})


def _no_duplicate_fields(pairs):
    fields = {}
    for key, value in pairs:
        if key in fields:
            raise ValueError("invalid payload")
        fields[key] = value
    return fields


def _no_constant(_):
    raise ValueError("invalid payload")


def _packet(request, keys: set):
    if request.content_type != "application/json":
        return None
    body = request.body
    if len(body) > _MAX_PACKET:
        raise RequestDataTooBig("request too large")
    data = json.loads(body.decode("utf-8"), object_pairs_hook=_no_duplicate_fields, parse_constant=_no_constant)
    if type(data) is not dict or data.keys() != keys:
        return None
    return data


def _claim_flow(request, purpose: str):
    # Reload the server-side session, not the request's stale cache. With
    # SQLite IMMEDIATE the delete is serialized; a simultaneous finish cannot
    # get a second copy. Delete before verifying any untrusted assertion.
    reference = request.session.session_key
    if not reference:
        return None
    claimed = None
    with transaction.atomic():
        stored = SessionStore(session_key=reference)
        flow = stored.get(_FLOW)
        if (SESSION_KEY not in stored and type(flow) is dict and flow.get("purpose") == purpose):
            claimed = stored.pop(_FLOW)
            stored.save(must_create=False)
            request.session = stored
    return claimed


def passkey(request, purpose: str, operation: str):
    if request.method != "POST":
        return _reply_method("POST")
    if not _canonical_request(request, post=True) or request.user.is_authenticated:
        return deny()
    if purpose not in ("register", "authenticate") or operation not in ("start", "finish"):
        return deny()
    shell = getattr(request, "scope", {}).get("relay.staging.shell")
    production_composition = getattr(settings, "RELAY_OAUTH_BINDING_POLICY", None) is not None
    if production_composition:
        auth = shell.state.owner_auth if shell is not None and shell.active else None
    else:
        auth = get_owner_auth()
    if auth is None or auth.origin != settings.RELAY_OWNER_ORIGIN:
        return deny(503)
    try:
        fields = _packet(request, ({"credential"} if operation == "finish" else
                                  ({"invitation"} if purpose == "register" else set())))
        if fields is None:
            return deny()
        if operation == "start":
            binding = secrets.token_bytes(32)
            if purpose == "register":
                ceremony = auth.start_registration(fields["invitation"], browser_binding=binding)
            else:
                ceremony = auth.start_authentication(browser_binding=binding)
            # Browser receives public WebAuthn options only. The flow ID and the
            # random binding never appear in JSON, client cookies or redirects.
            request.session[_FLOW] = {"id": ceremony.id, "binding": binding.hex(), "purpose": purpose}
            # This lifetime applies only to the anonymous staging session; the
            # WebAuthn store still enforces exact per-ceremony/invitation expiry.
            request.session.set_expiry(auth.ceremony_seconds)
            return owner_response({"publicKey": ceremony.options})
        claimed = _claim_flow(request, purpose)
        if claimed is None or type(fields["credential"]) is not dict:
            return deny()
        binding = bytes.fromhex(claimed["binding"])
        credential = fields["credential"]
        if purpose == "register":
            auth.finish_registration(claimed["id"], credential, browser_binding=binding)
            # Even valid enrollment does not create a Django user or session.
            return owner_response({"registered": True})
        owner = auth.finish_authentication(claimed["id"], credential, browser_binding=binding)
        user = provision_verified_owner(owner.id)
        if production_composition:
            from relay_service.identity import project_verified_owner
            project_verified_owner(shell.state, user=user, owner_ref=owner.id)
        # Discard every anonymous session field and rotate cookie + CSRF via
        # Django login. Never bind a session directly from registration data.
        request.session.flush()
        login(request, user, backend=OWNER_BACKEND)
        request.session.set_expiry(settings.RELAY_OWNER_SESSION_SECONDS)
        return owner_response({"authenticated": True})
    except RequestDataTooBig:
        return deny(413)
    except (OwnerAuthError, OwnerProjectionDenied, ValueError, TypeError, KeyError, RecursionError,
            DatabaseError, sqlite3.DatabaseError, UpdateError):
        return deny()



def owner_logout(request):
    """End the website session, not the separately approved agent's OAuth grant."""
    if request.method != "POST":
        return _reply_method("POST")
    if not _canonical_request(request, post=True) or not request.user.is_authenticated:
        return deny()
    try:
        if _packet(request, set()) != {}:
            return deny()
        logout(request)
        rotate_token(request)
        return owner_response({"authenticated": False})
    except RequestDataTooBig:
        return deny(413)
    except (ValueError, TypeError, KeyError, RecursionError, DatabaseError):
        return deny()
