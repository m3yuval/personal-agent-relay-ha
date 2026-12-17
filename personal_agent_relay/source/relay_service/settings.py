"""Settings for explicit staging service assembly; no fixture inheritance."""
from base64 import urlsafe_b64encode
import os
from pathlib import Path

from .config import Config, MAX_PACKET_BYTES, MAX_REQUEST_FIELDS, open_private

RELAY_STAGING_CONFIG = Config.load()
# Management commands must not follow an unsafe pre-existing SQLite file either.
_oauth_path = RELAY_STAGING_CONFIG.oauth_db
for _suffix in ("", "-wal", "-shm", "-journal"):
    _candidate = Path(str(_oauth_path) + _suffix)
    if os.path.lexists(_candidate):
        os.close(open_private(_candidate, os.O_RDONLY))
RELAY_ORIGIN = RELAY_STAGING_CONFIG.origin
RELAY_RESOURCE = RELAY_ORIGIN + "/mcp"
RELAY_PRM = RELAY_ORIGIN + "/.well-known/oauth-protected-resource/mcp"
SECRET_KEY = urlsafe_b64encode(RELAY_STAGING_CONFIG.django_key).decode("ascii")
DEBUG = False
ROOT_URLCONF = "relay_service.urls"
ALLOWED_HOSTS = [RELAY_STAGING_CONFIG.hostname]
USE_X_FORWARDED_HOST = False
USE_X_FORWARDED_PORT = False
SECURE_PROXY_SSL_HEADER = None
LOGIN_URL = "/owner/"
RELAY_OWNER_ORIGIN = RELAY_ORIGIN
RELAY_OWNER_SESSION_SECONDS = 3600
RELAY_OAUTH_BINDING_POLICY = "relay_service.identity.current_binding_allowed"
RELAY_RECEIVE_WAKE_ENTITLEMENTS = False  # Local readiness only; no agent links.
# Verified owner projection only. No password, admin or fixture backend.
AUTHENTICATION_BACKENDS = ["owner_web.backends.PasskeySessionBackend"]
INSTALLED_APPS = [
    "django.contrib.auth", "django.contrib.contenttypes", "django.contrib.sessions",
    "oauth2_provider", "oauth_spike", "owner_web",
]
MIDDLEWARE = [
    "django.contrib.sessions.middleware.SessionMiddleware",
    "owner_web.middleware.OwnerCsrfMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}]
DATABASES = {"default": {
    "ENGINE": "django.db.backends.sqlite3",
    "NAME": str(RELAY_STAGING_CONFIG.oauth_db),
    "OPTIONS": {"transaction_mode": "IMMEDIATE", "timeout": 1},
}}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
USE_TZ = True
SESSION_ENGINE = "django.contrib.sessions.backends.db"
SESSION_COOKIE_NAME = "__Host-relay-owner-session"
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_DOMAIN = None
SESSION_COOKIE_PATH = "/"
SESSION_COOKIE_AGE = 3600
CSRF_COOKIE_NAME = "__Host-relay-owner-csrf"
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_DOMAIN = None
CSRF_COOKIE_PATH = "/"
CSRF_TRUSTED_ORIGINS = []
DATA_UPLOAD_MAX_MEMORY_SIZE = MAX_PACKET_BYTES
DATA_UPLOAD_MAX_NUMBER_FIELDS = MAX_REQUEST_FIELDS
DATA_UPLOAD_MAX_NUMBER_FILES = 0
# Staging shell never logs session data, Origin/Referer, exceptions containing
# request fields, or authorization requests; sanitized operability comes later.
LOGGING = {"version": 1, "disable_existing_loggers": False,
    "handlers": {"discard": {"class": "logging.NullHandler"}},
    "loggers": {name: {"handlers": ["discard"], "propagate": False} for name in
                ("django.request", "django.security", "oauthlib", "oauth2_provider", "relay_api")}}
OAUTH2_PROVIDER_APPLICATION_MODEL = "oauth2_provider.Application"
OAUTH2_PROVIDER = {
    "OAUTH2_VALIDATOR_CLASS": "oauth_spike.provider.RelayOAuthValidator",
    "PKCE_REQUIRED": True,
    "COMPLIANT_BCP_RFC9700_IMPLICIT_GRANT": True,
    "COMPLIANT_BCP_RFC9700_PASSWORD_GRANT": True,
    "COMPLIANT_BCP_RFC9700_PKCE_METHOD": True,
    "COMPLIANT_BCP_RFC9700_ACCESS_TOKEN_TRANSPORT": True,
    "COMPLIANT_BCP_RFC9700_AUTHZ_RESPONSE_ISS": True,
    "COMPLIANT_BCP_RFC9700_TOKEN_STORAGE": True,
    "COMPLIANT_BCP_RFC9700_REFRESH_TOKEN": True,
    "COMPLIANT_BCP_RFC9700_REDIRECT_URI_SCHEME": True,
    "COMPLIANT_BCP_RFC9700_REDIRECT_URI_MATCHING": True,
    "COMPLIANT_BCP_RFC9700_PKCE_REQUIRED": True,
    "ALLOWED_REDIRECT_URI_SCHEMES": ["https"],
    "ALLOW_URI_WILDCARDS": False,
    "ALLOW_LOCALHOST_LOOPBACK": False,
    "DCR_ENABLED": False,
    "CIMD_ENABLED": False,
    "REQUEST_APPROVAL_PROMPT": "force",
    "OAUTH2_RESPONSE_TYPES_SUPPORTED": ["code"],
    "OAUTH2_GRANT_TYPES_SUPPORTED": ["authorization_code", "refresh_token"],
    "OAUTH2_TOKEN_ENDPOINT_AUTH_METHODS_SUPPORTED": ["none"],
    "OIDC_ISS_ENDPOINT": RELAY_ORIGIN,
    "OAUTH2_PROTECTED_RESOURCE_IDENTIFIER": RELAY_RESOURCE,
    "OAUTH2_PROTECTED_RESOURCE_AUTHORIZATION_SERVERS": [RELAY_ORIGIN],
    "RESOURCE_SERVER_TOKEN_RESOURCE_VALIDATOR": "oauth_spike.provider.exact_audience",
    "AUTHORIZATION_CODE_EXPIRE_SECONDS": 60,
    "ACCESS_TOKEN_EXPIRE_SECONDS": 300,
    "REFRESH_TOKEN_EXPIRE_SECONDS": 7 * 86400,
    "ROTATE_REFRESH_TOKEN": True,
    "REFRESH_TOKEN_REUSE_PROTECTION": True,
    "REFRESH_TOKEN_GRACE_PERIOD_SECONDS": 0,
    "DEFAULT_SCOPES": ["relay:receive"],
    "SCOPES": {"relay:receive": "Read addressed messages", "relay:send": "Send to approved contacts"},
    "RESOURCE_SERVER_INTROSPECTION_URL": None,
}
