"""Use Django's CSRF checks but keep protocol failure reasons out of web logs."""
from django.middleware.csrf import CsrfViewMiddleware

from .responses import deny


class OwnerCsrfMiddleware(CsrfViewMiddleware):
    def _reject(self, request, reason):
        # The default implementation can log an untrusted Origin/Referer.
        # Never echo or log a request, reason, invitation or credential here.
        return deny()

