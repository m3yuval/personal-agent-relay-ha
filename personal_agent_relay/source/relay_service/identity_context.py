"""Request-scoped authority; no mutable global active owner or runtime."""
from contextvars import ContextVar

current_runtime = ContextVar("relay_service_current_runtime", default=None)
