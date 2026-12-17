"""ASGI factory, no import-time app object, socket, TLS proxy or worker."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import os
import time

from .config import (ConfigurationRejected, MAX_BODY_FRAMES, MAX_BODY_SECONDS,
                     MAX_HEADER_BYTES, MAX_HTTP_HEADERS, MAX_PACKET_BYTES)
from .runtime import EventHooks, open_runtime
from .identity_context import current_runtime


async def _reject(send, status):
    body = b'{"error":"request_rejected"}'
    await send({"type": "http.response.start", "status": status, "headers": [
        (b"content-type", b"application/json"), (b"cache-control", b"no-store"),
        (b"content-length", str(len(body)).encode("ascii")),
    ]})
    await send({"type": "http.response.body", "body": body})


class StagingShell:
    def __init__(self, state, django_app, runtime):
        self.state = state
        self._django = django_app
        self.api = runtime
        self.active = True
        self._authority = state.config.authority.encode("ascii")

    async def __call__(self, scope, receive, send):
        kind = scope["type"]
        if kind == "websocket":
            await send({"type": "websocket.close", "code": 1008})
            return
        if kind != "http":
            raise ValueError("only HTTP supported by this managed staging context")
        headers = scope.get("headers", [])
        if (len(headers) > MAX_HTTP_HEADERS
                or sum(len(k) + len(v) for k, v in headers) > MAX_HEADER_BYTES
                or len(scope.get("query_string", b"")) > MAX_HEADER_BYTES):
            await _reject(send, 431)
            return
        values = {}
        for key, value in headers:
            if key.lower() in (b"host", b"content-length", b"authorization", b"origin",
                               b"content-type", b"mcp-protocol-version"):
                lower = key.lower()
                if lower in values:
                    await _reject(send, 400)
                    return
                values[lower] = value
        if scope.get("scheme") != "https" or values.get(b"host") != self._authority:
            await _reject(send, 400)
            return
        if not self.active and scope.get("path") != "/healthz":
            await _reject(send, 503)
            return
        supplied = values.get(b"content-length")
        if supplied is not None:
            if not supplied.isdigit() or len(supplied) > 10:
                await _reject(send, 400)
                return
            if int(supplied) > MAX_PACKET_BYTES:
                await _reject(send, 413)
                return
        body = bytearray()
        try:
            async with asyncio.timeout(MAX_BODY_SECONDS):
                for _ in range(MAX_BODY_FRAMES):
                    event = await receive()
                    if event["type"] == "http.disconnect":
                        return
                    if event["type"] != "http.request":
                        await _reject(send, 400)
                        return
                    chunk = event.get("body", b"")
                    if len(body) + len(chunk) > MAX_PACKET_BYTES:
                        await _reject(send, 413)
                        return
                    body.extend(chunk)
                    if not event.get("more_body", False):
                        break
                else:
                    await _reject(send, 413)
                    return
        except TimeoutError:
            await _reject(send, 408)
            return
        if supplied is not None and len(body) != int(supplied):
            await _reject(send, 400)
            return
        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        local = {**scope, "relay.staging.shell": self}
        handle = current_runtime.set(self.state if self.active else None)
        try:
            await self._django(local, bounded_receive, send)
        finally:
            current_runtime.reset(handle)


@contextmanager
def create_application(*, events: EventHooks | None = None, after_commit=None,
                       clock_ms=lambda: time.time_ns() // 1_000_000):
    """Explicit assembly for synthetic ASGI harnesses. No listener use is implied."""
    if after_commit is not None and not callable(after_commit):
        raise ConfigurationRejected("invalid optional scheduler notifier")
    from django.conf import settings
    from django.core.asgi import get_asgi_application

    if os.environ.get("DJANGO_SETTINGS_MODULE") != "relay_service.settings":
        raise ConfigurationRejected("the staging service settings module is required")
    if getattr(settings, "SETTINGS_MODULE", None) != "relay_service.settings" or settings.DEBUG:
        raise ConfigurationRejected("staging refuses preconfigured or debug Django settings")
    with open_runtime(settings.RELAY_STAGING_CONFIG, events=events, clock_ms=clock_ms) as state:
        django_app = get_asgi_application()
        from relay_api.events import EventRuntime
        from relay_api.views import Runtime

        event_runtime = None if state.hooks is None else EventRuntime(state.registry, state.hooks.verify, state.hooks.subscription_authority)
        app = StagingShell(state, django_app, Runtime(state.directory, state.core, event_runtime, after_commit))
        try:
            yield app
        finally:
            app.active = False
