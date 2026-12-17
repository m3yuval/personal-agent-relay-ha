"""OpenAI webhook-only Events extension for the guarded legacy MCP adapter."""
from __future__ import annotations

from base64 import b64decode
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from relay.callback_policy import CallbackTarget, InvalidCallback, canonical_callback
from relay.event_subscriptions import (
    CallbackRejected, DotSubscriptionRegistry, InvalidSubscription, RegistryFull,
    SubscriptionUnavailable, VerificationRejected, VerificationResponse,
)
from relay.queue import Agent
from relay.wake_contracts import DOT_EVENT_NAME, PreparedPost

EVENT_METHODS = frozenset({"events/list", "events/subscribe", "events/unsubscribe"})
EVENT_SCOPE = "relay:receive"
# OpenAI's documented integration code, not the renumbered general draft code.
_CALLBACK_ERROR = -32015


class EventRPCError(Exception):
    def __init__(self, code: int, message: str, details: dict | None = None):
        super().__init__(message)
        self.code, self.message, self.details = code, message, details


def _invalid():
    return EventRPCError(-32602, "Invalid event params")


def _catalog():
    def empty():
        return {"type": "object", "properties": {}, "additionalProperties": False}
    return {"events": [{
        "name": DOT_EVENT_NAME,
        "description": "A new Relay message is ready for this authenticated agent.",
        "delivery": ["webhook"],
        "inputSchema": empty(),
        "payloadSchema": empty(),
    }]}


def _valid_secret(secret):
    if not isinstance(secret, str) or len(secret) > 94 or not secret.startswith("whsec_"):
        return False
    try:
        return 24 <= len(b64decode(secret[6:], validate=True)) <= 64
    except (ValueError, TypeError):
        return False


def _parse(method, params):
    common = {"name", "arguments", "delivery", "_meta"}
    optional = {"cursor", "ttlMs"} if method == "events/subscribe" else set()
    if params.keys() - (common | optional) or type(params.get("_meta", {})) is not dict:
        raise _invalid()
    event = params.get("name")
    if not isinstance(event, str) or not event or len(event) > 128:
        raise _invalid()
    if event != DOT_EVENT_NAME:
        raise EventRPCError(-32023, "Not found", {"kind": "event"})
    arguments = params.get("arguments")
    delivery = params.get("delivery")
    if type(arguments) is not dict or arguments or type(delivery) is not dict:
        raise _invalid()
    permitted = ({"mode", "url", "secret"} if method == "events/subscribe" else {"mode", "url"})
    if delivery.keys() - permitted:
        raise _invalid()
    mode = delivery.get("mode", "webhook" if method == "events/unsubscribe" else None)
    if not isinstance(mode, str):
        raise _invalid()
    if mode != "webhook":
        raise EventRPCError(-32026, "Unsupported delivery mode", {"feature": "deliveryMode"})
    url = delivery.get("url")
    try:
        canonical_callback(url)
    except InvalidCallback:
        raise _invalid() from None
    if method == "events/unsubscribe":
        return event, arguments, url, mode, None, None
    secret = delivery.get("secret")
    ttl = params.get("ttlMs")
    cursor = params.get("cursor")
    if not _valid_secret(secret) or (ttl is not None and (type(ttl) is not int or ttl < 1)):
        raise _invalid()
    if cursor is not None:
        if not isinstance(cursor, str):
            raise _invalid()
        raise EventRPCError(-32026, "Replay is not supported", {"feature": "cursor"})
    return event, arguments, url, mode, secret, ttl


@dataclass(frozen=True)
class EventRuntime:
    registry: DotSubscriptionRegistry = field(repr=False)
    verify: Callable[[CallbackTarget, PreparedPost], VerificationResponse] = field(repr=False)
    subscription_authority: Callable[[Agent, int], str | None] | None = field(default=None, repr=False)

    def __post_init__(self):
        if (not isinstance(self.registry, DotSubscriptionRegistry) or not callable(self.verify)
                or self.subscription_authority is not None and not callable(self.subscription_authority)):
            raise ValueError("configured registry and proof transport required")

    def call(self, method: str, actor: Agent, params: dict, current_receive_grant: Callable[[], bool],
             *, access_pk: int | None = None):
        # No thread, network client, provider secrets, or default runtime is created here.
        if method == "events/list":
            if (params.keys() - {"_meta", "cursor"} or params.get("cursor") is not None
                    or type(params.get("_meta", {})) is not dict):
                raise _invalid()
            return _catalog()
        event, arguments, url, mode, secret, ttl = _parse(method, params)
        lost_grant = False
        authority = ""
        if method == "events/subscribe" and self.subscription_authority is not None:
            authority = self.subscription_authority(actor, access_pk)
            if not authority:
                raise EventRPCError(-32024, "Forbidden")

        def still_delegated():
            return (current_receive_grant() and (not authority or
                 self.subscription_authority(actor, access_pk) == authority))

        def checked_proof(target, request):
            nonlocal lost_grant
            # Re-authenticate before sending a challenge and before accepting its answer.
            if not still_delegated():
                lost_grant = True
                return VerificationResponse(0, b"")
            response = self.verify(target, request)
            if not still_delegated():
                lost_grant = True
                return VerificationResponse(0, b"")
            return response

        try:
            if method == "events/unsubscribe":
                self.registry.unsubscribe_matching(actor=actor, url=url, event=event,
                                                   arguments=arguments, mode=mode)
                # Do not distinguish absent from someone else's matching tuple.
                return {}
            if method != "events/subscribe":
                raise _invalid()
            subscription = self.registry.subscribe(actor=actor, url=url, signing_secret=secret,
                verify=checked_proof, event=event, arguments=arguments, cursor=None, mode=mode,
                ttl_ms=ttl, authority=authority)
        except (InvalidSubscription, InvalidCallback):
            raise _invalid() from None
        except SubscriptionUnavailable:
            raise EventRPCError(-32024, "Forbidden") from None
        except RegistryFull:
            raise EventRPCError(-32025, "Resource exhausted", {"limit": "subscriptions"}) from None
        except (CallbackRejected, VerificationRejected):
            if lost_grant:
                raise EventRPCError(-32024, "Forbidden") from None
            # Fixed category only. No URL, resolver, raw status/body, or callback secret.
            raise EventRPCError(_CALLBACK_ERROR, "CallbackEndpointError",
                                {"reason": "challenge_failed"}) from None
        seconds, millis = divmod(subscription.expires_ms, 1000)
        expiration = datetime.fromtimestamp(seconds, timezone.utc).replace(microsecond=millis*1000)
        return {"id": subscription.id, "refreshBefore": expiration.isoformat(
                timespec="milliseconds").replace("+00:00", "Z"),
                "cursor": subscription.cursor, "truncated": subscription.truncated}
