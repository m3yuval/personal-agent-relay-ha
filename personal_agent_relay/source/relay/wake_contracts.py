"""Pure webhook contract formatting for Relay. This module does no I/O.

The service calls these only after resolving a live, owner-authorized
subscription (Dot) or routine (Grok). No target URLs, payloads, credentials in
bodies, or application-ACK operations are accepted or exposed here.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from enum import Enum
import base64
import hmac
import json
import re
import secrets
from types import MappingProxyType
from typing import Mapping

DOT_EVENT_NAME = "relay.message.ready"
REQUEST_TIMEOUT_SECONDS = 10
SUGGESTED_MAX_TRANSIENT_ATTEMPTS = 8
CHALLENGE_TTL_SECONDS = 60
_MAX_RETRY_SECONDS = 24 * 60 * 60
_MAX_UNIX_SECONDS = 253402300799  # 9999-12-31T23:59:59Z

_EVENT_ID = re.compile(r"[0-9a-f]{32}")
_HEADER_ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
_BEARER = re.compile(r"[A-Za-z0-9._~+/\-]{1,1024}=*")


class Vendor(Enum):
    DOT = "dot"
    GROK = "grok"


class Outcome(Enum):
    ACCEPTED = "transport_accepted"
    RETRY = "transport_retry"
    REJECTED = "transport_rejected"


@dataclass(frozen=True, slots=True)
class PreparedPost:
    body: bytes = field(repr=False)
    headers: Mapping[str, str] = field(repr=False)
    timeout_seconds: int = REQUEST_TIMEOUT_SECONDS
    method: str = "POST"
    follow_redirects: bool = False


@dataclass(frozen=True, slots=True)
class Decision:
    outcome: Outcome
    retry_after_seconds: int | None = None


def _timestamp_s(value: int) -> int:
    if type(value) is not int or not 0 <= value <= _MAX_UNIX_SECONDS:
        raise ValueError("invalid signing timestamp")
    return value


def _occurred_at(value: int) -> str:
    if type(value) is not int or value < 0:
        raise ValueError("invalid event timestamp")
    seconds, ms = divmod(value, 1000)
    if seconds > _MAX_UNIX_SECONDS:
        raise ValueError("invalid event timestamp")
    at = datetime.fromtimestamp(seconds, tz=timezone.utc).replace(microsecond=ms * 1000)
    return at.isoformat(timespec="milliseconds").removesuffix("+00:00") + "Z"


def _event_id(value: str) -> str:
    if not isinstance(value, str) or _EVENT_ID.fullmatch(value) is None:
        raise ValueError("a server-generated opaque delivery ID is required")
    return value


def _json(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def _key(secret: str) -> bytes:
    if not isinstance(secret, str) or not secret.startswith("whsec_") or len(secret) > 94:
        raise ValueError("invalid Dot signing key")
    try:
        key = base64.b64decode(secret[6:], validate=True)
    except (ValueError, TypeError):
        raise ValueError("invalid Dot signing key") from None
    if not 24 <= len(key) <= 64:
        raise ValueError("invalid Dot signing key")
    return key


def _signed_dot(
    body: bytes,
    message_id: str,
    subscription_id: str,
    signed_at: int,
    secret: str,
    previous_secret: str | None = None,
) -> PreparedPost:
    if not isinstance(subscription_id, str) or _HEADER_ID.fullmatch(subscription_id) is None:
        raise ValueError("invalid subscription identifier")
    if not isinstance(message_id, str) or _HEADER_ID.fullmatch(message_id) is None:
        raise ValueError("invalid webhook identifier")
    timestamp = str(_timestamp_s(signed_at))
    signing_input = message_id.encode("ascii") + b"." + timestamp.encode("ascii") + b"." + body
    keys = (secret,) if previous_secret is None else (secret, previous_secret)
    versions = [
        "v1," + base64.b64encode(hmac.digest(_key(k), signing_input, "sha256")).decode("ascii")
        for k in keys
    ]
    headers = MappingProxyType({
        "Content-Type": "application/json",
        "webhook-id": message_id,
        "webhook-timestamp": timestamp,
        "webhook-signature": " ".join(versions),
        "X-MCP-Subscription-Id": subscription_id,
    })
    # body is immutable and must be sent byte-for-byte, not re-serialized.
    return PreparedPost(body=body, headers=headers)


def dot_notice(
    *,
    event_id: str,
    occurred_at_ms: int,
    subscription_id: str,
    signing_secret: str,
    signed_at_seconds: int,
    previous_signing_secret: str | None = None,
) -> PreparedPost:
    """Prepare a thin MCP event with a stable ID/time and fresh attempt signature.

    The integration must advertise this name with an empty-object payload schema.
    cursor=null means this isn't protocol-level replay. Relay's pending queue
    preserves the independent 24-hour at-least-once delivery attempt window.
    """
    ref = _event_id(event_id)
    notice = _json({
        "eventId": ref,
        "name": DOT_EVENT_NAME,
        "timestamp": _occurred_at(occurred_at_ms),
        "data": {},
        "cursor": None,
    })
    return _signed_dot(
        notice, ref, subscription_id, signed_at_seconds, signing_secret, previous_signing_secret
    )


@dataclass(frozen=True, slots=True)
class Verification:
    request: PreparedPost = field(repr=False)
    challenge: str = field(repr=False)
    issued_seconds: int

    def matches(self, *, status: int, body: bytes, now_seconds: int) -> bool:
        """Check the short-lived echo; a subscription manager must consume once."""
        return echo_matches(
            expected=self.challenge, issued_seconds=self.issued_seconds,
            status=status, body=body, now_seconds=now_seconds,
        )


def echo_matches(*, expected: str, issued_seconds: int, status: int,
                 body: bytes, now_seconds: int) -> bool:
    """Pure echo check shared with durable, atomically consumed candidates."""
    if type(status) is not int or not 200 <= status <= 299:
        return False
    if type(now_seconds) is not int or not issued_seconds <= now_seconds < issued_seconds + CHALLENGE_TTL_SECONDS:
        return False
    if not isinstance(body, bytes) or len(body) > 1024:
        return False
    try:
        fields = json.loads(body, object_pairs_hook=list)
        if not isinstance(fields, list) or len(fields) != 1:
            return False
        # An object is decoded to pairs of tuples; a JSON array of lists
        # is not considered a valid protocol echo.
        pair = fields[0]
        if not isinstance(pair, tuple) or pair[0] != "challenge" or not isinstance(pair[1], str):
            return False
        return hmac.compare_digest(pair[1].encode("ascii"), expected.encode("ascii"))
    except (ValueError, UnicodeError, RecursionError):
        return False

def dot_verification(
    *, subscription_id: str, signing_secret: str, signed_at_seconds: int
) -> Verification:
    """Prepare the signed callback challenge; does not activate a subscription."""
    issued = _timestamp_s(signed_at_seconds)
    challenge = secrets.token_urlsafe(32)
    message_id = "verification_" + secrets.token_hex(16)
    payload = _json({"type": "verification", "challenge": challenge})
    post = _signed_dot(payload, message_id, subscription_id, issued, signing_secret)
    return Verification(request=post, challenge=challenge, issued_seconds=issued)


def grok_notice(*, event_id: str, routine_key: str) -> PreparedPost:
    """Prepare metadata for the actual Grok Bot routine, not the xAI model API."""
    if not isinstance(routine_key, str) or len(routine_key) > 1024 or _BEARER.fullmatch(routine_key) is None:
        raise ValueError("invalid Grok routine key")
    body = _json({"eventId": _event_id(event_id)})
    return PreparedPost(
        body=body,
        headers=MappingProxyType({
            "Content-Type": "application/json",
            "Authorization": "Bearer " + routine_key,
        }),
    )


def _retry_hint(value: str | None, now_seconds: int) -> int | None:
    if not isinstance(value, str) or len(value) > 80:
        return None
    hint = value.strip()
    if hint.isascii() and hint.isdecimal():
        # The sole 24h bound is the lifetime of a queued notice. If a later
        # hint is received, do not dispatch before expiry.
        seconds = int(hint)
    else:
        try:
            when = parsedate_to_datetime(hint)
            if when.tzinfo is None:
                return None
            seconds = int(when.timestamp()) - now_seconds
        except (TypeError, ValueError, OverflowError, OSError):
            return None
    return min(max(seconds, 0), _MAX_RETRY_SECONDS)


def classify(
    vendor: Vendor,
    status: int | None,
    *,
    now_seconds: int,
    retry_after: str | None = None,
) -> Decision:
    """Map a headers-only HTTP result; None means a transient IO failure/timeout.

    ACCEPTED is never agent execution, reply, or application acknowledgment.
    A security failure during destination validation is a separate hard stop.
    Retry policy below is Relay policy except explicit provider cases.
    """
    if not isinstance(vendor, Vendor):
        raise ValueError("invalid wake provider")
    now = _timestamp_s(now_seconds)
    if status is None:
        return Decision(Outcome.RETRY)
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError("invalid HTTP status")
    if (vendor is Vendor.DOT and 200 <= status <= 299) or (vendor is Vendor.GROK and status == 200):
        return Decision(Outcome.ACCEPTED)
    if status in {408, 425, 429} or 500 <= status <= 599:
        return Decision(Outcome.RETRY, _retry_hint(retry_after, now))
    # Includes redirects, invalid/auth/expired request, and Dot 410/413.
    # Grok non-200 2xx is not a documented accepted run.
    return Decision(Outcome.REJECTED)

