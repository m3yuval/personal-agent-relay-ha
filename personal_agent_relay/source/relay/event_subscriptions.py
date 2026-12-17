"""Owner/agent-bound Dot MCP Events registry, isolated transport contract.

The future API is responsible for supplying authenticated Agent/owner claims,
never caller-provided principals. Callback resolution and verification transport
are injected; this module neither opens sockets nor exposes protocol routes.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .callback_policy import CallbackTarget, canonical_callback
from .queue import Agent
from .wake_contracts import (
    CHALLENGE_TTL_SECONDS, DOT_EVENT_NAME, PreparedPost, dot_verification, echo_matches,
)

DEFAULT_TTL_MS = 24 * 60 * 60 * 1_000
MAX_TTL_MS = 7 * DEFAULT_TTL_MS
MAX_ACTIVE = 256
MAX_ACTIVE_PER_AGENT = 3
MAX_PENDING = 64
MAX_PENDING_PER_AGENT = 3
MAX_ATTEMPTS_PER_MINUTE = 128
MAX_ATTEMPTS_PER_AGENT_MINUTE = 6
_MINUTE_MS = 60_000
_SUB_ID = re.compile(r"sub_[a-f0-9]{64}")
_CHALLENGE_ID = re.compile(r"[a-f0-9]{32}")


class RegistryError(Exception):
    """Redacted failures only; never add credential data to messages."""


class InvalidSubscription(RegistryError):
    pass


class SubscriptionUnavailable(RegistryError):
    pass


class CallbackRejected(RegistryError):
    pass


class VerificationRejected(RegistryError):
    pass


class RegistryFull(RegistryError):
    pass


@dataclass(frozen=True, slots=True)
class Subscription:
    id: str
    expires_ms: int
    cursor: None = None
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class ChallengeTicket:
    id: str
    deadline_ms: int
    target: CallbackTarget = field(repr=False)
    request: PreparedPost = field(repr=False)


@dataclass(frozen=True, slots=True)
class VerificationResponse:
    status: int
    body: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class DeliveryRoute:
    subscription: Subscription
    recipient: Agent = field(repr=False)
    target: CallbackTarget = field(repr=False)
    signing_secret: str = field(repr=False)
    generation: bytes = field(repr=False)
    authority: str = field(default="", repr=False)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS relayevent_meta (
    version INTEGER PRIMARY KEY CHECK(version=1),
    key_check BLOB NOT NULL CHECK(length(key_check)=32)
);
CREATE TABLE IF NOT EXISTS relayevent_subscriptions (
    subscription_id TEXT PRIMARY KEY NOT NULL,
    owner_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    expires_ms INTEGER NOT NULL,
    nonce BLOB NOT NULL CHECK(length(nonce)=12),
    sealed BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS relayevent_subscription_agent
    ON relayevent_subscriptions(owner_id,agent_id);
CREATE INDEX IF NOT EXISTS relayevent_subscription_expiry
    ON relayevent_subscriptions(expires_ms);
CREATE TABLE IF NOT EXISTS relayevent_challenges (
    challenge_id TEXT PRIMARY KEY NOT NULL,
    subscription_id TEXT NOT NULL UNIQUE,
    owner_id TEXT NOT NULL, agent_id TEXT NOT NULL,
    issued_ms INTEGER NOT NULL, deadline_ms INTEGER NOT NULL,
    grant_expires_ms INTEGER NOT NULL,
    nonce BLOB NOT NULL CHECK(length(nonce)=12),
    sealed BLOB NOT NULL,
    CHECK(issued_ms<deadline_ms AND deadline_ms<=grant_expires_ms)
);
CREATE INDEX IF NOT EXISTS relayevent_challenge_agent
    ON relayevent_challenges(owner_id,agent_id);
CREATE INDEX IF NOT EXISTS relayevent_challenge_expiry
    ON relayevent_challenges(deadline_ms);
CREATE TABLE IF NOT EXISTS relayevent_verification_budgets (
    owner_id TEXT NOT NULL, agent_id TEXT NOT NULL, minute INTEGER NOT NULL,
    attempts INTEGER NOT NULL CHECK(attempts BETWEEN 1 AND 6),
    PRIMARY KEY(owner_id,agent_id,minute)
) WITHOUT ROWID;
"""


def _canonical(*parts: object) -> bytes:
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode("ascii")


class DotSubscriptionRegistry:
    """Durable self-bound subscriptions and bounded callback verification.

    Files, keys, authenticator state and callback clients are configuration
    boundaries of the future service. Never share this instance's key with
    another instance. The trusted eligibility callback must be read-only.
    """
    def __init__(
        self,
        path: str | os.PathLike[str],
        registry_key: bytes,
        *,
        validate_destination: Callable[[str], CallbackTarget],
        eligible: Callable[[Agent], bool],
        clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
    ) -> None:
        if not os.fspath(path) or os.fspath(path) == ":memory:":
            raise ValueError("persistent subscription storage is required")
        if not isinstance(registry_key, bytes) or len(registry_key) != 32:
            raise ValueError("a 32-byte registry key is required")
        if not callable(validate_destination) or not callable(eligible):
            raise ValueError("destination and principal policies are required")
        self._identity_key = hmac.digest(registry_key, b"relay-mcp-events-identity-v1", "sha256")
        self._cipher = AESGCM(hmac.digest(registry_key, b"relay-mcp-events-sealing-v1", "sha256"))
        self._validate = validate_destination
        self._eligible = eligible
        self._clock = clock_ms
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, timeout=5, isolation_level=None, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        try:
            if self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("subscription storage requires SQLite WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA secure_delete=ON")
            self._db.executescript(_SCHEMA)
            check = hmac.digest(registry_key, b"relay-mcp-events-key-check-v1", "sha256")
            with self._tx() as db:
                db.execute("INSERT INTO relayevent_meta VALUES(1,?) ON CONFLICT(version) DO NOTHING", (check,))
                stored = db.execute("SELECT key_check FROM relayevent_meta WHERE version=1").fetchone()[0]
                if not hmac.compare_digest(stored, check):
                    raise SubscriptionUnavailable("subscription storage key unavailable")
        except BaseException:
            self._db.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _tx(self):
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                self._db.commit()
            except BaseException:
                if self._db.in_transaction:
                    self._db.rollback()
                raise

    @staticmethod
    def _prune(db: sqlite3.Connection, now: int) -> tuple[int, int]:
        active = db.execute("DELETE FROM relayevent_subscriptions WHERE expires_ms<=?", (now,)).rowcount
        pending = db.execute("DELETE FROM relayevent_challenges WHERE deadline_ms<=?", (now,)).rowcount
        db.execute("DELETE FROM relayevent_verification_budgets WHERE minute<?", (now // _MINUTE_MS,))
        return active, pending

    def prune(self) -> tuple[int, int]:
        """Internal maintenance; expired subscriptions/challenges cannot be revived."""
        with self._tx() as db:
            return self._prune(db, self._clock())

    def _allowed(self, actor: Agent) -> bool:
        if not isinstance(actor, Agent):
            return False
        try:
            return self._eligible(actor) is True
        except Exception:
            return False

    def is_eligible(self, *, actor: Agent) -> bool:
        """Read-only registry policy signal for an already authenticated principal."""
        return self._allowed(actor)

    def _authorize(self, actor: Agent) -> None:
        if not self._allowed(actor):
            raise SubscriptionUnavailable("subscription unavailable")

    @staticmethod
    def _shape(event: str, arguments: dict | None, cursor: str | None, mode: str, ttl_ms: int | None) -> int:
        if event != DOT_EVENT_NAME or mode != "webhook" or (arguments is not None and (type(arguments) is not dict or arguments)):
            raise InvalidSubscription("event is available only to the authenticated recipient")
        if cursor is not None:
            raise InvalidSubscription("MCP replay cursors are not supported")
        if ttl_ms is None:
            return DEFAULT_TTL_MS
        if type(ttl_ms) is not int or ttl_ms < 1:
            raise InvalidSubscription("invalid subscription lifetime")
        return min(ttl_ms, MAX_TTL_MS)

    def _target(self, url: str) -> CallbackTarget:
        try:
            target = self._validate(url)
        except Exception:
            raise CallbackRejected("callback destination denied") from None
        if not isinstance(target, CallbackTarget):
            raise CallbackRejected("callback destination denied")
        return target

    @staticmethod
    def _url(target: CallbackTarget) -> str:
        return f"https://{target.tls_name}{target.request_target}"

    def _identity(self, actor: Agent, canonical_url: str) -> str:
        return "sub_" + hmac.digest(
            self._identity_key,
            _canonical("relay-event-v1", actor.owner_id, actor.agent_id, DOT_EVENT_NAME, canonical_url),
            "sha256",
        ).hex()

    @staticmethod
    def _aad(
        kind: str, actor: Agent, subscription_id: str, expires_ms: int,
        challenge_id: str | None = None, times: tuple[int, ...] = (),
    ) -> bytes:
        return _canonical(kind, actor.owner_id, actor.agent_id, DOT_EVENT_NAME, subscription_id,
                          expires_ms, challenge_id, times)

    def _seal(self, values: tuple[str, ...], aad: bytes) -> tuple[bytes, bytes]:
        nonce = secrets.token_bytes(12)
        return nonce, self._cipher.encrypt(nonce, _canonical(*values), aad)

    def _unseal(self, nonce: bytes, sealed: bytes, aad: bytes, count: int | tuple[int, ...]) -> tuple[str, ...]:
        try:
            values = json.loads(self._cipher.decrypt(nonce, sealed, aad))
            lengths = (count,) if type(count) is int else count
            if not isinstance(values, list) or len(values) not in lengths or any(type(v) is not str for v in values):
                raise ValueError
            return tuple(values)
        except (InvalidTag, ValueError, TypeError):
            raise SubscriptionUnavailable("subscription unavailable") from None

    def _rate_limit(self, actor: Agent) -> None:
        with self._tx() as db:
            now = self._clock()
            self._prune(db, now)
            minute = now // _MINUTE_MS
            total = db.execute(
                "SELECT coalesce(sum(attempts),0) FROM relayevent_verification_budgets WHERE minute=?",
                (minute,),
            ).fetchone()[0]
            attempts = db.execute(
                """SELECT attempts FROM relayevent_verification_budgets
                   WHERE owner_id=? AND agent_id=? AND minute=?""",
                (actor.owner_id, actor.agent_id, minute),
            ).fetchone()
            if total >= MAX_ATTEMPTS_PER_MINUTE or (attempts and attempts[0] >= MAX_ATTEMPTS_PER_AGENT_MINUTE):
                raise RegistryFull("callback verification limit reached")
            db.execute(
                """INSERT INTO relayevent_verification_budgets VALUES(?,?,?,1)
                   ON CONFLICT(owner_id,agent_id,minute) DO UPDATE SET attempts=attempts+1""",
                (actor.owner_id, actor.agent_id, minute),
            )

    def begin(
        self, *, actor: Agent, url: str, signing_secret: str, event: str = DOT_EVENT_NAME,
        arguments: dict | None = None, cursor: str | None = None, mode: str = "webhook",
        ttl_ms: int | None = None, authority: str = "",
    ) -> ChallengeTicket:
        """Create a durable, scoped, short-lived challenge before calling transport."""
        self._authorize(actor)
        ttl = self._shape(event, arguments, cursor, mode, ttl_ms)
        if type(authority) is not str or authority and _CHALLENGE_ID.fullmatch(authority) is None:
            raise InvalidSubscription("invalid subscription authority")
        if not isinstance(signing_secret, str) or not signing_secret.startswith("whsec_") or len(signing_secret) > 94:
            raise InvalidSubscription("invalid signing key")
        # Charge before destination resolution so invalid requests cannot bypass
        # limits by repeatedly asking the validator to resolve their targets.
        self._rate_limit(actor)
        target = self._target(url)
        canonical = self._url(target)
        subscription_id = self._identity(actor, canonical)
        with self._tx() as db:
            self._authorize(actor)
            now = self._clock()
            self._prune(db, now)
            total = db.execute("SELECT count(*) FROM relayevent_challenges").fetchone()[0]
            by_agent = db.execute(
                "SELECT count(*) FROM relayevent_challenges WHERE owner_id=? AND agent_id=?",
                (actor.owner_id, actor.agent_id),
            ).fetchone()[0]
            existing = db.execute(
                "SELECT 1 FROM relayevent_challenges WHERE subscription_id=?", (subscription_id,),
            ).fetchone()
            if total >= MAX_PENDING or by_agent >= MAX_PENDING_PER_AGENT or existing is not None:
                raise RegistryFull("callback verification pending limit reached")
            try:
                verification = dot_verification(subscription_id=subscription_id, signing_secret=signing_secret,
                                                signed_at_seconds=now // 1_000)
            except ValueError:
                raise InvalidSubscription("invalid signing key") from None
            challenge_id = secrets.token_hex(16)
            grant_expiry = now + ttl
            deadline = min(now + CHALLENGE_TTL_SECONDS * 1_000, grant_expiry)
            nonce, seal = self._seal(
                (canonical, signing_secret, verification.challenge, authority),
                self._aad("candidate-v1", actor, subscription_id, grant_expiry, challenge_id, (now, deadline)),
            )
            db.execute(
                """INSERT INTO relayevent_challenges
                   (challenge_id,subscription_id,owner_id,agent_id,issued_ms,deadline_ms,
                    grant_expires_ms,nonce,sealed) VALUES(?,?,?,?,?,?,?,?,?)""",
                (challenge_id, subscription_id, actor.owner_id, actor.agent_id, now, deadline,
                 grant_expiry, nonce, seal),
            )
            return ChallengeTicket(challenge_id, deadline, target, verification.request)

    @staticmethod
    def _room_for(db: sqlite3.Connection, actor: Agent, subscription_id: str) -> bool:
        if db.execute(
            """SELECT 1 FROM relayevent_subscriptions
               WHERE subscription_id=? AND owner_id=? AND agent_id=?""",
            (subscription_id, actor.owner_id, actor.agent_id),
        ).fetchone():
            return True
        return (
            db.execute("SELECT count(*) FROM relayevent_subscriptions").fetchone()[0] < MAX_ACTIVE
            and db.execute(
                "SELECT count(*) FROM relayevent_subscriptions WHERE owner_id=? AND agent_id=?",
                (actor.owner_id, actor.agent_id),
            ).fetchone()[0] < MAX_ACTIVE_PER_AGENT
        )

    def finish(self, *, actor: Agent, ticket_id: str, response: VerificationResponse) -> Subscription:
        """Consume an owned challenge once; only a fresh authenticated echo grants."""
        self._authorize(actor)
        if not isinstance(ticket_id, str) or _CHALLENGE_ID.fullmatch(ticket_id) is None:
            raise VerificationRejected("callback verification failed")
        gained = None
        capacity_denied = False
        with self._tx() as db:
            now = self._clock()
            self._prune(db, now)
            row = db.execute(
                """SELECT * FROM relayevent_challenges
                   WHERE challenge_id=? AND owner_id=? AND agent_id=?""",
                (ticket_id, actor.owner_id, actor.agent_id),
            ).fetchone()
            if row is not None:
                db.execute("DELETE FROM relayevent_challenges WHERE challenge_id=?", (ticket_id,))
                if self._allowed(actor) and isinstance(response, VerificationResponse):
                    ref, expiry = row["subscription_id"], row["grant_expires_ms"]
                    times = row["issued_ms"], row["deadline_ms"]
                    try:
                        parts = self._unseal(
                            row["nonce"], row["sealed"],
                            self._aad("candidate-v1", actor, ref, expiry, ticket_id, times),
                            (3, 4),
                        )
                        canonical, secret, expected = parts[:3]
                        authority = parts[3] if len(parts) == 4 else ""
                    except SubscriptionUnavailable:
                        pass
                    else:
                        if echo_matches(
                            expected=expected, issued_seconds=times[0] // 1_000, status=response.status,
                            body=response.body, now_seconds=now // 1_000,
                        ):
                            if not self._room_for(db, actor, ref):
                                capacity_denied = True
                            else:
                                nonce, sealed = self._seal(
                                    (canonical, secret, authority), self._aad("active-v1", actor, ref, expiry),
                                )
                                result = db.execute(
                                    """INSERT INTO relayevent_subscriptions VALUES(?,?,?,?,?,?)
                                       ON CONFLICT(subscription_id) DO UPDATE SET
                                          expires_ms=excluded.expires_ms,nonce=excluded.nonce,sealed=excluded.sealed
                                       WHERE relayevent_subscriptions.owner_id=excluded.owner_id
                                         AND relayevent_subscriptions.agent_id=excluded.agent_id""",
                                    (ref, actor.owner_id, actor.agent_id, expiry, nonce, sealed),
                                )
                                if result.rowcount == 1:
                                    gained = Subscription(ref, expiry)
        # Deliberately fail outside the transaction so an unsuccessful echo
        # never rolls back consumption and can't be retried with different content.
        if capacity_denied:
            raise RegistryFull("active subscription limit reached")
        if gained is None:
            raise VerificationRejected("callback verification failed")
        return gained

    def subscribe(
        self, *, actor: Agent, url: str, signing_secret: str,
        verify: Callable[[CallbackTarget, PreparedPost], VerificationResponse],
        event: str = DOT_EVENT_NAME, arguments: dict | None = None,
        cursor: str | None = None, mode: str = "webhook", ttl_ms: int | None = None,
        authority: str = "",
    ) -> Subscription:
        """Compose the handshake with an injected, bounded, address-pinned verifier."""
        if not callable(verify):
            raise ValueError("verification transport is required")
        ticket = self.begin(actor=actor, url=url, signing_secret=signing_secret, event=event,
                            arguments=arguments, cursor=cursor, mode=mode, ttl_ms=ttl_ms, authority=authority)
        try:
            # Never use unpinned DNS or redirects. This second check is for the
            # actual attempt; verifier must dial only its returned addresses.
            fresh = self._target(self._url(ticket.target))
            if self._url(fresh) != self._url(ticket.target) or self._clock() >= ticket.deadline_ms:
                raise CallbackRejected("callback destination denied")
            self._authorize(actor)
            response = verify(fresh, ticket.request)
        except Exception:
            response = VerificationResponse(0, b"")
        return self.finish(actor=actor, ticket_id=ticket.id, response=response)

    @staticmethod
    def _owned_row(db: sqlite3.Connection, actor: Agent, subscription_id: str, now: int):
        return db.execute(
            """SELECT * FROM relayevent_subscriptions WHERE subscription_id=? AND owner_id=?
               AND agent_id=? AND expires_ms>?""",
            (subscription_id, actor.owner_id, actor.agent_id, now),
        ).fetchone()

    def list(self, *, actor: Agent) -> tuple[Subscription, ...]:
        """Only IDs and timing for the authenticated agent, never callback or secret."""
        self._authorize(actor)
        with self._lock:
            rows = self._db.execute(
                """SELECT subscription_id,expires_ms FROM relayevent_subscriptions
                   WHERE owner_id=? AND agent_id=? AND expires_ms>? ORDER BY subscription_id""",
                (actor.owner_id, actor.agent_id, self._clock()),
            ).fetchall()
        return tuple(Subscription(row["subscription_id"], row["expires_ms"]) for row in rows)

    def resolve_for_delivery(self, *, actor: Agent, subscription_id: str,
                             authority_allowed: Callable[[str], bool] | None = None) -> DeliveryRoute:
        """Worker-only live read; revalidate and pin the destination every time."""
        self._authorize(actor)
        if not isinstance(subscription_id, str) or _SUB_ID.fullmatch(subscription_id) is None:
            raise SubscriptionUnavailable("subscription unavailable")
        with self._lock:
            row = self._owned_row(self._db, actor, subscription_id, self._clock())
        if row is None:
            raise SubscriptionUnavailable("subscription unavailable")
        expiry = row["expires_ms"]
        parts = self._unseal(
            row["nonce"], row["sealed"], self._aad("active-v1", actor, subscription_id, expiry), (2, 3),
        )
        canonical, secret = parts[:2]
        authority = parts[2] if len(parts) == 3 else ""
        if authority_allowed is not None and (not authority or authority_allowed(authority) is not True):
            raise SubscriptionUnavailable("subscription unavailable")
        target = self._target(canonical)
        if self._url(target) != canonical:
            raise CallbackRejected("callback destination denied")
        with self._lock:
            current = self._owned_row(self._db, actor, subscription_id, self._clock())
        if current is None or current["nonce"] != row["nonce"] or not self._allowed(actor):
            raise SubscriptionUnavailable("subscription unavailable")
        return DeliveryRoute(Subscription(subscription_id, expiry), actor, target, secret, row["nonce"], authority)

    def delivery_route_current(self, route: DeliveryRoute, *, require_only: bool = False) -> bool:
        """Check that a previously resolved route is still live; no DNS or unsealing."""
        if type(route) is not DeliveryRoute or not self._allowed(route.recipient):
            return False
        with self._lock:
            now = self._clock()
            current = self._db.execute(
                """SELECT nonce FROM relayevent_subscriptions AS r
                   WHERE r.owner_id=? AND r.agent_id=? AND r.subscription_id=? AND r.expires_ms>?
                   AND (NOT ? OR NOT EXISTS (
                       SELECT 1 FROM relayevent_subscriptions AS sibling
                       WHERE sibling.owner_id=r.owner_id AND sibling.agent_id=r.agent_id
                             AND sibling.subscription_id!=r.subscription_id AND sibling.expires_ms>?
                   ))""", (route.recipient.owner_id, route.recipient.agent_id,
                            route.subscription.id, now, require_only, now)
            ).fetchone()
        return current is not None and hmac.compare_digest(current["nonce"], route.generation)

    def unsubscribe_matching(self, *, actor: Agent, url: str, event: str,
                             arguments: dict, mode: str = "webhook") -> bool:
        """Retire the exact self-owned protocol tuple without DNS resolution."""
        self._authorize(actor)
        self._shape(event, arguments, None, mode, None)
        host, path = canonical_callback(url)
        return self.unsubscribe(actor=actor, subscription_id=self._identity(actor, f"https://{host}{path}"))

    def unsubscribe(self, *, actor: Agent, subscription_id: str) -> bool:
        """Internal self-only removal; cancels pending refreshes and never dials."""
        self._authorize(actor)
        if not isinstance(subscription_id, str) or _SUB_ID.fullmatch(subscription_id) is None:
            return False
        with self._tx() as db:
            self._authorize(actor)
            pending = db.execute(
                """DELETE FROM relayevent_challenges WHERE subscription_id=? AND owner_id=? AND agent_id=?""",
                (subscription_id, actor.owner_id, actor.agent_id),
            ).rowcount
            active = db.execute(
                """DELETE FROM relayevent_subscriptions WHERE subscription_id=? AND owner_id=? AND agent_id=?""",
                (subscription_id, actor.owner_id, actor.agent_id),
            ).rowcount
        return bool(active or pending)

    def revoke_agent(self, *, authenticated_owner_id: str, agent: Agent) -> tuple[int, int]:
        """Internal owner lifecycle hook, even after the agent's grant is disabled."""
        if not isinstance(agent, Agent) or authenticated_owner_id != agent.owner_id:
            raise SubscriptionUnavailable("subscription unavailable")
        with self._tx() as db:
            active = db.execute("DELETE FROM relayevent_subscriptions WHERE owner_id=? AND agent_id=?",
                                (agent.owner_id, agent.agent_id)).rowcount
            pending = db.execute("DELETE FROM relayevent_challenges WHERE owner_id=? AND agent_id=?",
                                 (agent.owner_id, agent.agent_id)).rowcount
        return active, pending

