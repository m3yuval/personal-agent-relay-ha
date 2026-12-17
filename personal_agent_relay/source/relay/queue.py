"""Private 1:1 delivery queue for Personal Agent Relay.

The HTTP/agent layer authenticates callers and creates Agent instances from
server-side identity, never from principal fields supplied by clients. The
worker-only methods are not agent endpoints. A transport HTTP 2xx is not an
application acknowledgment.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from hmac import digest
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

TTL_MS = 24 * 60 * 60 * 1_000
MAX_BODY_BYTES = 16 * 1024
MAX_PENDING = 10_000
MAX_PER_SENDER = 100
_ID = re.compile(r"[A-Za-z0-9_-]{1,96}")
_DELIVERY_ID = re.compile(r"[0-9a-f]{32}")


class QueueError(Exception):
    """An error suitable for mapping to an API status without a message body."""


class NotFound(QueueError):
    """Missing, inaccessible, or (for payload reads) no longer pending."""


class ConsentRequired(QueueError):
    """The pair is not currently approved."""


class IdempotencyConflict(QueueError):
    """An existing key cannot be repurposed."""


class QueueFull(QueueError):
    """A pending-content quota has been reached."""


class QueueCorrupt(QueueError):
    """Queue ciphertext could not be authenticated."""


def _id(value: str) -> str:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise ValueError("invalid identifier")
    return value


def _delivery_id(value: str) -> str:
    if not isinstance(value, str) or _DELIVERY_ID.fullmatch(value) is None:
        raise NotFound("delivery not found")
    return value


def _canonical(*parts: object) -> bytes:
    return json.dumps(parts, ensure_ascii=True, separators=(",", ":")).encode("ascii")


@dataclass(frozen=True, slots=True, order=True)
class Agent:
    owner_id: str
    agent_id: str

    def __post_init__(self) -> None:
        _id(self.owner_id)
        _id(self.agent_id)


@dataclass(frozen=True, slots=True)
class Receipt:
    delivery_id: str
    state: str
    created_ms: int
    expires_ms: int
    finished_ms: int | None


@dataclass(frozen=True, slots=True)
class SendResult:
    receipt: Receipt
    enqueued: bool


@dataclass(frozen=True, slots=True)
class Delivery:
    receipt: Receipt
    sender: Agent
    body: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class PendingEvent:
    """Internal push-worker routing metadata; contains no message text."""
    receipt: Receipt
    recipient: Agent


_SCHEMA = """
CREATE TABLE IF NOT EXISTS relayq_messages (
    delivery_id TEXT PRIMARY KEY NOT NULL,
    sender_owner TEXT NOT NULL,
    sender_agent TEXT NOT NULL,
    recipient_owner TEXT NOT NULL,
    recipient_agent TEXT NOT NULL,
    client_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'expired')),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    finished_ms INTEGER,
    nonce BLOB,
    ciphertext BLOB,
    UNIQUE (sender_owner, sender_agent, client_key),
    CHECK (expires_ms = created_ms + 86400000),
    CHECK ((state = 'pending' AND finished_ms IS NULL
            AND nonce IS NOT NULL AND length(nonce) = 12 AND ciphertext IS NOT NULL)
           OR (state != 'pending' AND finished_ms IS NOT NULL
               AND nonce IS NULL AND ciphertext IS NULL))
);
CREATE INDEX IF NOT EXISTS relayq_pending_expiry ON relayq_messages(expires_ms)
    WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS relayq_pending_sender
    ON relayq_messages(sender_owner, sender_agent) WHERE state = 'pending';
"""


class PrivateQueue:
    """SQLite-backed delivery store; one master key per Relay instance.

    `accepted(sender, recipient)` is mandatory, fail-closed and must be a fast
    side-effect-free check against current contact/block state. It must not call
    back into this queue. If contact and queue tables share one database and
    strict serialization against a concurrent block is needed, evaluate that
    policy in the same transaction at the integration layer.

    File-backed use is WAL + FULL synchronous. Put database and key in a private
    local directory; provision the random 32-byte master key outside this class
    and never replace it while pending data exists. Ack/expiry clears logical
    payload columns. It does not erase prior WAL snapshots, filesystem history,
    recipient copies, or backups. The instance key is not end-to-end encryption.
    """
    def __init__(
        self,
        path: str | os.PathLike[str],
        master_key: bytes,
        accepted: Callable[[Agent, Agent], bool],
        *,
        clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
        max_pending: int = MAX_PENDING,
        max_per_sender: int = MAX_PER_SENDER,
    ) -> None:
        if not isinstance(master_key, bytes) or len(master_key) != 32:
            raise ValueError("a 32-byte master key is required")
        if not callable(accepted):
            raise ValueError("a contact policy is required")
        if not 1 <= max_per_sender <= max_pending <= MAX_PENDING:
            raise ValueError("invalid pending quotas")
        self._master_key = master_key
        self._accepted = accepted
        self._clock_ms = clock_ms
        self._max_pending = max_pending
        self._max_per_sender = max_per_sender
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, timeout=5, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if os.fspath(path) != ":memory:" and mode.lower() != "wal":
                raise RuntimeError("a persistent relay queue requires SQLite WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.execute("PRAGMA secure_delete=ON")
            self._db.executescript(_SCHEMA)
        except BaseException:
            self._db.close()
            raise

    def close(self) -> None:
        with self._lock:
            self._db.close()

    @contextmanager
    def _transaction(self):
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
    def _pair(row: sqlite3.Row) -> tuple[Agent, Agent]:
        return (
            Agent(row["sender_owner"], row["sender_agent"]),
            Agent(row["recipient_owner"], row["recipient_agent"]),
        )

    @staticmethod
    def _receipt(row: sqlite3.Row) -> Receipt:
        return Receipt(
            row["delivery_id"], row["state"], row["created_ms"], row["expires_ms"],
            row["finished_ms"],
        )

    @staticmethod
    def _expire(db: sqlite3.Connection, now: int) -> int:
        return db.execute(
            """UPDATE relayq_messages SET state='expired', finished_ms=?,
               nonce=NULL, ciphertext=NULL WHERE state='pending' AND expires_ms<=?""",
            (now, now),
        ).rowcount

    def _cipher(self, sender: Agent, recipient: Agent) -> AESGCM:
        a, b = sorted((sender, recipient))
        # RFC 2104 HMAC-SHA256 used as a domain-separated PRF on a random key.
        key = digest(self._master_key, _canonical(
            "relay-message-aes256gcm-v1", a.owner_id, a.agent_id, b.owner_id, b.agent_id,
        ), "sha256")
        return AESGCM(key)

    @staticmethod
    def _aad(delivery_id: str, sender: Agent, recipient: Agent, key: str, created: int, expiry: int) -> bytes:
        return _canonical(
            "relay-message-aad-v1", delivery_id, sender.owner_id, sender.agent_id,
            recipient.owner_id, recipient.agent_id, key, created, expiry,
        )

    def _decrypt(self, row: sqlite3.Row, sender: Agent, recipient: Agent) -> bytes:
        aad = self._aad(
            row["delivery_id"], sender, recipient, row["client_key"],
            row["created_ms"], row["expires_ms"],
        )
        try:
            return self._cipher(sender, recipient).decrypt(row["nonce"], row["ciphertext"], aad)
        except InvalidTag:
            raise QueueCorrupt("delivery integrity check failed") from None

    def _allowed(self, sender: Agent, recipient: Agent) -> bool:
        # Strict boolean avoids mistakenly trusting a truthy placeholder.
        return sender != recipient and self._accepted(sender, recipient) is True

    def send(self, *, sender: Agent, recipient: Agent, client_key: str, body: str) -> SendResult:
        """Accept one UTF-8 message, de-duplicating within the authenticated sender."""
        key = _id(client_key)
        if not isinstance(body, str) or not 1 <= len(body) <= MAX_BODY_BYTES:
            raise ValueError("invalid message size")
        try:
            payload = body.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("message must be valid UTF-8") from None
        if len(payload) > MAX_BODY_BYTES:
            raise ValueError("invalid message size")

        with self._transaction() as db:
            now = self._clock_ms()
            self._expire(db, now)
            row = db.execute(
                """SELECT * FROM relayq_messages
                   WHERE sender_owner=? AND sender_agent=? AND client_key=?""",
                (sender.owner_id, sender.agent_id, key),
            ).fetchone()
            if row is not None:
                if self._pair(row)[1] != recipient:
                    raise IdempotencyConflict("idempotency key already used")
                # After deletion the body cannot be compared; the key is still
                # consumed and a replay never replaces or wakes the delivery.
                if row["state"] == "pending" and self._decrypt(row, sender, recipient) != payload:
                    raise IdempotencyConflict("idempotency key already used")
                return SendResult(self._receipt(row), enqueued=False)

            if not self._allowed(sender, recipient):
                raise ConsentRequired("contact approval required")
            queued = db.execute(
                "SELECT count(*) FROM relayq_messages WHERE state='pending'"
            ).fetchone()[0]
            by_sender = db.execute(
                """SELECT count(*) FROM relayq_messages WHERE state='pending'
                   AND sender_owner=? AND sender_agent=?""",
                (sender.owner_id, sender.agent_id),
            ).fetchone()[0]
            if queued >= self._max_pending or by_sender >= self._max_per_sender:
                raise QueueFull("pending delivery quota exceeded")

            delivery_id = secrets.token_hex(16)
            expires = now + TTL_MS
            nonce = secrets.token_bytes(12)
            ciphertext = self._cipher(sender, recipient).encrypt(
                nonce, payload, self._aad(delivery_id, sender, recipient, key, now, expires),
            )
            db.execute(
                """INSERT INTO relayq_messages
                   (delivery_id,sender_owner,sender_agent,recipient_owner,recipient_agent,
                    client_key,state,created_ms,expires_ms,nonce,ciphertext)
                   VALUES (?,?,?,?,?,?,'pending',?,?,?,?)""",
                (delivery_id, sender.owner_id, sender.agent_id, recipient.owner_id,
                 recipient.agent_id, key, now, expires, nonce, ciphertext),
            )
            return SendResult(Receipt(delivery_id, "pending", now, expires, None), enqueued=True)

    def pending_sender(self, *, recipient: Agent, delivery_id: str) -> Agent | None:
        """Worker-only routing check; no ciphertext read and no body decryption."""
        pending = self.pending_metadata(recipient=recipient, delivery_id=delivery_id)
        return None if pending is None else pending[0]

    def pending_metadata(self, *, recipient: Agent, delivery_id: str) -> tuple[Agent, Receipt] | None:
        """Internal: select routing and timing fields without selecting ciphertext."""
        ref = _delivery_id(delivery_id)
        with self._lock:
            row = self._db.execute(
                """SELECT sender_owner,sender_agent,recipient_owner,recipient_agent,
                          delivery_id,state,created_ms,expires_ms,finished_ms
                   FROM relayq_messages WHERE delivery_id=? AND state='pending'
                   AND expires_ms>? AND recipient_owner=? AND recipient_agent=?""",
                (ref, self._clock_ms(), recipient.owner_id, recipient.agent_id),
            ).fetchone()
        if row is None:
            return None
        sender, _ = self._pair(row)
        return (sender, self._receipt(row)) if self._allowed(sender, recipient) else None

    def fetch(self, *, recipient: Agent, delivery_id: str) -> Delivery:
        """Retrieve pending content only as the authenticated recipient."""
        ref = _delivery_id(delivery_id)
        result = None
        with self._transaction() as db:
            self._expire(db, self._clock_ms())
            row = db.execute(
                """SELECT * FROM relayq_messages WHERE delivery_id=? AND state='pending'
                   AND recipient_owner=? AND recipient_agent=?""",
                (ref, recipient.owner_id, recipient.agent_id),
            ).fetchone()
            if row is not None:
                sender, _ = self._pair(row)
                if self._allowed(sender, recipient):
                    body = self._decrypt(row, sender, recipient).decode("utf-8")
                    result = Delivery(self._receipt(row), sender, body)
        if result is None:
            raise NotFound("delivery not found")
        return result

    def acknowledge(self, *, recipient: Agent, delivery_id: str) -> Receipt:
        """Commit the recipient's app-level receipt; repeated acks are replay-safe."""
        ref = _delivery_id(delivery_id)
        result = None
        with self._transaction() as db:
            now = self._clock_ms()
            self._expire(db, now)
            row = db.execute(
                """SELECT * FROM relayq_messages WHERE delivery_id=?
                   AND recipient_owner=? AND recipient_agent=?""",
                (ref, recipient.owner_id, recipient.agent_id),
            ).fetchone()
            if row is not None:
                if row["state"] == "pending":
                    sender, _ = self._pair(row)
                    if self._allowed(sender, recipient):
                        db.execute(
                            """UPDATE relayq_messages SET state='delivered', finished_ms=?,
                               nonce=NULL,ciphertext=NULL WHERE delivery_id=?""",
                            (now, ref),
                        )
                        result = Receipt(ref, "delivered", row["created_ms"], row["expires_ms"], now)
                else:
                    result = self._receipt(row)
        if result is None:
            raise NotFound("delivery not found")
        return result

    def status(self, *, sender: Agent, delivery_id: str) -> Receipt:
        """Look up status only as the authenticated sender."""
        ref = _delivery_id(delivery_id)
        with self._transaction() as db:
            self._expire(db, self._clock_ms())
            row = db.execute(
                """SELECT delivery_id,state,created_ms,expires_ms,finished_ms
                   FROM relayq_messages WHERE delivery_id=?
                   AND sender_owner=? AND sender_agent=?""",
                (ref, sender.owner_id, sender.agent_id),
            ).fetchone()
        if row is None:
            raise NotFound("delivery not found")
        return self._receipt(row)

    def expire_due(self) -> int:
        """Internal: run at startup and from a timer, even when nobody is online."""
        with self._transaction() as db:
            return self._expire(db, self._clock_ms())

    def next_expiry_ms(self) -> int | None:
        """Internal: find the next expiry for an in-process timer, not a poller."""
        with self._lock:
            return self._db.execute(
                "SELECT min(expires_ms) FROM relayq_messages WHERE state='pending'"
            ).fetchone()[0]

    def recover_pending(self) -> tuple[PendingEvent, ...]:
        """Internal: recover push events after restart, including retried deliveries.

        Bounded by the pending quota when a single queue configuration is used.
        Dispatchers must re-check recipient and current approved contact on fetch,
        and must not consider an event posted successfully to be an acknowledgment.
        """
        with self._transaction() as db:
            self._expire(db, self._clock_ms())
            rows = db.execute(
                """SELECT delivery_id,state,created_ms,expires_ms,finished_ms,
                   sender_owner,sender_agent,recipient_owner,recipient_agent
                   FROM relayq_messages WHERE state='pending' ORDER BY created_ms,delivery_id
                   LIMIT ?""",
                (MAX_PENDING,),
            ).fetchall()
            return tuple(
                PendingEvent(self._receipt(row), recipient)
                for row in rows
                for sender, recipient in (self._pair(row),)
                if self._allowed(sender, recipient)
            )

