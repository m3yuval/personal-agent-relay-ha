"""Durable, metadata-only push scheduling for Personal Agent Relay.

No networking, credentials, payload storage, or provider dependencies. Integrate
the injected policy and delivery callbacks with the authenticated Relay service.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
import os
import re
import secrets
import sqlite3
import threading
import time
from typing import Callable

_DAY_MS = 86_400_000
_MAX_ACTIVE = 10_000
_IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,96}")


@dataclass(frozen=True, slots=True)
class JobKey:
    event_id: str
    recipient_owner: str
    recipient_agent: str

    def __post_init__(self) -> None:
        for value in (self.event_id, self.recipient_owner, self.recipient_agent):
            if not isinstance(value, str) or _IDENTIFIER.fullmatch(value) is None:
                raise ValueError("invalid push job identifier")

    def sql(self) -> tuple[str, str, str]:
        return self.event_id, self.recipient_owner, self.recipient_agent


@dataclass(frozen=True, slots=True)
class JobStatus:
    key: JobKey
    state: str
    attempts: int
    expires_ms: int
    due_ms: int | None
    lease_until_ms: int | None
    last_outcome: str | None


@dataclass(frozen=True, slots=True)
class Lease:
    status: JobStatus
    token: str = field(repr=False)


class TransportResult(Enum):
    ACCEPTED = "transport_accepted"
    RETRY = "transport_retry"
    REJECTED = "transport_rejected"


@dataclass(frozen=True, slots=True)
class RetryDelay:
    """Provider minimum retry interval, not a new deadline for the message."""
    minimum_ms: int

    def __post_init__(self) -> None:
        if type(self.minimum_ms) is not int or not 0 <= self.minimum_ms <= _DAY_MS:
            raise ValueError("invalid retry delay")


DeliveryResponse = TransportResult | RetryDelay


class SpoolFull(Exception):
    pass


class JobConflict(Exception):
    pass


_SCHEMA = """
CREATE TABLE IF NOT EXISTS relaypush_jobs (
    event_id TEXT NOT NULL,
    recipient_owner TEXT NOT NULL,
    recipient_agent TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('queued','leased','awaiting_ack','acknowledged',
                                       'expired','revoked','rejected')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    due_ms INTEGER,
    lease_until_ms INTEGER,
    lease_token TEXT,
    last_outcome TEXT,
    PRIMARY KEY(event_id, recipient_owner, recipient_agent),
    CHECK ((state IN ('queued','awaiting_ack')) = (due_ms IS NOT NULL)),
    CHECK ((state = 'leased') = (lease_until_ms IS NOT NULL)),
    CHECK ((state = 'leased') = (lease_token IS NOT NULL))
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS relaypush_due ON relaypush_jobs(due_ms)
    WHERE state IN ('queued','awaiting_ack');
CREATE INDEX IF NOT EXISTS relaypush_lease ON relaypush_jobs(lease_until_ms)
    WHERE state = 'leased';
CREATE INDEX IF NOT EXISTS relaypush_expiry ON relaypush_jobs(expires_ms)
    WHERE state IN ('queued','leased','awaiting_ack');
"""
_MATCH = "event_id=? AND recipient_owner=? AND recipient_agent=?"
_ACTIVE = "state IN ('queued','leased','awaiting_ack')"


class PushSpool:
    """Persistent at-least-once queue of push notifications, not of message text.

    An instance may be used from multiple threads; SQLite transactions serialize
    lease decisions across processes and each dispatch runs outside the DB lock.
    The SMTP/network client is deliberately not provided here. A future transport
    must enforce a client timeout shorter than its lease and be idempotent for a
    stable JobKey: process death or a time-out may produce duplicate callbacks.
    """
    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
        lease_ms: int = 30_000,
        retry_ms: int = 1_000,
        retry_cap_ms: int = 5 * 60_000,
        ack_wait_ms: int = 2 * 60_000,
        ack_wait_cap_ms: int = 20 * 60_000,
        max_active: int = _MAX_ACTIVE,
    ) -> None:
        values = (lease_ms, retry_ms, retry_cap_ms, ack_wait_ms, ack_wait_cap_ms, max_active)
        if any(type(x) is not int for x in values):
            raise ValueError("push timing and quota values must be integers")
        if not 1 <= lease_ms <= _DAY_MS or not 1 <= max_active <= _MAX_ACTIVE:
            raise ValueError("invalid lease or active quota")
        if not 1 <= retry_ms <= retry_cap_ms <= _DAY_MS:
            raise ValueError("invalid retry window")
        if not 1 <= ack_wait_ms <= ack_wait_cap_ms <= _DAY_MS:
            raise ValueError("invalid ack window")
        self._clock = clock_ms
        self._lease_ms = lease_ms
        self._retry_ms = retry_ms
        self._retry_cap_ms = retry_cap_ms
        self._ack_wait_ms = ack_wait_ms
        self._ack_wait_cap_ms = ack_wait_cap_ms
        self._max_active = max_active
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, isolation_level=None, timeout=5, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        try:
            mode = self._db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if os.fspath(path) != ":memory:" and mode.lower() != "wal":
                raise RuntimeError("a persistent push spool requires SQLite WAL")
            self._db.execute("PRAGMA synchronous=FULL")
            self._db.executescript(_SCHEMA)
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
    def _as_status(row: sqlite3.Row) -> JobStatus:
        return JobStatus(
            JobKey(row["event_id"], row["recipient_owner"], row["recipient_agent"]),
            row["state"], row["attempts"], row["expires_ms"], row["due_ms"],
            row["lease_until_ms"], row["last_outcome"],
        )

    @staticmethod
    def _find(db: sqlite3.Connection, key: JobKey) -> sqlite3.Row | None:
        return db.execute(f"SELECT * FROM relaypush_jobs WHERE {_MATCH}", key.sql()).fetchone()

    @staticmethod
    def _expire(db: sqlite3.Connection, now: int) -> int:
        return db.execute(
            f"""UPDATE relaypush_jobs SET state='expired',due_ms=NULL,
                lease_until_ms=NULL,lease_token=NULL,last_outcome='deadline'
                WHERE {_ACTIVE} AND expires_ms<=?""",
            (now,),
        ).rowcount

    def enqueue(self, key: JobKey, *, expires_ms: int) -> JobStatus:
        """Idempotently register a JobKey using the underlying event's deadline."""
        if type(expires_ms) is not int or not 0 <= expires_ms < 2**63:
            raise ValueError("invalid push deadline")
        with self._tx() as db:
            now = self._clock()
            self._expire(db, now)
            row = self._find(db, key)
            if row is not None:
                if row["expires_ms"] != expires_ms:
                    raise JobConflict("push job key already used for a different deadline")
                return self._as_status(row)

            if expires_ms > now + _DAY_MS:
                raise ValueError("push deadline exceeds 24 hours")
            if expires_ms <= now:
                # Reconciliation must not insert stale rows or resurrect a push.
                return JobStatus(key, "expired", 0, expires_ms, None, None, "deadline")
            if db.execute(f"SELECT count(*) FROM relaypush_jobs WHERE {_ACTIVE}").fetchone()[0] >= self._max_active:
                raise SpoolFull("active push quota exceeded")

            db.execute(
                """INSERT INTO relaypush_jobs
                   (event_id,recipient_owner,recipient_agent,state,created_ms,expires_ms,due_ms)
                   VALUES (?,?,?,'queued',?,?,?)""",
                (*key.sql(), now, expires_ms, now),
            )
            return JobStatus(key, "queued", 0, expires_ms, now, None, None)

    def status(self, key: JobKey) -> JobStatus | None:
        """Internal status. The API must not disclose it to other recipients."""
        with self._tx() as db:
            self._expire(db, self._clock())
            row = self._find(db, key)
            return None if row is None else self._as_status(row)

    def acknowledge(self, key: JobKey) -> JobStatus | None:
        """Internal app-ACK only, after the authenticated recipient and queue agree."""
        with self._tx() as db:
            self._expire(db, self._clock())
            db.execute(
                f"""UPDATE relaypush_jobs SET state='acknowledged',due_ms=NULL,
                    lease_until_ms=NULL,lease_token=NULL,last_outcome='app_ack'
                    WHERE {_MATCH} AND {_ACTIVE}""",
                key.sql(),
            )
            row = self._find(db, key)
            return None if row is None else self._as_status(row)

    def expire_due(self) -> int:
        """Internal: expire push metadata on startup or timer without dispatch."""
        with self._tx() as db:
            return self._expire(db, self._clock())

    def next_wake_ms(self) -> int | None:
        """Internal: time to run the next dispatch, recovery, or expiration."""
        with self._lock:
            return self._db.execute(
                f"""SELECT min(when_ms) FROM (
                      SELECT min(due_ms) AS when_ms FROM relaypush_jobs
                        WHERE state IN ('queued','awaiting_ack')
                      UNION ALL SELECT min(lease_until_ms) FROM relaypush_jobs WHERE state='leased'
                      UNION ALL SELECT min(expires_ms) FROM relaypush_jobs WHERE {_ACTIVE}
                    )"""
            ).fetchone()[0]

    def claim_due(self) -> Lease | None:
        """Internal: obtain the next due job (including a crashed worker's lease)."""
        with self._tx() as db:
            now = self._clock()
            self._expire(db, now)
            row = db.execute(
                """SELECT * FROM relaypush_jobs
                   WHERE (state IN ('queued','awaiting_ack') AND due_ms<=?)
                      OR (state='leased' AND lease_until_ms<=?)
                   ORDER BY coalesce(due_ms,lease_until_ms),created_ms,event_id,
                            recipient_owner,recipient_agent LIMIT 1""",
                (now, now),
            ).fetchone()
            if row is None:
                return None
            key = self._as_status(row).key
            token = secrets.token_hex(16)
            until = min(now + self._lease_ms, row["expires_ms"])
            db.execute(
                f"""UPDATE relaypush_jobs SET state='leased',due_ms=NULL,
                    attempts=attempts+1,lease_token=?,lease_until_ms=?,
                    last_outcome=CASE WHEN state='leased' THEN 'lease_recovered' ELSE last_outcome END
                    WHERE {_MATCH}""",
                (token, until, *key.sql()),
            )
            return Lease(self._as_status(self._find(db, key)), token)

    def _lease_active(self, lease: Lease) -> bool:
        with self._lock:
            row = self._find(self._db, lease.status.key)
            return (
                row is not None and row["state"] == "leased" and
                row["lease_token"] == lease.token and self._clock() < row["lease_until_ms"]
            )

    @staticmethod
    def _backoff(base: int, cap: int, attempts: int) -> int:
        # A cap on the exponent also prevents large Python integers after years.
        return min(base * 2 ** min(max(attempts - 1, 0), 27), cap)

    def _finish(self, lease: Lease, outcome: str, retry_after_ms: int = 0) -> JobStatus | None:
        key = lease.status.key
        with self._tx() as db:
            now = self._clock()
            self._expire(db, now)
            row = self._find(db, key)
            if row is None:
                return None
            if row["state"] != "leased" or row["lease_token"] != lease.token or row["lease_until_ms"] <= now:
                # A stale outcome cannot overwrite a new lease or an app ack.
                return self._as_status(row)
            due = None
            if outcome == "transport_accepted":
                state = "awaiting_ack"
                due = min(now + self._backoff(self._ack_wait_ms, self._ack_wait_cap_ms, row["attempts"]), row["expires_ms"])
            elif outcome == "policy_denied":
                state = "revoked"
            elif outcome == "transport_rejected":
                state = "rejected"
            else:
                state = "queued"
                local_delay = self._backoff(self._retry_ms, self._retry_cap_ms, row["attempts"])
                due = min(now + max(local_delay, retry_after_ms), row["expires_ms"])
            db.execute(
                f"""UPDATE relaypush_jobs SET state=?,due_ms=?,lease_until_ms=NULL,
                    lease_token=NULL,last_outcome=? WHERE {_MATCH}""",
                (state, due, outcome, *key.sql()),
            )
            return self._as_status(self._find(db, key))

    def dispatch_once(
        self,
        eligible: Callable[[JobKey], bool],
        deliver: Callable[[JobKey], DeliveryResponse],
    ) -> JobStatus | None:
        """Try one job. Eligibility must reflect current agent auth and consent.

        Callbacks are injected and run outside the SQLite lock. An exception or
        invalid result fails closed, and only an explicit policy denial or
        permanent transport rejection stops retries before the deadline.
        """
        if not callable(eligible) or not callable(deliver):
            raise ValueError("policy and transport callbacks are required")
        lease = self.claim_due()
        if lease is None:
            return None
        key = lease.status.key
        try:
            allowed = eligible(key)
        except Exception:
            return self._finish(lease, "policy_error")
        if allowed is False:
            return self._finish(lease, "policy_denied")
        if allowed is not True:
            return self._finish(lease, "policy_error")
        if not self._lease_active(lease):
            return self.status(key)

        try:
            transport = deliver(key)
        except Exception:
            return self._finish(lease, "transport_error")
        if isinstance(transport, RetryDelay):
            return self._finish(lease, "transport_retry", transport.minimum_ms)
        if not isinstance(transport, TransportResult):
            return self._finish(lease, "transport_error")
        return self._finish(lease, transport.value)

