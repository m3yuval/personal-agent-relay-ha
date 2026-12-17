"""Integrated, local-only Relay service core and its transactional push outbox.

One trusted process serves an instance, with authenticated Agent values coming
from its future API. No transport, HTTP server, credential storage or remote
accounts are implemented in this module.
"""
from __future__ import annotations

import os
import sqlite3
import time
from typing import Callable

from .push_spool import DeliveryResponse, JobKey, JobStatus, PushSpool
from .queue import Agent, ConsentRequired, Delivery, NotFound, PrivateQueue, Receipt, SendResult

# Queue and spool use the same durable database. SQLite triggers run in the
# queue writer's transaction and cannot be skipped by a process crash between
# the two logical operations. This assumes both schemas have been installed.
_ENQUEUE_TRIGGER = """
CREATE TRIGGER IF NOT EXISTS relaycore_enqueue_push_v1
AFTER INSERT ON relayq_messages
WHEN NEW.state='pending'
BEGIN
    INSERT INTO relaypush_jobs
        (event_id,recipient_owner,recipient_agent,state,created_ms,expires_ms,due_ms)
    VALUES (NEW.delivery_id,NEW.recipient_owner,NEW.recipient_agent,'queued',
            NEW.created_ms,NEW.expires_ms,NEW.created_ms);
END
"""

_TERMINAL_TRIGGER = """
CREATE TRIGGER IF NOT EXISTS relaycore_stop_push_v1
AFTER UPDATE OF state ON relayq_messages
WHEN OLD.state='pending' AND NEW.state IN ('delivered','expired')
BEGIN
    UPDATE relaypush_jobs SET
        state=CASE NEW.state WHEN 'delivered' THEN 'acknowledged' ELSE 'expired' END,
        due_ms=NULL,lease_until_ms=NULL,lease_token=NULL,
        last_outcome=CASE NEW.state WHEN 'delivered' THEN 'app_ack' ELSE 'deadline' END
    WHERE event_id=NEW.delivery_id
      AND recipient_owner=NEW.recipient_owner AND recipient_agent=NEW.recipient_agent;
END
"""

_REPAIR_PENDING = """
INSERT INTO relaypush_jobs
    (event_id,recipient_owner,recipient_agent,state,created_ms,expires_ms,due_ms)
SELECT m.delivery_id,m.recipient_owner,m.recipient_agent,'queued',
       m.created_ms,m.expires_ms,?
FROM relayq_messages AS m
WHERE m.state='pending' AND m.expires_ms>?
ON CONFLICT(event_id,recipient_owner,recipient_agent) DO NOTHING
"""

_REPAIR_TERMINAL = """
UPDATE relaypush_jobs AS p
SET state=CASE m.state WHEN 'delivered' THEN 'acknowledged' ELSE 'expired' END,
    due_ms=NULL,lease_until_ms=NULL,lease_token=NULL,
    last_outcome=CASE m.state WHEN 'delivered' THEN 'app_ack' ELSE 'deadline' END
FROM relayq_messages AS m
WHERE p.event_id=m.delivery_id
  AND p.recipient_owner=m.recipient_owner
  AND p.recipient_agent=m.recipient_agent
  AND m.state IN ('delivered','expired')
  AND p.state!=CASE m.state WHEN 'delivered' THEN 'acknowledged' ELSE 'expired' END
"""

_REPAIR_ORPHANS = """
UPDATE relaypush_jobs AS p SET state='revoked',due_ms=NULL,lease_until_ms=NULL,
    lease_token=NULL,last_outcome='queue_missing'
WHERE p.state IN ('queued','leased','awaiting_ack')
  AND NOT EXISTS (
      SELECT 1 FROM relayq_messages AS m
      WHERE p.event_id=m.delivery_id
        AND p.recipient_owner=m.recipient_owner AND p.recipient_agent=m.recipient_agent
  )
"""


class RelayCore:
    """Local queue/outbox facade. Only the recipient can cause application ACK.

    The future server builds Agent values only from its authenticated session.
    `agent_enabled` and `accepted` must consult current account/consent state.
    Transport injection is intentionally metadata-only.
    """
    def __init__(
        self,
        path: str | os.PathLike[str],
        master_key: bytes,
        *,
        accepted: Callable[[Agent, Agent], bool],
        agent_enabled: Callable[[Agent], bool],
        clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000,
    ) -> None:
        if os.fspath(path) == ":memory:":
            raise ValueError("an integrated relay requires one durable database file")
        if not callable(accepted) or not callable(agent_enabled):
            raise ValueError("contact and agent eligibility policies are required")
        self._agent_enabled = agent_enabled
        self._queue = PrivateQueue(path, master_key, accepted, clock_ms=clock_ms)
        try:
            self._spool = PushSpool(path, clock_ms=clock_ms)
            try:
                self._migrate_and_repair(path, clock_ms)
            except BaseException:
                self._spool.close()
                raise
        except BaseException:
            self._queue.close()
            raise

    def close(self) -> None:
        try:
            self._spool.close()
        finally:
            self._queue.close()

    @staticmethod
    def _migrate_and_repair(path: str | os.PathLike[str], clock: Callable[[], int]) -> None:
        db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA secure_delete=ON")
            db.execute("BEGIN IMMEDIATE")
            now = clock()
            db.execute(_ENQUEUE_TRIGGER)
            db.execute(_TERMINAL_TRIGGER)
            db.execute(
                """UPDATE relayq_messages SET state='expired',finished_ms=?,nonce=NULL,ciphertext=NULL
                   WHERE state='pending' AND expires_ms<=?""",
                (now, now),
            )
            db.execute(_REPAIR_PENDING, (now, now))
            db.execute(_REPAIR_TERMINAL)
            db.execute(_REPAIR_ORPHANS)
            db.commit()
        except BaseException:
            if db.in_transaction:
                db.rollback()
            raise
        finally:
            db.close()

    @staticmethod
    def _recipient(key: JobKey) -> Agent:
        return Agent(key.recipient_owner, key.recipient_agent)

    def _active(self, agent: Agent) -> bool:
        return self._agent_enabled(agent) is True

    def _sendable(self, key: JobKey) -> bool:
        return self.wake_metadata(key) is not None

    def wake_metadata(self, key: JobKey) -> Receipt | None:
        """Internal: recheck the current route for a thin push; no body access."""
        recipient = self._recipient(key)
        if not self._active(recipient):
            return None
        pending = self._queue.pending_metadata(recipient=recipient, delivery_id=key.event_id)
        if pending is None:
            return None
        sender, receipt = pending
        return receipt if self._active(sender) else None

    def send(self, *, sender: Agent, recipient: Agent, client_key: str, body: str) -> SendResult:
        if not self._active(sender):
            raise NotFound("agent not found")
        if not self._active(recipient):
            raise ConsentRequired("contact approval required")
        return self._queue.send(sender=sender, recipient=recipient, client_key=client_key, body=body)

    def fetch(self, *, recipient: Agent, delivery_id: str) -> Delivery:
        if not self._active(recipient):
            raise NotFound("delivery not found")
        sender = self._queue.pending_sender(recipient=recipient, delivery_id=delivery_id)
        if sender is None or not self._active(sender):
            raise NotFound("delivery not found")
        return self._queue.fetch(recipient=recipient, delivery_id=delivery_id)

    def acknowledge(self, *, recipient: Agent, delivery_id: str) -> Receipt:
        if not self._active(recipient):
            raise NotFound("delivery not found")
        return self._queue.acknowledge(recipient=recipient, delivery_id=delivery_id)

    def status(self, *, sender: Agent, delivery_id: str) -> Receipt:
        if not self._active(sender):
            raise NotFound("delivery not found")
        return self._queue.status(sender=sender, delivery_id=delivery_id)

    def expire_due(self) -> int:
        """Clear expired queue payloads; the same transaction settles their jobs."""
        result = self._queue.expire_due()
        # This also catches old orphan job metadata in a partially migrated DB.
        self._spool.expire_due()
        return result

    def next_wake_ms(self) -> int | None:
        """Use in an in-process scheduler; signal the scheduler after send."""
        times = (self._queue.next_expiry_ms(), self._spool.next_wake_ms())
        return min((t for t in times if t is not None), default=None)

    def dispatch_once(self, sink: Callable[[JobKey], DeliveryResponse]) -> JobStatus | None:
        """Dispatch one metadata nudge; no network is supplied by RelayCore."""
        # Message TTL applies even if no sink is online.
        self.expire_due()
        return self._spool.dispatch_once(self._sendable, sink)

