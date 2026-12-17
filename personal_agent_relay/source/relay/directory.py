"""Local agent registry and private contact consent. Pass only authenticated
owner IDs and Agent principals into methods, never client-declared identities."""
from __future__ import annotations

import hashlib
import os
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterator

from .queue import Agent

_ID = re.compile(r"[A-Za-z0-9_-]{1,96}")
_HANDLE = re.compile(r"[a-z0-9][a-z0-9_.-]{1,30}[a-z0-9]", re.ASCII)
_REQUEST_ID = re.compile(r"[a-f0-9]{32}")
_INVITE_TOKEN = re.compile(r"[a-f0-9]{64}")
_MAX_PENDING = 100

_SCHEMA = """
CREATE TABLE IF NOT EXISTS relaydir_owners (
    owner_id TEXT PRIMARY KEY NOT NULL, registered_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS relaydir_agents (
    agent_id TEXT PRIMARY KEY NOT NULL, owner_id TEXT NOT NULL REFERENCES relaydir_owners(owner_id),
    handle TEXT NOT NULL UNIQUE, registered_ms INTEGER NOT NULL, revoked_ms INTEGER);
CREATE INDEX IF NOT EXISTS relaydir_agent_owner ON relaydir_agents(owner_id,handle);
CREATE TABLE IF NOT EXISTS relaydir_contacts (
    request_id TEXT PRIMARY KEY NOT NULL,
    left_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    right_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    sender_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    recipient_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    state TEXT NOT NULL CHECK(state IN ('pending','accepted','declined')),
    created_ms INTEGER NOT NULL, decided_ms INTEGER,
    UNIQUE(left_id,right_id), CHECK(left_id < right_id),
    CHECK((sender_id=left_id AND recipient_id=right_id) OR
          (sender_id=right_id AND recipient_id=left_id)),
    CHECK((state='pending' AND decided_ms IS NULL) OR
          (state<>'pending' AND decided_ms IS NOT NULL)));
CREATE INDEX IF NOT EXISTS relaydir_contact_inbox ON relaydir_contacts(recipient_id,created_ms,request_id)
    WHERE state='pending';
CREATE INDEX IF NOT EXISTS relaydir_contact_outbox ON relaydir_contacts(sender_id)
    WHERE state='pending';
CREATE TABLE IF NOT EXISTS relaydir_blocks (
    actor_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    target_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    blocked_ms INTEGER NOT NULL, PRIMARY KEY(actor_id,target_id), CHECK(actor_id <> target_id));
CREATE TABLE IF NOT EXISTS relaydir_invites (
    digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),
    recipient_id TEXT NOT NULL REFERENCES relaydir_agents(agent_id),
    expires_ms INTEGER NOT NULL, consumed_ms INTEGER);
CREATE INDEX IF NOT EXISTS relaydir_invite_recipient ON relaydir_invites(recipient_id,expires_ms)
    WHERE consumed_ms IS NULL;
"""


class DirectoryError(Exception):
    """Expected rejections have generic messages, not internal reasons."""


class NotFound(DirectoryError):
    """An object is unavailable or outside the authenticated scope."""


class HandleUnavailable(DirectoryError):
    """The requested handle is invalid or reserved."""


class ContactUnavailable(DirectoryError):
    """The request or contact is not currently permitted."""


@dataclass(frozen=True, slots=True)
class PublicHandle:
    handle: str


@dataclass(frozen=True, slots=True)
class OwnAgent:
    principal: Agent
    handle: str
    revoked_ms: int | None


@dataclass(frozen=True, slots=True)
class IncomingRequest:
    id: str
    from_handle: str
    created_ms: int


def _handle(value: str) -> str:
    if not isinstance(value, str) or len(value) > 33 or not value.isascii():
        raise HandleUnavailable("handle unavailable")
    token = value.removeprefix("@").lower()
    if _HANDLE.fullmatch(token) is None:
        raise HandleUnavailable("handle unavailable")
    return token


def _owner_id(value: str) -> str:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise NotFound("owner not found")
    return value


class Directory:
    """Persistent registry supplying live agent_enabled/accepted RelayCore guards."""

    def __init__(self, path: str | os.PathLike[str], *,
                 clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000):
        self.path = os.fspath(path)
        if not self.path or self.path == ":memory:":
            raise ValueError("persistent SQLite storage is required")
        self._clock = clock_ms
        with self._connection() as db:
            if db.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() != "wal":
                raise RuntimeError("directory requires SQLite WAL")
            db.executescript(_SCHEMA)

    @contextmanager
    def _connection(self, *, write: bool = False, snapshot: bool = False) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self.path, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA synchronous=FULL")
            if write:
                db.execute("BEGIN IMMEDIATE")
            elif snapshot:
                db.execute("BEGIN")
            try:
                yield db
            except BaseException:
                if db.in_transaction:
                    db.rollback()
                raise
            else:
                if db.in_transaction:
                    db.commit()
        finally:
            db.close()

    def register_owner(self, owner_id: str) -> None:
        """Trusted bridge after verified owner enrollment; never a public API."""
        _owner_id(owner_id)
        with self._connection(write=True) as db:
            db.execute("INSERT INTO relaydir_owners VALUES(?,?) ON CONFLICT(owner_id) DO NOTHING",
                       (owner_id, self._clock()))

    def ensure_verified_owner(self, owner_id: str) -> None:
        """Trusted projection bridge only; not a public create-owner endpoint."""
        owner = _owner_id(owner_id)
        with self._connection(write=True) as db:
            db.execute("INSERT INTO relaydir_owners VALUES(?,?) ON CONFLICT(owner_id) DO NOTHING",
                       (owner, self._clock()))

    @staticmethod
    def _check_owner(db: sqlite3.Connection, owner_id: str) -> None:
        if db.execute("SELECT 1 FROM relaydir_owners WHERE owner_id=?",
                      (_owner_id(owner_id),)).fetchone() is None:
            raise NotFound("owner not found")

    @staticmethod
    def _agent(db: sqlite3.Connection, principal: Agent, *, active: bool = True):
        return db.execute(
            """SELECT agent_id,owner_id,handle,revoked_ms FROM relaydir_agents
               WHERE agent_id=? AND owner_id=? AND (?=0 OR revoked_ms IS NULL)""",
            (principal.agent_id, principal.owner_id, int(active)),
        ).fetchone()

    @staticmethod
    def _by_handle(db: sqlite3.Connection, handle: str):
        return db.execute(
            "SELECT agent_id,owner_id,handle FROM relaydir_agents WHERE handle=? AND revoked_ms IS NULL",
            (handle,),
        ).fetchone()

    @classmethod
    def _owned_active(cls, db: sqlite3.Connection, owner_id: str, agent: Agent):
        if _owner_id(owner_id) != agent.owner_id:
            raise NotFound("agent not found")
        row = cls._agent(db, agent)
        if row is None:
            raise NotFound("agent not found")
        return row

    def register_agent(self, *, owner_id: str, handle: str) -> OwnAgent:
        """Owner-session only; Relay generates the agent ID."""
        name = _handle(handle)
        with self._connection(write=True) as db:
            self._check_owner(db, owner_id)
            principal = Agent(owner_id, secrets.token_hex(16))
            result = db.execute(
                """INSERT INTO relaydir_agents
                   (agent_id,owner_id,handle,registered_ms) VALUES(?,?,?,?)
                   ON CONFLICT(handle) DO NOTHING""",
                (principal.agent_id, owner_id, name, self._clock()),
            )
            if result.rowcount != 1:
                raise HandleUnavailable("handle unavailable")
        return OwnAgent(principal, "@" + name, None)

    def own_agents(self, *, owner_id: str) -> tuple[OwnAgent, ...]:
        with self._connection() as db:
            self._check_owner(db, owner_id)
            rows = db.execute(
                "SELECT agent_id,handle,revoked_ms FROM relaydir_agents WHERE owner_id=? ORDER BY handle",
                (owner_id,),
            ).fetchall()
        return tuple(OwnAgent(Agent(owner_id, r["agent_id"]), "@" + r["handle"], r["revoked_ms"])
                     for r in rows)

    def owned_active_handle(self, *, owner_id: str, agent: Agent) -> str:
        """Exact trusted consent label; never look up a different owner's agent."""
        with self._connection() as db:
            row = self._owned_active(db, owner_id, agent)
            return "@" + row["handle"]

    def revoke_agent(self, *, owner_id: str, agent: Agent) -> None:
        """Disable the agent; OAuth grant revocation is a separate enforcement point."""
        if _owner_id(owner_id) != agent.owner_id:
            raise NotFound("agent not found")
        with self._connection(write=True) as db:
            if self._agent(db, agent, active=False) is None:
                raise NotFound("agent not found")
            now = self._clock()
            db.execute(
                "UPDATE relaydir_agents SET revoked_ms=? WHERE owner_id=? AND agent_id=? AND revoked_ms IS NULL",
                (now, owner_id, agent.agent_id),
            )
            db.execute(
                """UPDATE relaydir_contacts SET state='declined',decided_ms=? WHERE state='pending'
                   AND (sender_id=? OR recipient_id=?)""",
                (now, agent.agent_id, agent.agent_id),
            )

    def agent_enabled(self, principal: Agent) -> bool:
        with self._connection() as db:
            return self._agent(db, principal) is not None

    def lookup_handle(self, *, requester: Agent, handle: str) -> PublicHandle | None:
        """Exact, active-agent-only discovery. No owner ID, agent ID, or contacts."""
        with self._connection(snapshot=True) as db:
            if self._agent(db, requester) is None:
                raise NotFound("agent not found")
            try:
                row = self._by_handle(db, _handle(handle))
            except HandleUnavailable:
                return None
            return PublicHandle("@" + row["handle"]) if row else None

    @staticmethod
    def _blocked(db: sqlite3.Connection, a: str, b: str) -> bool:
        return db.execute(
            """SELECT 1 FROM relaydir_blocks
               WHERE (actor_id=? AND target_id=?) OR (actor_id=? AND target_id=?) LIMIT 1""",
            (a, b, b, a),
        ).fetchone() is not None

    def issue_contact_invite(self, *, owner_id: str, recipient: Agent, ttl_ms: int = 3_600_000) -> str:
        """Create a personal link secret as the destination agent's owner.

        Redemption creates a request, not consent. Forwarded or stolen tokens
        never gain messaging access without the destination owner's later approval.
        """
        if type(ttl_ms) is not int or not 60_000 <= ttl_ms <= 86_400_000:
            raise ValueError("invite TTL must be one minute to one day")
        raw = secrets.token_bytes(32)
        with self._connection(write=True) as db:
            self._owned_active(db, owner_id, recipient)
            now = self._clock()
            db.execute("DELETE FROM relaydir_invites WHERE expires_ms<=?", (now,))
            count = db.execute(
                """SELECT count(*) FROM relaydir_invites
                   WHERE recipient_id=? AND consumed_ms IS NULL""", (recipient.agent_id,),
            ).fetchone()[0]
            if count >= 10:
                raise ContactUnavailable("contact unavailable")
            db.execute(
                "INSERT INTO relaydir_invites(digest,recipient_id,expires_ms) VALUES(?,?,?)",
                (hashlib.sha256(raw).digest(), recipient.agent_id, now + ttl_ms),
            )
        return raw.hex()

    def redeem_contact_invite(self, *, requester: Agent, token: str) -> str:
        """One active agent redeems a single-use invitation without exposing its secret."""
        if not isinstance(token, str) or _INVITE_TOKEN.fullmatch(token) is None:
            raise ContactUnavailable("contact unavailable")
        digest = hashlib.sha256(bytes.fromhex(token)).digest()
        with self._connection(write=True) as db:
            if self._agent(db, requester) is None:
                raise NotFound("agent not found")
            now = self._clock()
            invite = db.execute(
                """SELECT i.recipient_id FROM relaydir_invites i
                   JOIN relaydir_agents a ON a.agent_id=i.recipient_id
                   WHERE i.digest=? AND i.consumed_ms IS NULL AND i.expires_ms>?
                   AND a.revoked_ms IS NULL""", (digest, now),
            ).fetchone()
            if invite is None:
                raise ContactUnavailable("contact unavailable")
            result = self._new_request(db, requester.agent_id, invite["recipient_id"], now)
            changed = db.execute(
                """UPDATE relaydir_invites SET consumed_ms=?
                   WHERE digest=? AND consumed_ms IS NULL AND expires_ms>?""",
                (now, digest, now),
            ).rowcount
            if changed != 1:
                raise ContactUnavailable("contact unavailable")
            return result

    def request_contact(self, *, requester: Agent, handle: str) -> str:
        """Create a text-free request. Repeating it by the original sender is safe."""
        with self._connection(write=True) as db:
            if self._agent(db, requester) is None:
                raise NotFound("agent not found")
            try:
                target = self._by_handle(db, _handle(handle))
            except HandleUnavailable:
                raise ContactUnavailable("contact unavailable") from None
            if target is None:
                raise ContactUnavailable("contact unavailable")
            return self._new_request(db, requester.agent_id, target["agent_id"], self._clock())

    def _new_request(self, db: sqlite3.Connection, sender: str, recipient: str, now: int) -> str:
        if sender == recipient or self._blocked(db, sender, recipient):
            raise ContactUnavailable("contact unavailable")
        left, right = sorted((sender, recipient))
        existing = db.execute(
            "SELECT request_id,sender_id,state FROM relaydir_contacts WHERE left_id=? AND right_id=?",
            (left, right),
        ).fetchone()
        if existing:
            if existing["sender_id"] == sender and existing["state"] in ("pending", "accepted"):
                return existing["request_id"]
            # Neither a reciprocal request nor retry after decline grants consent.
            raise ContactUnavailable("contact unavailable")
        quota = db.execute(
            """SELECT
               (SELECT count(*) FROM relaydir_contacts WHERE sender_id=? AND state='pending'),
               (SELECT count(*) FROM relaydir_contacts WHERE recipient_id=? AND state='pending')""",
            (sender, recipient),
        ).fetchone()
        if max(quota) >= _MAX_PENDING:
            raise ContactUnavailable("contact unavailable")
        request_id = secrets.token_hex(16)
        db.execute(
            """INSERT INTO relaydir_contacts
               (request_id,left_id,right_id,sender_id,recipient_id,state,created_ms)
               VALUES(?,?,?,?,?,'pending',?)""",
            (request_id, left, right, sender, recipient, now),
        )
        return request_id

    def incoming_requests(self, *, owner_id: str, recipient: Agent) -> tuple[IncomingRequest, ...]:
        """Read only the selected agent's incoming requests as its owner."""
        with self._connection(snapshot=True) as db:
            self._owned_active(db, owner_id, recipient)
            rows = db.execute(
                """SELECT c.request_id,peer.handle,c.created_ms FROM relaydir_contacts c
                   JOIN relaydir_agents peer ON peer.agent_id=c.sender_id
                   WHERE c.recipient_id=? AND c.state='pending' AND peer.revoked_ms IS NULL
                   AND NOT EXISTS (
                      SELECT 1 FROM relaydir_blocks b
                      WHERE (b.actor_id=c.sender_id AND b.target_id=c.recipient_id) OR
                            (b.actor_id=c.recipient_id AND b.target_id=c.sender_id))
                   ORDER BY c.created_ms,c.request_id LIMIT ?""",
                (recipient.agent_id, _MAX_PENDING),
            ).fetchall()
        return tuple(IncomingRequest(r["request_id"], "@" + r["handle"], r["created_ms"]) for r in rows)

    def _decide(self, *, owner_id: str, recipient: Agent, request_id: str, state: str) -> None:
        if not isinstance(request_id, str) or _REQUEST_ID.fullmatch(request_id) is None:
            raise NotFound("request not found")
        with self._connection(write=True) as db:
            self._owned_active(db, owner_id, recipient)
            row = db.execute(
                """SELECT c.sender_id,c.state FROM relaydir_contacts c
                   JOIN relaydir_agents peer ON peer.agent_id=c.sender_id
                   WHERE c.request_id=? AND c.recipient_id=? AND peer.revoked_ms IS NULL""",
                (request_id, recipient.agent_id),
            ).fetchone()
            if row is None or self._blocked(db, row["sender_id"], recipient.agent_id):
                raise NotFound("request not found")
            if row["state"] == state:
                return
            if row["state"] != "pending":
                raise NotFound("request not found")
            db.execute(
                "UPDATE relaydir_contacts SET state=?,decided_ms=? WHERE request_id=? AND state='pending'",
                (state, self._clock(), request_id),
            )

    def accept(self, *, owner_id: str, recipient: Agent, request_id: str) -> None:
        self._decide(owner_id=owner_id, recipient=recipient, request_id=request_id, state="accepted")

    def decline(self, *, owner_id: str, recipient: Agent, request_id: str) -> None:
        self._decide(owner_id=owner_id, recipient=recipient, request_id=request_id, state="declined")

    def block(self, *, owner_id: str, agent: Agent, other_handle: str) -> None:
        """Block only one owned agent's relationship, in both delivery directions."""
        with self._connection(write=True) as db:
            self._owned_active(db, owner_id, agent)
            try:
                other = self._by_handle(db, _handle(other_handle))
            except HandleUnavailable:
                raise NotFound("agent not found") from None
            if other is None or other["agent_id"] == agent.agent_id:
                raise NotFound("agent not found")
            now = self._clock()
            db.execute("INSERT INTO relaydir_blocks VALUES(?,?,?) ON CONFLICT(actor_id,target_id) DO NOTHING",
                       (agent.agent_id, other["agent_id"], now))
            left, right = sorted((agent.agent_id, other["agent_id"]))
            db.execute(
                """UPDATE relaydir_contacts SET state='declined',decided_ms=?
                   WHERE left_id=? AND right_id=? AND state='pending'""", (now, left, right),
            )

    @staticmethod
    def _accepted(db: sqlite3.Connection, left: Agent, right: Agent) -> bool:
        if left.agent_id == right.agent_id:
            return False
        a, b = sorted((left, right), key=lambda agent: agent.agent_id)
        return db.execute(
            """SELECT 1 FROM relaydir_contacts c
               JOIN relaydir_agents a ON a.agent_id=c.left_id
               JOIN relaydir_agents b ON b.agent_id=c.right_id
               WHERE c.left_id=? AND c.right_id=? AND a.owner_id=? AND b.owner_id=?
               AND a.revoked_ms IS NULL AND b.revoked_ms IS NULL AND c.state='accepted'
               AND NOT EXISTS (
                   SELECT 1 FROM relaydir_blocks d
                   WHERE (d.actor_id=c.left_id AND d.target_id=c.right_id) OR
                         (d.actor_id=c.right_id AND d.target_id=c.left_id))""",
            (a.agent_id, b.agent_id, a.owner_id, b.owner_id),
        ).fetchone() is not None

    def accepted(self, sender: Agent, recipient: Agent) -> bool:
        """Internal queue policy, not a public contact-graph API."""
        with self._connection() as db:
            return self._accepted(db, sender, recipient)

    def resolve_contact(self, *, sender: Agent, handle: str) -> Agent:
        """Internal send routing; never expose this principal through discovery."""
        try:
            name = _handle(handle)
        except HandleUnavailable:
            raise ContactUnavailable("contact unavailable") from None
        with self._connection() as db:
            row = self._by_handle(db, name)
            if row is None:
                raise ContactUnavailable("contact unavailable")
            recipient = Agent(row["owner_id"], row["agent_id"])
            if not self._accepted(db, sender, recipient):
                raise ContactUnavailable("contact unavailable")
            return recipient

    def contact_handle(self, *, requester: Agent, peer: Agent) -> PublicHandle:
        """Internal message attribution: return only a currently approved peer's handle."""
        with self._connection(snapshot=True) as db:
            if not self._accepted(db, requester, peer):
                raise ContactUnavailable("contact unavailable")
            row = self._agent(db, peer)
            if row is None:
                raise ContactUnavailable("contact unavailable")
            return PublicHandle("@" + row["handle"])
