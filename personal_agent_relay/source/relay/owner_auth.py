"""Server-side owner enrollment and Passkey authentication for Relay.

Not an HTTP or OAuth server. An HTTP adapter must generate/keep a per-browser
flow secret in a Secure, HttpOnly, SameSite session; apply CSRF and request/rate
limits; and issue a fresh owner session only after finish_authentication.
Invitation issuance is an operator capability, never a public route.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import ipaddress
import json
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol
from urllib.parse import urlsplit

_B64 = re.compile(r"[A-Za-z0-9_-]+")
_DNS = re.compile(
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+"
)
_SQL = """
CREATE TABLE IF NOT EXISTS relay_owner (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 32),
    display_name TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS relay_owner_invite (
    digest BLOB PRIMARY KEY NOT NULL CHECK(length(digest) = 32),
    display_name TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    consumed_at INTEGER,
    owner_id BLOB REFERENCES relay_owner(id)
);
CREATE TABLE IF NOT EXISTS relay_owner_credential (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) BETWEEN 1 AND 1023),
    owner_id BLOB NOT NULL REFERENCES relay_owner(id) ON DELETE CASCADE,
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL CHECK(sign_count BETWEEN 0 AND 4294967295),
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS relay_owner_ceremony (
    id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 32),
    purpose TEXT NOT NULL CHECK(purpose IN ('register', 'authenticate')),
    challenge BLOB NOT NULL CHECK(length(challenge) = 32),
    binding_digest BLOB NOT NULL CHECK(length(binding_digest) = 32),
    invite_digest BLOB REFERENCES relay_owner_invite(digest) ON DELETE CASCADE,
    user_handle BLOB CHECK(user_handle IS NULL OR length(user_handle) = 32),
    expires_at INTEGER NOT NULL,
    CHECK ((purpose = 'register' AND invite_digest IS NOT NULL AND user_handle IS NOT NULL)
        OR (purpose = 'authenticate' AND invite_digest IS NULL AND user_handle IS NULL))
);
CREATE INDEX IF NOT EXISTS relay_owner_invite_expiry ON relay_owner_invite(expires_at);
CREATE INDEX IF NOT EXISTS relay_owner_ceremony_expiry ON relay_owner_ceremony(expires_at);
"""


class OwnerAuthError(Exception):
    """An enrollment or authentication was rejected; expose a generic error."""


def _reject() -> OwnerAuthError:
    return OwnerAuthError("Owner enrollment or authentication rejected")


@dataclass(frozen=True)
class Invitation:
    token: str
    expires_at: int


@dataclass(frozen=True)
class Ceremony:
    id: str
    options: dict[str, Any]


@dataclass(frozen=True)
class Owner:
    id: str
    display_name: str


@dataclass(frozen=True)
class Registration:
    id: bytes
    public_key: bytes
    sign_count: int


class Verifier(Protocol):
    def registration_options(self, *, rp_id: str, display_name: str,
                             user_handle: bytes, challenge: bytes,
                             timeout_ms: int) -> dict[str, Any]: ...
    def authentication_options(self, *, rp_id: str, challenge: bytes,
                               timeout_ms: int) -> dict[str, Any]: ...
    def verify_registration(self, credential: dict[str, Any], *, challenge: bytes,
                            origin: str, rp_id: str) -> Registration: ...
    def verify_authentication(self, credential: dict[str, Any], *, challenge: bytes,
                              origin: str, rp_id: str, public_key: bytes,
                              sign_count: int) -> int: ...


class DuoWebAuthn:
    """Duo Labs WebAuthn adapter; no custom passkey verification logic."""

    def registration_options(self, *, rp_id, display_name, user_handle, challenge, timeout_ms):
        from webauthn import generate_registration_options, options_to_json
        from webauthn.helpers.structs import (
            AttestationConveyancePreference, AuthenticatorSelectionCriteria,
            ResidentKeyRequirement, UserVerificationRequirement,
        )

        options = generate_registration_options(
            rp_id=rp_id, rp_name="Personal Agent Relay", user_id=user_handle,
            user_name=_encode(user_handle), user_display_name=display_name,
            challenge=challenge, timeout=timeout_ms,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
        )
        return json.loads(options_to_json(options))

    def authentication_options(self, *, rp_id, challenge, timeout_ms):
        from webauthn import generate_authentication_options, options_to_json
        from webauthn.helpers.structs import UserVerificationRequirement

        options = generate_authentication_options(
            rp_id=rp_id, challenge=challenge, timeout=timeout_ms,
            user_verification=UserVerificationRequirement.REQUIRED,
        )
        return json.loads(options_to_json(options))

    def verify_registration(self, credential, *, challenge, origin, rp_id):
        from webauthn import verify_registration_response
        from webauthn.helpers.exceptions import WebAuthnException

        try:
            verified = verify_registration_response(
                credential=credential, expected_challenge=challenge,
                expected_rp_id=rp_id, expected_origin=origin,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError):
            raise _reject() from None
        return Registration(
            id=verified.credential_id, public_key=verified.credential_public_key,
            sign_count=verified.sign_count,
        )

    def verify_authentication(self, credential, *, challenge, origin, rp_id, public_key, sign_count):
        from webauthn import verify_authentication_response
        from webauthn.helpers.exceptions import WebAuthnException

        try:
            verified = verify_authentication_response(
                credential=credential, expected_challenge=challenge,
                expected_rp_id=rp_id, expected_origin=origin,
                credential_public_key=public_key, credential_current_sign_count=sign_count,
                require_user_verification=True,
            )
        except (WebAuthnException, ValueError, TypeError, KeyError):
            raise _reject() from None
        return verified.new_sign_count


def _encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def _decode(value: Any, *, max_length: int, fixed_length: int | None = None) -> bytes:
    if not isinstance(value, str) or not (0 < len(value) <= (max_length * 4 + 2) // 3):
        raise _reject()
    if _B64.fullmatch(value) is None:
        raise _reject()
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        raise _reject() from None
    if not 0 < len(raw) <= max_length or _encode(raw) != value:
        raise _reject()
    if fixed_length is not None and len(raw) != fixed_length:
        raise _reject()
    return raw


def _binding_digest(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise _reject()
    return hashlib.sha256(value).digest()


def _credential_id(credential: Any) -> bytes:
    if not isinstance(credential, dict):
        raise _reject()
    raw_id = _decode(credential.get("rawId"), max_length=1023)
    if credential.get("id") != _encode(raw_id) or credential.get("type") != "public-key":
        raise _reject()
    response = credential.get("response")
    if not isinstance(response, dict):
        raise _reject()
    # Duo verifies this exact byte string's challenge, type, origin and signature
    # where applicable. Relay additionally forbids embedded WebAuthn ceremonies.
    try:
        client_data = json.loads(_decode(response.get("clientDataJSON"), max_length=4096))
    except (ValueError, UnicodeError, RecursionError):
        raise _reject() from None
    if (not isinstance(client_data, dict) or client_data.get("crossOrigin", False) is not False
            or "topOrigin" in client_data):
        raise _reject()
    return raw_id


def _origin_host(origin: str) -> str:
    try:
        parsed = urlsplit(origin)
        host, port = parsed.hostname, parsed.port
    except (TypeError, ValueError, AttributeError):
        raise ValueError("Specify a canonical HTTPS origin with an ASCII DNS hostname") from None
    if (
        parsed.scheme != "https" or not host or len(host) > 253
        or not _DNS.fullmatch(host) or not 0 < (port if port is not None else 443) <= 65535
        or origin != "https://" + host + (f":{port}" if port and port != 443 else "")
    ):
        raise ValueError("Specify a canonical HTTPS origin with an ASCII DNS hostname")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError("A stable DNS hostname, not an IP address, is required")


class OwnerAuth:
    """Logical owner identity, isolated from OAuth grants and agent identities."""

    def __init__(self, database: str | Path, *, origin: str, verifier: Verifier | None = None,
                 ceremony_seconds: int = 300, clock: Callable[[], float] = time.time):
        self.rp_id = _origin_host(origin)
        self.origin = origin
        if not 30 <= ceremony_seconds <= 600:
            raise ValueError("ceremony_seconds must be between 30 and 600")
        self.ceremony_seconds = ceremony_seconds
        self._db = str(database)
        if self._db == ":memory:" or not self._db:
            raise ValueError("A persistent SQLite path is required")
        self._verifier = verifier if verifier is not None else DuoWebAuthn()
        self._clock = clock
        with self._connection() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(_SQL)

    def _now(self) -> int:
        return int(self._clock())

    @contextmanager
    def _connection(self, *, write: bool = False) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._db, timeout=5, isolation_level=None)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            if write:
                db.execute("BEGIN IMMEDIATE")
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

    def issue_invitation(self, display_name: str, *, ttl_seconds: int = 3600) -> Invitation:
        """Trusted local operator only; return secret once and store its digest."""
        if not isinstance(display_name, str) or not 1 <= len(display_name.strip()) <= 80:
            raise ValueError("display_name must have 1–80 characters")
        display_name = display_name.strip()
        if not display_name.isprintable():
            raise ValueError("display_name must be printable")
        if not isinstance(ttl_seconds, int) or not 60 <= ttl_seconds <= 86400:
            raise ValueError("ttl_seconds must be between 60 and 86400")
        secret = secrets.token_bytes(32)
        with self._connection(write=True) as db:
            expires = self._now() + ttl_seconds
            db.execute(
                "INSERT INTO relay_owner_invite(digest, display_name, expires_at) VALUES(?,?,?)",
                (hashlib.sha256(secret).digest(), display_name, expires),
            )
        return Invitation(_encode(secret), expires)

    def _start(self, purpose: str, binding: bytes, invite_digest: bytes | None = None) -> Ceremony:
        binding_digest = _binding_digest(binding)
        ceremony_id, challenge = secrets.token_bytes(32), secrets.token_bytes(32)
        user_handle = secrets.token_bytes(32) if purpose == "register" else None
        with self._connection(write=True) as db:
            now = self._now()
            duration = self.ceremony_seconds
            if purpose == "register":
                invite = self._active_invite(db, invite_digest, now)
                if invite is None:
                    raise _reject()
                duration = min(duration, invite["expires_at"] - now)
                options = self._verifier.registration_options(
                    rp_id=self.rp_id, display_name=invite["display_name"],
                    user_handle=user_handle, challenge=challenge, timeout_ms=duration * 1000,
                )
            else:
                options = self._verifier.authentication_options(
                    rp_id=self.rp_id, challenge=challenge, timeout_ms=duration * 1000,
                )
            db.execute(
                """INSERT INTO relay_owner_ceremony
                   (id, purpose, challenge, binding_digest, invite_digest, user_handle, expires_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (ceremony_id, purpose, challenge, binding_digest, invite_digest, user_handle,
                 now + duration),
            )
        return Ceremony(_encode(ceremony_id), options)

    @staticmethod
    def _active_invite(db: sqlite3.Connection, digest: bytes | None, now: int):
        return db.execute(
            """SELECT display_name, expires_at FROM relay_owner_invite
               WHERE digest = ? AND consumed_at IS NULL AND expires_at > ?""", (digest, now),
        ).fetchone()

    def start_registration(self, invitation_token: str, *, browser_binding: bytes) -> Ceremony:
        secret = _decode(invitation_token, max_length=32, fixed_length=32)
        return self._start("register", browser_binding, hashlib.sha256(secret).digest())

    def start_authentication(self, *, browser_binding: bytes) -> Ceremony:
        """No owner-handle input: discoverable credential login, no owner lookup."""
        return self._start("authenticate", browser_binding)

    @staticmethod
    def _ceremony(db: sqlite3.Connection, ceremony_id: bytes, purpose: str,
                  binding_digest: bytes, now: int):
        row = db.execute(
            """SELECT * FROM relay_owner_ceremony
               WHERE id = ? AND purpose = ? AND expires_at > ?""", (ceremony_id, purpose, now),
        ).fetchone()
        if row is None or not hmac.compare_digest(row["binding_digest"], binding_digest):
            raise _reject()
        return row

    def finish_registration(self, ceremony_id: str, credential: dict[str, Any],
                            *, browser_binding: bytes) -> Owner:
        cid = _decode(ceremony_id, max_length=32, fixed_length=32)
        binding = _binding_digest(browser_binding)
        expected_id = _credential_id(credential)
        with self._connection() as db:
            row = self._ceremony(db, cid, "register", binding, self._now())
            if self._active_invite(db, row["invite_digest"], self._now()) is None:
                raise _reject()
        verified = self._verifier.verify_registration(
            credential, challenge=row["challenge"], origin=self.origin, rp_id=self.rp_id,
        )
        if (
            not hmac.compare_digest(verified.id, expected_id)
            or not 0 < len(verified.public_key) <= 16384
            or not 0 <= verified.sign_count <= 4294967295
        ):
            raise _reject()
        try:
            with self._connection(write=True) as db:
                now = self._now()
                current = self._ceremony(db, cid, "register", binding, now)
                invite_digest, owner_id = current["invite_digest"], current["user_handle"]
                invite = self._active_invite(db, invite_digest, now)
                if invite is None:
                    raise _reject()
                owner = Owner(_encode(owner_id), invite["display_name"])
                db.execute("INSERT INTO relay_owner VALUES(?,?,?)", (owner_id, owner.display_name, now))
                db.execute(
                    "INSERT INTO relay_owner_credential VALUES(?,?,?,?,?)",
                    (verified.id, owner_id, verified.public_key, verified.sign_count, now),
                )
                changed = db.execute(
                    """UPDATE relay_owner_invite SET consumed_at = ?, owner_id = ?
                       WHERE digest = ? AND consumed_at IS NULL AND expires_at > ?""",
                    (now, owner_id, invite_digest, now),
                ).rowcount
                if changed != 1:
                    raise _reject()
                db.execute("DELETE FROM relay_owner_ceremony WHERE invite_digest = ?", (invite_digest,))
        except sqlite3.IntegrityError:
            raise _reject() from None
        return owner

    @staticmethod
    def _find_credential(db: sqlite3.Connection, credential_id: bytes):
        return db.execute(
            """SELECT c.public_key, c.sign_count, c.owner_id, o.display_name
               FROM relay_owner_credential c JOIN relay_owner o ON c.owner_id = o.id
               WHERE c.id = ?""",
            (credential_id,),
        ).fetchone()

    def finish_authentication(self, ceremony_id: str, credential: dict[str, Any],
                              *, browser_binding: bytes) -> Owner:
        cid = _decode(ceremony_id, max_length=32, fixed_length=32)
        binding = _binding_digest(browser_binding)
        credential_id = _credential_id(credential)
        user_handle = _decode(credential["response"].get("userHandle"), max_length=32, fixed_length=32)
        with self._connection() as db:
            row = self._ceremony(db, cid, "authenticate", binding, self._now())
            key = self._find_credential(db, credential_id)
            if key is None or not hmac.compare_digest(user_handle, key["owner_id"]):
                raise _reject()
        new_counter = self._verifier.verify_authentication(
            credential, challenge=row["challenge"], origin=self.origin, rp_id=self.rp_id,
            public_key=key["public_key"], sign_count=key["sign_count"],
        )
        if not (
            0 <= new_counter <= 4294967295
            and ((new_counter == key["sign_count"] == 0) or new_counter > key["sign_count"])
        ):
            raise _reject()
        with self._connection(write=True) as db:
            self._ceremony(db, cid, "authenticate", binding, self._now())
            changed = db.execute(
                """UPDATE relay_owner_credential SET sign_count = ?
                   WHERE id = ? AND owner_id = ? AND public_key = ? AND sign_count = ?""",
                (new_counter, credential_id, key["owner_id"], key["public_key"], key["sign_count"]),
            ).rowcount
            if changed != 1:
                raise _reject()
            db.execute("DELETE FROM relay_owner_ceremony WHERE id = ?", (cid,))
        return Owner(_encode(key["owner_id"]), key["display_name"])

    def cleanup_expired(self) -> None:
        """Call from maintenance worker; explicit expiry checks do not depend on cleanup."""
        with self._connection(write=True) as db:
            now = self._now()
            db.execute("DELETE FROM relay_owner_ceremony WHERE expires_at <= ?", (now,))
            db.execute("DELETE FROM relay_owner_invite WHERE expires_at <= ?", (now,))
