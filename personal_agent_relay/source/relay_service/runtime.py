"""Guarded local state assembly. No listener, fetcher, or dispatch worker."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager, closing
from dataclasses import dataclass, field
import fcntl
import hmac
import os
from pathlib import Path
import sqlite3
import time
from typing import Callable

from relay.callback_policy import CallbackTarget, InvalidCallback
from relay.core import RelayCore
from relay.directory import Directory
from relay.event_subscriptions import DotSubscriptionRegistry, RegistryError, VerificationResponse
from relay.queue import Agent
from relay.owner_auth import OwnerAuth
from relay.wake_contracts import PreparedPost
from .config import ConfigurationRejected, Config, open_private


class StartupRejected(RuntimeError):
    """Redacted startup checks failed."""


@dataclass(frozen=True, repr=False)
class EventHooks:
    destination: Callable[[str], CallbackTarget]
    verify: Callable[[CallbackTarget, PreparedPost], VerificationResponse]
    receive_eligible: Callable[[Agent], bool]
    subscription_authority: Callable[[Agent, int], str | None] | None = None

    def __post_init__(self):
        if (not all(map(callable, (self.destination, self.verify, self.receive_eligible)))
                or self.subscription_authority is not None and not callable(self.subscription_authority)):
            raise ConfigurationRejected("explicit verifier and durable event eligibility are required")


def _deny_destination(_: str) -> CallbackTarget:
    raise InvalidCallback("callback transport disabled")


def _check_files(path: Path, *, create: bool) -> None:
    if create:
        fd = open_private(path, os.O_CREAT | os.O_RDWR)
    else:
        fd = open_private(path, os.O_RDONLY)
    os.close(fd)
    for ext in ("-wal", "-shm", "-journal"):
        sidecar = Path(str(path) + ext)
        if os.path.lexists(sidecar):
            with closing(os.fdopen(open_private(sidecar, os.O_RDONLY), "rb")):
                pass


def _readonly_db(path: Path):
    # Don't create an empty database if a mounted file is removed.
    return closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=0.25))


def _require_schema(path: Path, tables: frozenset[str]) -> bool:
    with _readonly_db(path) as db:
        observed = set(row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'"))
        return tables.issubset(observed)


_OAUTH_SCHEMA = frozenset({"django_migrations", "django_session", "auth_user",
                           "oauth2_provider_application", "oauth2_provider_accesstoken",
                           "oauth_spike_agentbinding", "oauth_spike_receivewakeentitlement",
                           "owner_web_ownerprincipal"})
_RELAY_SCHEMA = frozenset({"relay_service_instance", "relaydir_owners",
                           "relayq_messages", "relaypush_jobs"})
_EVENT_SCHEMA = frozenset({"relayevent_meta", "relayevent_subscriptions"})
_OWNER_SCHEMA = frozenset({"relay_owner", "relay_owner_credential", "relay_owner_invite", "relay_owner_ceremony"})


def _instance_proof(config: Config) -> bytes:
    return hmac.digest(config.queue_key, b"relay-staging-instance-v1\0"
        + config.origin.encode("ascii") + b"\0"
        + hmac.digest(config.django_key, b"relay-staging-django-v1", "sha256")
        + hmac.digest(config.event_key, b"relay-staging-events-v1", "sha256"), "sha256")


def require_existing_instance(config: Config) -> None:
    """Authenticate previous app-owned state read-only before an additive upgrade."""
    for p in (config.relay_db, config.event_db, config.owner_db, config.oauth_db):
        _check_files(p, create=False)
    previous_oauth = _OAUTH_SCHEMA - {"oauth_spike_receivewakeentitlement"}
    if not (_require_schema(config.relay_db, _RELAY_SCHEMA)
            and _require_schema(config.event_db, _EVENT_SCHEMA)
            and _require_schema(config.owner_db, _OWNER_SCHEMA)
            and _require_schema(config.oauth_db, previous_oauth)):
        raise StartupRejected("existing staging state is incomplete")
    with _readonly_db(config.relay_db) as db:
        row = db.execute("SELECT seal FROM relay_service_instance WHERE version=1").fetchone()
        if row is None or type(row[0]) is not bytes or not hmac.compare_digest(row[0], _instance_proof(config)):
            raise StartupRejected("service identity does not match existing state")


def _check_instance(config: Config) -> None:
    proof = _instance_proof(config)
    with closing(sqlite3.connect(config.relay_db, isolation_level=None, timeout=1)) as db:
        db.execute("PRAGMA trusted_schema=OFF")
        db.execute("PRAGMA synchronous=FULL")
        try:
            db.execute("BEGIN IMMEDIATE")
            tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "relay_service_instance" not in tables:
                if tables:  # Never silently adopt state encrypted with another key.
                    raise StartupRejected("unbound Relay database")
                db.execute("CREATE TABLE relay_service_instance "
                           "(version INTEGER PRIMARY KEY CHECK(version=1), seal BLOB NOT NULL)")
                db.execute("INSERT INTO relay_service_instance VALUES(1, ?)", (proof,))
            else:
                row = db.execute("SELECT seal FROM relay_service_instance WHERE version=1").fetchone()
                if row is None or type(row[0]) is not bytes or not hmac.compare_digest(row[0], proof):
                    raise StartupRejected("service identity does not match existing state")
            db.commit()
        except BaseException:
            if db.in_transaction:
                db.rollback()
            raise


@dataclass(repr=False)
class RuntimeState:
    config: Config
    directory: Directory
    core: RelayCore
    registry: DotSubscriptionRegistry
    owner_auth: OwnerAuth
    hooks: EventHooks | None
    _active: bool = field(default=True, init=False)

    def ready(self) -> bool:
        if not self._active:
            return False
        try:
            for p in (self.config.relay_db, self.config.event_db, self.config.owner_db, self.config.oauth_db):
                _check_files(p, create=False)
            return (_require_schema(self.config.relay_db, _RELAY_SCHEMA)
                    and _require_schema(self.config.event_db, _EVENT_SCHEMA)
                    and _require_schema(self.config.owner_db, _OWNER_SCHEMA)
                    and _require_schema(self.config.oauth_db, _OAUTH_SCHEMA))
        except (ConfigurationRejected, sqlite3.Error, OSError):
            return False


@contextmanager
def open_runtime(config: Config, *, events: EventHooks | None = None,
                 clock_ms: Callable[[], int] = lambda: time.time_ns() // 1_000_000):
    """Open and release private state; callers must stop in-flight users before close."""
    if not callable(clock_ms) or not isinstance(config, Config) or (
            events is not None and not isinstance(events, EventHooks)):
        raise ConfigurationRejected("explicit guarded staging runtime configuration required")
    with ExitStack() as cleanup:
        try:
            lock = open_private(config.state / "staging.lock", os.O_CREAT | os.O_RDWR)
            cleanup.callback(os.close, lock)
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                raise StartupRejected("staging state is already in use") from None
            _check_files(config.oauth_db, create=False)
            if not _require_schema(config.oauth_db, _OAUTH_SCHEMA):
                raise StartupRejected("OAuth state must be explicitly migrated")
            # Check existing event state before binding a newly created Relay state.
            state_paths = (config.relay_db, config.event_db, config.owner_db)
            if len({os.path.lexists(path) for path in state_paths}) != 1:
                raise StartupRejected("incomplete Relay state set")
            for p in state_paths:
                _check_files(p, create=True)
            _check_instance(config)
            directory = Directory(config.relay_db, clock_ms=clock_ms)
            core = RelayCore(config.relay_db, config.queue_key, accepted=directory.accepted,
                             agent_enabled=directory.agent_enabled, clock_ms=clock_ms)
            cleanup.callback(core.close)

            def eligible(agent):
                return (events is not None and directory.agent_enabled(agent)
                        and events.receive_eligible(agent) is True)

            registry = DotSubscriptionRegistry(config.event_db, config.event_key,
                validate_destination=events.destination if events is not None else _deny_destination,
                eligible=eligible, clock_ms=clock_ms)
            cleanup.callback(registry.close)
            owner_auth = OwnerAuth(config.owner_db, origin=config.origin,
                                   clock=lambda: clock_ms() / 1000)
            state = RuntimeState(config, directory, core, registry, owner_auth, events)
            if not state.ready():
                raise StartupRejected("staging state is not ready")
        except ConfigurationRejected as exc:
            raise StartupRejected(str(exc)) from None
        except (sqlite3.Error, RuntimeError, RegistryError, OSError) as exc:
            if isinstance(exc, StartupRejected):
                raise
            raise StartupRejected("staging state cannot be opened") from None
        try:
            yield state
        finally:
            state._active = False
