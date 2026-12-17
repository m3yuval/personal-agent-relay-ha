"""Non-synthetic staging configuration, file custody, and server identity."""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
from pathlib import Path
import stat
from typing import Mapping
from urllib.parse import urlsplit

MAX_PACKET_BYTES = 131_072
MAX_REQUEST_FIELDS = 48
MAX_HTTP_HEADERS = 64
MAX_HEADER_BYTES = 16_384
MAX_BODY_FRAMES = 1024
MAX_BODY_SECONDS = 10
_HOST = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")


class ConfigurationRejected(RuntimeError):
    """Redacted startup failure. Messages must not contain received values."""


def _private_dir(raw: str) -> Path:
    try:
        path = Path(raw)
        if not path.is_absolute() or path != path.resolve(strict=True):
            raise ConfigurationRejected("required canonical private directory")
        info = path.stat()
    except (OSError, RuntimeError, ValueError):
        raise ConfigurationRejected("required canonical private directory") from None
    mode = stat.S_IMODE(info.st_mode)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or mode & 0o077 or mode & 0o700 != 0o700:
        raise ConfigurationRejected("required owner-only private directory")
    return path


def _file_mode(info) -> bool:
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
            and not stat.S_IMODE(info.st_mode) & 0o7177)


def open_private(path: Path, flags: int, *, mode=0o600) -> int:
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, mode)
    except OSError:
        raise ConfigurationRejected("required private regular file unavailable") from None
    try:
        if not _file_mode(os.fstat(fd)):
            raise ConfigurationRejected("required owner-only regular file")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _read_key(path: Path) -> bytes:
    fd = open_private(path, os.O_RDONLY)
    try:
        with os.fdopen(fd, "rb") as source:
            key = source.read(33)
    except OSError:
        raise ConfigurationRejected("required provisioned key unavailable") from None
    if len(key) != 32:
        raise ConfigurationRejected("provisioned keys must contain exactly 32 raw bytes")
    return key


def _origin(raw: str) -> tuple[str, str, str]:
    try:
        parts = urlsplit(raw)
        if parts.scheme != "https" or parts.hostname is None or not _HOST.fullmatch(parts.hostname):
            raise ValueError
        host = parts.hostname
        port = parts.port
        authority = host + (f":{port}" if port not in (None, 443) else "")
        if len(host) > 253 or (port is not None and not 1 <= port <= 65535) or raw != "https://" + authority:
            raise ValueError
    except (AttributeError, ValueError, TypeError):
        raise ConfigurationRejected("set a canonical HTTPS origin with a DNS hostname") from None
    return raw, authority, host


@dataclass(frozen=True, repr=False)
class Config:
    origin: str
    authority: str
    hostname: str
    state: Path
    key_dir: Path
    queue_key: bytes
    event_key: bytes
    django_key: bytes

    def __post_init__(self):
        if _origin(self.origin) != (self.origin, self.authority, self.hostname):
            raise ConfigurationRejected("inconsistent staging origin")
        if not isinstance(self.state, Path) or not isinstance(self.key_dir, Path):
            raise ConfigurationRejected("private directories must be file-backed paths")
        _private_dir(str(self.state))
        _private_dir(str(self.key_dir))
        if self.state == self.key_dir or self.state in self.key_dir.parents or self.key_dir in self.state.parents:
            raise ConfigurationRejected("state and key directories must be separate")
        supplied = (self.queue_key, self.event_key, self.django_key)
        if any(type(key) is not bytes or len(key) != 32 for key in supplied) or len(set(supplied)) != 3:
            raise ConfigurationRejected("service keys must be independently provisioned")

    @classmethod
    def load(cls, env: Mapping[str, str] = os.environ) -> Config:
        try:
            raw = env["RELAY_STAGING_ORIGIN"]
            state_value = env["RELAY_STAGING_STATE_DIR"]
            key_value = env["RELAY_STAGING_KEY_DIR"]
        except KeyError:
            raise ConfigurationRejected("staging origin, state directory and key directory are required") from None
        origin, authority, hostname = _origin(raw)
        state, key_dir = _private_dir(state_value), _private_dir(key_value)
        if state == key_dir or state in key_dir.parents or key_dir in state.parents:
            raise ConfigurationRejected("state and key directories must be separate")
        keys = tuple(_read_key(key_dir / name) for name in ("queue.key", "events.key", "django.key"))
        if len(set(keys)) != len(keys):
            raise ConfigurationRejected("service keys must be independently provisioned")
        return cls(origin, authority, hostname, state, key_dir, *keys)

    @property
    def relay_db(self) -> Path:
        return self.state / "relay.sqlite"

    @property
    def event_db(self) -> Path:
        return self.state / "events.sqlite"

    @property
    def owner_db(self) -> Path:
        return self.state / "owner-auth.sqlite"

    @property
    def oauth_db(self) -> Path:
        return self.state / "oauth.sqlite"
