"""Trusted HA bootstrap; touches only this app's /data and drops root before imports."""
import ctypes
import json
import re
import os
from pathlib import Path
import stat
import sys

DATA = Path("/data")
UID = GID = 65532
ORIGIN_DIR = Path("/config")
MAX_OPTIONS = 4096
PEM_NAMES = ("origin-fullchain.pem", "origin-key.pem", "origin-ca.pem")
HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")


def parse_options(raw):
    pairs = json.loads(raw.decode("utf-8"), object_pairs_hook=list)
    if not isinstance(pairs, list) or any(not isinstance(x, tuple) for x in pairs):
        raise ValueError("invalid Relay staging options")
    # An empty JSON array should not be accepted as an empty object.
    if raw.lstrip()[:1] != b"{":
        raise ValueError("invalid Relay staging options")
    options = dict(pairs)
    if len(options) != len(pairs) or set(options) - {"enable_staging_bridge", "enable_plaintext_probe", "staging_hostname"}:
        raise ValueError("invalid Relay staging options")
    enabled = options.get("enable_staging_bridge", False)
    plaintext = options.get("enable_plaintext_probe", False)
    name = options.get("staging_hostname", "")
    if type(enabled) is not bool or type(plaintext) is not bool or type(name) is not str:
        raise ValueError("invalid Relay staging options")
    if enabled and plaintext:
        raise ValueError("choose one Relay bridge transport")
    if not (enabled or plaintext):
        return "local", None
    if len(name) > 253 or not HOSTNAME.fullmatch(name) or name == "relay.readiness.test":
        raise ValueError("invalid Relay staging hostname")
    return ("http" if plaintext else "https"), name


def read_staging_options():
    path = DATA / "options.json"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        if os.path.lexists(path):
            raise
        return "local", None
    with os.fdopen(fd, "rb") as source:
        mode = os.fstat(source.fileno())
        if (not stat.S_ISREG(mode.st_mode) or mode.st_uid != 0 or mode.st_nlink != 1
                or stat.S_IMODE(mode.st_mode) & 0o7022 or mode.st_size > MAX_OPTIONS):
            raise ValueError("unsafe Relay staging options")
        raw = source.read(MAX_OPTIONS + 1)
    if len(raw) > MAX_OPTIONS:
        raise ValueError("invalid Relay staging options")
    return parse_options(raw)


def bridge_pem_descriptors():
    fd = os.open(ORIGIN_DIR, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    opened = []
    try:
        st = os.fstat(fd)
        if st.st_uid != 0 or stat.S_IMODE(st.st_mode) & 0o022:
            raise ValueError("unsafe app-specific certificate directory")
        for index, name in enumerate(PEM_NAMES):
            try:
                child = os.open(name, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=fd)
            except FileNotFoundError:
                if index == 2:
                    continue
                raise
            opened.append(child)
            info = os.fstat(child)
            bad_mode = (stat.S_IMODE(info.st_mode) & (0o7177 if index == 1 else 0o7022))
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or bad_mode or not 1 <= info.st_size <= 65536):
                raise ValueError("unsafe dedicated origin certificate material")
            os.set_inheritable(child, True)
        return opened
    except BaseException:
        for child in opened:
            os.close(child)
        raise
    finally:
        os.close(fd)



def lock_privileges():
    libc = ctypes.CDLL(None, use_errno=True)
    prctl = libc.prctl
    prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    prctl.restype = ctypes.c_int
    if prctl(38, 1, 0, 0, 0) != 0 or prctl(39, 0, 0, 0, 0) != 1:
        raise RuntimeError


def prepare_directories(bridge=False):
    if DATA.resolve(strict=True) != DATA:
        raise RuntimeError
    if (m := DATA.stat()).st_uid != 0 or stat.S_IMODE(m.st_mode) & 0o022:
        raise RuntimeError
    names = ("relay-bridge-runtime", "relay-bridge-keys") if bridge else ("relay-runtime", "relay-keys")
    for path in (DATA / names[0], DATA / names[1]):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            fresh = False
        else:
            fresh = True
        flags = os.O_RDONLY if fresh else os.O_PATH
        fd = os.open(path, flags | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if fresh:
                os.fchown(fd, UID, GID)
            st = os.fstat(fd)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != UID or st.st_gid != GID
                    or stat.S_IMODE(st.st_mode) != 0o700):
                raise RuntimeError
        finally:
            os.close(fd)


if __name__ == "__main__":
    try:
        if os.geteuid() != 0 or len(sys.argv) != 1:
            raise RuntimeError
        os.umask(0o077)
        lock_privileges()
        try:
            profile, hostname = read_staging_options()
        except (OSError, ValueError, TypeError, RecursionError):
            print("Relay readiness blocked: STAGING_OPTIONS_INVALID.", file=sys.stderr)
            raise SystemExit(1)
        descriptors = []
        if profile == "https":
            try:
                descriptors = bridge_pem_descriptors()
            except (OSError, ValueError):
                print("Relay readiness blocked: ORIGIN_TLS_FILES_REQUIRED.", file=sys.stderr)
                raise SystemExit(1)
        if profile != "http":
            prepare_directories(bridge=profile == "https")
        os.setgroups([])
        os.setgid(GID)
        os.setuid(UID)
        if os.getresuid() != (UID,) * 3 or os.getresgid() != (GID,) * 3 or os.getgroups():
            raise RuntimeError
        if profile != "http" and not os.access(DATA, os.X_OK):
            print("Relay local readiness blocked: DATA_NOT_TRAVERSABLE.", file=sys.stderr)
            raise SystemExit(1)
        # Re-exec with a minimal environment. No Supervisor token or host-backed
        # config is available to Django, and ordinary Python flags ignore user site.
        env = {"PATH": "/opt/venv/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"}
        if profile == "http":
            env["RELAY_PLAINTEXT_HOSTNAME"] = hostname
            os.execve(sys.executable, [sys.executable, "-I", "-B", "-u", "/opt/relay/http_probe.py"], env)
        if profile == "https":
            env["RELAY_BRIDGE_HOSTNAME"] = hostname
            env["RELAY_BRIDGE_PEM_FDS"] = ",".join(map(str, descriptors))
        os.execve(sys.executable, [sys.executable, "-I", "-B", "-u", "/opt/relay/launcher.py"], env)
    except Exception:
        print("Relay local readiness blocked before startup; no listener started.", file=sys.stderr)
        raise SystemExit(1)



