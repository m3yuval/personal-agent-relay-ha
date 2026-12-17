"""Trusted HA bootstrap; touches only this app's /data and drops root before imports."""
import os
from pathlib import Path
import stat
import sys

DATA = Path("/data")
UID = GID = 65532


def prepare_directories():
    if DATA.resolve(strict=True) != DATA:
        raise RuntimeError
    if (m := DATA.stat()).st_uid != 0 or stat.S_IMODE(m.st_mode) & 0o022:
        raise RuntimeError
    for path in (DATA / "relay-runtime", DATA / "relay-keys"):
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
        prepare_directories()
        os.setgroups([])
        os.setgid(GID)
        os.setuid(UID)
        if os.getresuid() != (UID,) * 3 or os.getresgid() != (GID,) * 3 or os.getgroups():
            raise RuntimeError
        # Re-exec with a minimal environment. No Supervisor token or host-backed
        # config is available to Django, and ordinary Python flags ignore user site.
        os.execve(sys.executable,
                  [sys.executable, "-I", "-B", "-u", "/opt/relay/launcher.py"],
                  {"PATH": "/opt/venv/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/nonexistent"})
    except Exception:
        print("Relay local readiness blocked before startup; no listener started.", file=sys.stderr)
        raise SystemExit(1)

