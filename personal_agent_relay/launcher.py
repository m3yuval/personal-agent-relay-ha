"""Persistent guarded Relay for container-internal local readiness, never a LAN app."""
import asyncio
from contextlib import closing, suppress
from datetime import datetime, timedelta, timezone
import fcntl
import os
from pathlib import Path
import socket
import ssl
import sys
from tempfile import TemporaryDirectory

HOST = "relay.readiness.test"
BIND = "127.0.0.1"
PORT = 8443
STATE = Path("/data/relay-runtime")
KEYS = Path("/data/relay-keys")
SOURCE = Path(__file__).resolve().parent / "source"
KEY_NAMES = {"queue.key", "events.key", "django.key"}
ACTIVE_FILES = {"relay.sqlite", "events.sqlite", "owner-auth.sqlite", "oauth.sqlite"}
SEALED = b"Relay local readiness v1\n"
DENIED = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
          "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto",
          "socket.sendmsg", "os.system", "os.exec", "os.posix_spawn",
          "subprocess.Popen", "os.fork", "os.forkpty"}


def network_guard(address):
    def audit(event, values):
        if (event in DENIED or
                (event == "socket.__new__" and
                 (values[1] not in (socket.AF_INET, socket.AF_UNIX)
                  or values[2] & 0xF != socket.SOCK_STREAM)) or
                (event in {"socket.bind", "socket.connect"} and values[1] != address)):
            raise RuntimeError("Relay local readiness network scope exceeded")
    sys.addaudithook(audit)


def write_private(path, raw):
    from relay_service.config import open_private
    with os.fdopen(open_private(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY), "wb") as out:
        out.write(raw)
        out.flush()
        os.fsync(out.fileno())


def read_private(path, limit):
    from relay_service.config import open_private
    with os.fdopen(open_private(path, os.O_RDONLY), "rb") as source:
        return source.read(limit)


def fsync_dir(path):
    fd = os.open(path, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare_empty(state, keys):
    ready = state / "initialized"
    if os.path.lexists(ready):
        if (read_private(ready, len(SEALED) + 1) != SEALED or
                not ACTIVE_FILES.issubset(p.name for p in state.iterdir()) or
                {p.name for p in keys.iterdir()} != KEY_NAMES):
            raise RuntimeError("incomplete state set")
        return False
    if {p.name for p in state.iterdir()} != {"launcher.lock"} or any(keys.iterdir()):
        raise RuntimeError("nonempty uninitialized state")
    for name in sorted(KEY_NAMES):
        write_private(keys / name, os.urandom(32))
    fsync_dir(keys)
    write_private(state / "oauth.sqlite", b"")
    fsync_dir(state)
    import django
    from django.core.management import call_command
    django.setup()
    call_command("migrate", interactive=False, verbosity=0)
    return True


def issue_loopback_tls(folder):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Relay container-local readiness CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, HOST)])

    def cert(subject, issuer, public):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
                .public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=2)).not_valid_after(now + timedelta(days=30)))

    ca = (cert(ca_name, ca_name, ca_key.public_key())
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
          .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
          .sign(ca_key, hashes.SHA256()))
    leaf = (cert(leaf_name, ca_name, leaf_key.public_key())
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256()))
    trust, certfile, key = (folder / name for name in ("ca.pem", "leaf.pem", "leaf.key"))
    write_private(trust, ca.public_bytes(serialization.Encoding.PEM))
    write_private(certfile, leaf.public_bytes(serialization.Encoding.PEM))
    write_private(key, leaf_key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return trust, certfile, key


async def selfcheck(trust, port):
    ctx = ssl.create_default_context(cafile=str(trust))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    reader, writer = await asyncio.open_connection(BIND, port, ssl=ctx, server_hostname=HOST)
    try:
        writer.write((f"GET /healthz HTTP/1.1\r\nHost: {HOST}:{port}\r\n"
                      "Connection: close\r\n\r\n").encode("ascii"))
        await writer.drain()
        raw = await reader.read(1024)
        while len(raw) < 1024:
            tail = await reader.read(1024 - len(raw))
            if not tail:
                break
            raw += tail
        # h11 handles chunked transfer and complete response framing.
        import h11
        parser = h11.Connection(h11.CLIENT)
        parser.send(h11.Request(method=b"GET", target=b"/healthz",
                                headers=[(b"host", f"{HOST}:{port}".encode("ascii"))]))
        parser.send(h11.EndOfMessage())
        parser.receive_data(raw)
        first = parser.next_event()
        body = bytearray()
        complete = False
        for _ in range(16):
            event = parser.next_event()
            if isinstance(event, h11.EndOfMessage):
                complete = True
                break
            if not isinstance(event, h11.Data):
                break
            body.extend(event.data)
        if (not isinstance(first, h11.Response) or first.status_code != 200 or
                (b"cache-control", b"no-store") not in first.headers or not complete
                 or body != b'{"status": "ok"}'):
            raise RuntimeError("local TLS readiness failure")
    finally:
        writer.close()
        with suppress(OSError):
            await writer.wait_closed()


async def serve(shell, listener, files):
    import uvicorn
    trust, certfile, key = files
    port = listener.getsockname()[1]
    cfg = uvicorn.Config(
        shell, host=BIND, port=port, interface="asgi3", loop="asyncio", http="h11",
        ws="none", lifespan="off", workers=1, proxy_headers=False, forwarded_allow_ips=[],
        access_log=False, log_config=None, log_level="critical", server_header=False,
        ssl_certfile=str(certfile), ssl_keyfile=str(key), backlog=16,
        limit_concurrency=16, timeout_keep_alive=1, timeout_graceful_shutdown=2,
    )
    cfg.load()
    cfg.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    cfg.ssl.set_servername_callback(
        lambda _connection, name, _context:
        None if name == HOST else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
    )
    server = uvicorn.Server(cfg)
    service = asyncio.create_task(server.serve(sockets=[listener]))
    try:
        async with asyncio.timeout(10):
            while not server.started:
                if service.done():
                    await service
                    raise RuntimeError("internal server did not start")
                await asyncio.sleep(0.025)
            if len(server.servers) != 1 or not server.servers[0].sockets or len(server.servers[0].sockets) != 1:
                raise RuntimeError("unexpected listener count")
            await selfcheck(trust, port)
        print("Relay local HTTPS readiness OK; no host port or external connection.", flush=True)
        # Unlike the earlier offline check, the local service remains running.
        await service
    finally:
        server.should_exit = True
        if not service.done():
            await service


def run(state, keys, port):
    policy = (BIND, port)
    network_guard(policy)
    os.environ.update(DJANGO_SETTINGS_MODULE="relay_service.settings", RELAY_STAGING_ORIGIN=f"https://{HOST}:{port}",
                      RELAY_STAGING_STATE_DIR=str(state), RELAY_STAGING_KEY_DIR=str(keys))
    from relay_service.config import open_private
    from relay_service.application import create_application
    with closing(os.fdopen(open_private(state / "launcher.lock", os.O_CREAT | os.O_RDWR), "rb")) as locked:
        fcntl.flock(locked.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        fresh = prepare_empty(state, keys)
        with create_application() as shell, TemporaryDirectory(prefix="relay-readiness-", dir="/tmp") as temp:
            if fresh:
                write_private(state / "initialized", SEALED)
                fsync_dir(state)
            files = issue_loopback_tls(Path(temp))
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listen:
                listen.bind(policy)
                asyncio.run(serve(shell, listen, files))


if __name__ == "__main__":
    try:
        if (os.geteuid() != 65532 or len(sys.argv) != 1 or
                os.getresuid() != (65532,) * 3 or os.getresgid() != (65532,) * 3):
            raise RuntimeError
        os.umask(0o077)
        sys.path.insert(0, str(SOURCE))
        run(STATE, KEYS, PORT)
    except Exception:
        print("Relay local readiness failed. No external connection was enabled.", file=sys.stderr)
        raise SystemExit(1)

