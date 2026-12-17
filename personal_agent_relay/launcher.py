"""Guarded local readiness and explicit TLS-only staging bridge readiness."""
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
BRIDGE_STATE = Path("/data/relay-bridge-runtime")
BRIDGE_KEYS = Path("/data/relay-bridge-keys")
SOURCE = Path(__file__).resolve().parent / "source"
KEY_NAMES = {"queue.key", "events.key", "django.key"}
ACTIVE_FILES = {"relay.sqlite", "events.sqlite", "owner-auth.sqlite", "oauth.sqlite"}
SEALED = b"Relay local readiness v1\n"
DENIED = {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
          "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto",
          "socket.sendmsg", "os.system", "os.exec", "os.posix_spawn",
          "subprocess.Popen", "os.fork", "os.forkpty"}


def network_guard(bind_address, self_address=None):
    self_address = bind_address if self_address is None else self_address
    def audit(event, values):
        if (event in DENIED or
                (event == "socket.__new__" and
                 (values[1] not in (socket.AF_INET, socket.AF_UNIX)
                  or values[2] & 0xF != socket.SOCK_STREAM)) or
                (event == "socket.bind" and values[1] != bind_address) or
                (event == "socket.connect" and values[1] != self_address)):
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


def upgrade_existing():
    """Permit only the known additive schema step, before opening a socket."""
    from django.conf import settings
    from relay_service.config import open_private
    from relay_service.runtime import require_existing_instance

    import django
    from django.db import connections
    from django.db.migrations.executor import MigrationExecutor

    cfg = settings.RELAY_STAGING_CONFIG
    with closing(os.fdopen(open_private(cfg.state / "staging.lock", os.O_RDWR), "rb")) as stage_lock:
        # The caller already holds launcher.lock. No concurrent guarded
        # runtime may hold staging.lock while this migration can write.
        fcntl.flock(stage_lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        require_existing_instance(cfg)
        django.setup()
        try:
            connection = connections["default"]
            executor = MigrationExecutor(connection)
            executor.loader.check_consistent_history(connection)
            if executor.loader.applied_migrations.keys() - executor.loader.graph.nodes.keys():
                raise RuntimeError("unsupported existing migration history")
            targets = executor.loader.graph.leaf_nodes()
            plan = executor.migration_plan(targets)
            if plan:
                expected = [("oauth_spike", "0002_receive_wake_entitlement", False)]
                if [(m.app_label, m.name, reverse) for m, reverse in plan] != expected:
                    raise RuntimeError("unsupported existing schema")
                # The migration adds only the new empty table. Django owns the
                # SQLite atomic DDL transaction; don't wrap it in another.
                executor.migrate(targets, plan=plan)
        finally:
            connections.close_all()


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


class BridgeRejected(RuntimeError):
    """Fixed public log token at startup; no input details."""


class BridgeProfile:
    def __init__(self, hostname, pem_fds):
        self.hostname = hostname
        self.bind = "0.0.0.0"
        self.pem_fds = pem_fds

    @property
    def origin(self):
        return "https://" + self.hostname


def bridge_from_env():
    hostname = os.environ.pop("RELAY_BRIDGE_HOSTNAME", None)
    raw = os.environ.pop("RELAY_BRIDGE_PEM_FDS", None)
    if hostname is None and raw is None:
        return None
    if not hostname or not raw:
        raise BridgeRejected("STAGING_OPTIONS_INVALID")
    try:
        fields = raw.split(",")
        if len(fields) not in (2, 3) or any(not f.isascii() or not f.isdecimal() for f in fields):
            raise ValueError
        fds = tuple(map(int, fields))
        if len(set(fds)) != len(fds) or min(fds) < 3:
            raise ValueError
        for fd in fds:
            os.set_inheritable(fd, False)
    except (ValueError, OSError):
        raise BridgeRejected("ORIGIN_TLS_FILES_REQUIRED") from None
    return BridgeProfile(hostname, fds)


def bridge_tls_files(profile, folder):
    from cryptography import x509
    values = []
    try:
        for fd in profile.pem_fds:
            with os.fdopen(fd, "rb") as source:
                value = source.read(65537)
            if not 1 <= len(value) <= 65536:
                raise ValueError
            values.append(value)
        cert, key = folder / "origin-fullchain.pem", folder / "origin-key.pem"
        write_private(cert, values[0])
        write_private(key, values[1])
        trust = None
        if len(values) == 3:
            trust = folder / "origin-ca.pem"
            write_private(trust, values[2])
        leaf = x509.load_pem_x509_certificates(values[0])[0]
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if len(san) != 1 or san.get_values_for_type(x509.DNSName) != [profile.hostname]:
            raise ValueError
        # Full serverAuth chain validation and exact TLS name before any bind.
        verify_origin_certificate(trust, cert, key, profile.hostname)
        return trust, cert, key
    except (ValueError, OSError, IndexError, x509.ExtensionNotFound):
        raise BridgeRejected("ORIGIN_TLS_CERTIFICATE_REJECTED") from None


def client_tls_context(trust):
    # Start from the OS trust store for a dedicated public certificate. An app
    # private CA, if installed, is a scoped trust root, not a listener override.
    ctx = ssl.create_default_context()
    if trust is not None:
        ctx.load_verify_locations(cafile=str(trust))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def verify_origin_certificate(trust, cert, key, hostname):
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_2
    server.load_cert_chain(str(cert), str(key))
    incoming_client, outgoing_client = ssl.MemoryBIO(), ssl.MemoryBIO()
    incoming_server, outgoing_server = ssl.MemoryBIO(), ssl.MemoryBIO()
    client = client_tls_context(trust).wrap_bio(incoming_client, outgoing_client,
                                               server_hostname=hostname)
    peer = server.wrap_bio(incoming_server, outgoing_server, server_side=True)
    completed = [False, False]
    for _ in range(32):
        for side, endpoint, outgoing, incoming in (
                (0, client, outgoing_client, incoming_server), (1, peer, outgoing_server, incoming_client)):
            if not completed[side]:
                try:
                    endpoint.do_handshake()
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
                else:
                    completed[side] = True
            if outgoing.pending:
                incoming.write(outgoing.read())
        if all(completed):
            return
    raise ssl.SSLError("origin certificate verification timed out")


_DISCOVERY = frozenset({"/healthz", "/.well-known/oauth-authorization-server",
                        "/.well-known/oauth-protected-resource/mcp"})


class BridgeSurface:
    """Public routing probe surface only: no owner, token, or message actions."""
    def __init__(self, app, authority):
        self.app = app
        self.authority = authority.encode("ascii")

    async def __call__(self, scope, receive, send):
        from relay_service.application import _reject
        if scope.get("type") != "http":
            return await self.app(scope, receive, send)
        headers = scope.get("headers", [])
        hosts = [v for k, v in headers if k.lower() == b"host"]
        if scope.get("scheme") != "https" or hosts != [self.authority]:
            return await _reject(send, 400)
        path, method = scope.get("path", ""), scope.get("method")
        if (scope.get("raw_path", b"") != path.encode("utf-8")
                or scope.get("query_string") or any(k.lower() in {b"authorization", b"cookie"} for k, _ in headers)):
            return await _reject(send, 404)
        if ((path in _DISCOVERY and method in {"GET", "HEAD"}) or
                (path == "/mcp" and method == "POST")):
            return await self.app(scope, receive, send)
        return await _reject(send, 404)


async def selfcheck(trust, port, hostname, authority):
    ctx = client_tls_context(trust)
    reader, writer = await asyncio.open_connection(BIND, port, ssl=ctx, server_hostname=hostname)
    try:
        writer.write((f"GET /healthz HTTP/1.1\r\nHost: {authority}\r\n"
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
                                headers=[(b"host", authority.encode("ascii"))]))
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


async def serve(shell, listener, files, *, profile=None):
    import uvicorn
    trust, certfile, key = files
    port = listener.getsockname()[1]
    name = HOST if profile is None else profile.hostname
    authority = f"{HOST}:{port}" if profile is None else name
    served = shell if profile is None else BridgeSurface(shell, authority)
    cfg = uvicorn.Config(
        served, host=listener.getsockname()[0], port=port, interface="asgi3", loop="asyncio", http="h11",
        ws="none", lifespan="off", workers=1, proxy_headers=False, forwarded_allow_ips=[],
        access_log=False, log_config=None, log_level="critical", server_header=False,
        ssl_certfile=str(certfile), ssl_keyfile=str(key), backlog=16,
        limit_concurrency=16, timeout_keep_alive=1, timeout_graceful_shutdown=2,
    )
    cfg.load()
    cfg.ssl.minimum_version = ssl.TLSVersion.TLSv1_2
    cfg.ssl.set_servername_callback(
        lambda _connection, sni_name, _context:
        None if sni_name == name else ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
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
            await selfcheck(trust, port, name, authority)
        if profile is None:
            print("Relay local HTTPS readiness OK; no host port or external connection.", flush=True)
        else:
            print("Relay bridge staging HTTPS readiness OK; provider connections remain disabled.", flush=True)
        # Unlike the earlier offline check, the local service remains running.
        await service
    finally:
        server.should_exit = True
        if not service.done():
            await service


def run(state, keys, port, *, profile=None):
    policy = (BIND if profile is None else profile.bind, port)
    network_guard(policy, (BIND, port))
    origin = f"https://{HOST}:{port}" if profile is None else profile.origin
    os.environ.update(DJANGO_SETTINGS_MODULE="relay_service.settings", RELAY_STAGING_ORIGIN=origin,
                      RELAY_STAGING_STATE_DIR=str(state), RELAY_STAGING_KEY_DIR=str(keys))
    from relay_service.config import open_private
    from relay_service.application import create_application
    with closing(os.fdopen(open_private(state / "launcher.lock", os.O_CREAT | os.O_RDWR), "rb")) as locked:
        fcntl.flock(locked.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with TemporaryDirectory(prefix="relay-readiness-", dir="/tmp") as temp:
            files = (issue_loopback_tls(Path(temp)) if profile is None
                     else bridge_tls_files(profile, Path(temp)))
            fresh = prepare_empty(state, keys)
            if not fresh:
                upgrade_existing()
            with create_application() as shell:
                if fresh:
                    write_private(state / "initialized", SEALED)
                    fsync_dir(state)
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listen:
                    listen.bind(policy)
                    asyncio.run(serve(shell, listen, files, profile=profile))


if __name__ == "__main__":
    try:
        if (os.geteuid() != 65532 or len(sys.argv) != 1 or
                os.getresuid() != (65532,) * 3 or os.getresgid() != (65532,) * 3):
            raise RuntimeError
        os.umask(0o077)
        sys.path.insert(0, str(SOURCE))
        profile = bridge_from_env()
        if profile is None:
            run(STATE, KEYS, PORT)
        else:
            run(BRIDGE_STATE, BRIDGE_KEYS, PORT, profile=profile)
    except BridgeRejected as error:
        print("Relay readiness blocked: " + str(error) + ".", file=sys.stderr)
        raise SystemExit(1)
    except Exception:
        print("Relay local readiness failed. No external connection was enabled.", file=sys.stderr)
        raise SystemExit(1)


