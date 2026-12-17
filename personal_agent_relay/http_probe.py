"""Stateless, inbound-only HTTP probe for a trusted Home Assistant app network.

It never loads Django, keys, cookies, bearer tokens, or message state. Cloudflare
may terminate public TLS on a dedicated hostname; this hop itself is plaintext.
"""
import asyncio
import json
import os
import re
import signal
import socket
import sys

import h11

PORT = 8080
BIND = "0.0.0.0"
LOOPBACK = "127.0.0.1"
MAX_HEADERS = 16384
MAX_BODY = 131072
REJECT = b'{"error":"request_rejected"}'
HEALTH = b"/healthz"
AUTH = b"/.well-known/oauth-authorization-server"
PRM = b"/.well-known/oauth-protected-resource/mcp"
MCP = b"/mcp"
READY = "Relay plaintext staging HTTP readiness OK; provider connections remain disabled."
PATTERN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
DENIED = frozenset({"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex",
                    "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto", "socket.sendmsg",
                    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.fork", "os.forkpty"})
JSON = (b"content-type", b"application/json")
NO_STORE = (b"cache-control", b"no-store")
CORS_PUBLIC = (b"access-control-allow-origin", b"*")


def guard_network_and_private_mounts(bind, local):
    def audit(event, args):
        if (event in DENIED or
            (event == "socket.__new__" and (args[1] not in {socket.AF_INET, socket.AF_UNIX}
                                           or args[2] & 0xF != socket.SOCK_STREAM)) or
            (event == "socket.bind" and args[1] != bind) or
            (event == "socket.connect" and args[1] != local)):
            raise RuntimeError("probe I/O outside container readiness scope")
        if event in {"open", "os.listdir", "os.scandir"} and args and isinstance(args[0], (str, bytes)):
            name = os.path.abspath(os.fsdecode(args[0]))
            if name in {"/data", "/config"} or name.startswith(("/data/", "/config/")):
                raise RuntimeError("probe does not access app state")
    sys.addaudithook(audit)


def documentation_responses(hostname):
    # Public preflight metadata is deliberately identical to the 0.0.2 HTTPS
    # routing probe; listing an endpoint does not permit it in either profile.
    base = "https://" + hostname
    scopes = ["relay:receive", "relay:send"]
    return {
        HEALTH: b'{"status": "ok"}',
        AUTH: json.dumps({
            "issuer": base,
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "scopes_supported": scopes,
            "client_id_metadata_document_supported": False,
            "authorization_response_iss_parameter_supported": True,
            "authorization_endpoint": base + "/authorize/",
            "token_endpoint": base + "/token/",
            "revocation_endpoint": base + "/revoke_token/",
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["none"],
            "revocation_endpoint_auth_methods_supported": ["none"],
        }).encode("ascii"),
        PRM: json.dumps({
            "resource": base + "/mcp",
            "authorization_servers": [base],
            "scopes_supported": scopes,
            "bearer_methods_supported": ["header"],
        }).encode("ascii"),
    }


def classify(request, hostname, payloads):
    headers = list(request.headers)
    hosts = [v for k, v in headers if k == b"host"]
    names = {k for k, _ in headers}
    if hosts != [hostname.encode("ascii")]:
        return 400, [JSON, NO_STORE], REJECT
    if len(headers) > 64 or sum(len(k) + len(v) for k, v in headers) > MAX_HEADERS:
        return 431, [JSON, NO_STORE], REJECT
    if names & {b"authorization", b"proxy-authorization", b"cookie"}:
        return 404, [JSON, NO_STORE], REJECT
    if request.target in payloads and request.method in {b"GET", b"HEAD"}:
        extra = NO_STORE if request.target == HEALTH else CORS_PUBLIC
        return 200, [JSON, extra], payloads[request.target]
    if request.target == MCP and request.method == b"POST":
        # Send only the authentication challenge, without parsing a body.
        sizes = [v for k, v in headers if k == b"content-length"]
        if any(len(v) > 10 or not v.isdigit() or int(v) > MAX_BODY for v in sizes):
            return 413, [JSON, NO_STORE], REJECT
        challenge = f'Bearer resource_metadata="https://{hostname}{PRM.decode("ascii")}"'.encode("ascii")
        return 401, [(b"content-type", b"text/html; charset=utf-8"), (b"www-authenticate", challenge),
                     NO_STORE], b""
    return 404, [JSON, NO_STORE], REJECT


async def send(conn, writer, status, headers, body, head=False):
    wire = conn.send(h11.Response(status_code=status, headers=(
        *headers, (b"connection", b"close"), (b"content-length", str(len(body)).encode("ascii")))))
    if body and not head:
        wire += conn.send(h11.Data(data=body))
    wire += conn.send(h11.EndOfMessage())
    writer.write(wire)
    await writer.drain()


async def handler(reader, writer, hostname, payloads):
    conn = h11.Connection(h11.SERVER, max_incomplete_event_size=MAX_HEADERS)
    count = 0
    try:
        async with asyncio.timeout(4):
            while count <= MAX_HEADERS:
                frame = await reader.read(min(1024, MAX_HEADERS + 1 - count))
                if not frame:
                    return
                count += len(frame)
                if count > MAX_HEADERS:
                    return
                conn.receive_data(frame)
                request = conn.next_event()
                if request is h11.NEED_DATA:
                    continue
                if isinstance(request, h11.Request):
                    fields = classify(request, hostname, payloads)
                    await send(conn, writer, *fields, head=request.method == b"HEAD")
                    return
                return
    except h11.RemoteProtocolError:
        # Bad HTTP and duplicated authority are rejected without reflecting it.
        try:
            async with asyncio.timeout(1):
                await send(conn, writer, 400, [JSON, NO_STORE], REJECT)
        except (h11.ProtocolError, OSError, TimeoutError):
            pass
    except (h11.ProtocolError, OSError, TimeoutError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def watch_local_health(hostname, port):
    async with asyncio.timeout(4):
        reader, writer = await asyncio.open_connection(LOOPBACK, port)
        try:
            line = f"GET /healthz HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\n\r\n"
            writer.write(line.encode("ascii"))
            await writer.drain()
            raw = await reader.readexactly(len(b"HTTP/1.1 200"))
            if raw != b"HTTP/1.1 200":
                raise RuntimeError("readiness status")
            frame = await reader.read(512)
            while len(frame) < 512:
                tail = await reader.read(512 - len(frame))
                if not tail:
                    break
                frame += tail
            headers, sep, body = frame.partition(b"\r\n\r\n")
            if not sep or b"cache-control: no-store" not in headers.lower() or body != b'{"status": "ok"}':
                raise RuntimeError("readiness response")
        finally:
            writer.close()
            await writer.wait_closed()


async def serve(hostname, bind, port):
    stop = asyncio.Event()
    active = set()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    payloads = documentation_responses(hostname)

    async def admitted(reader, writer):
        if stop.is_set() or len(active) >= 16:
            writer.close()
            return
        task = asyncio.current_task()
        active.add(task)
        try:
            await handler(reader, writer, hostname, payloads)
        finally:
            active.remove(task)

    async with await asyncio.start_server(admitted, bind, port, family=socket.AF_INET,
                                           backlog=16, limit=MAX_HEADERS):
        await watch_local_health(hostname, port)
        print(READY, flush=True)
        await stop.wait()
    if active:
        await asyncio.wait(tuple(active), timeout=5)


def run(hostname, bind=BIND, port=PORT):
    if (type(hostname) is not str or len(hostname) > 253 or not PATTERN.fullmatch(hostname)
            or hostname == "relay.readiness.test"):
        raise RuntimeError("invalid probe hostname")
    guard_network_and_private_mounts((bind, port), (LOOPBACK, port))
    asyncio.run(serve(hostname, bind, port))


if __name__ == "__main__":
    try:
        if (os.getresuid() != (65532,) * 3 or os.getresgid() != (65532,) * 3
                or os.getgroups() or len(sys.argv) != 1):
            raise RuntimeError
        hostname = os.environ.pop("RELAY_PLAINTEXT_HOSTNAME", None)
        run(hostname)
    except Exception:
        print("Relay plaintext staging readiness blocked.", file=sys.stderr)
        raise SystemExit(1)

