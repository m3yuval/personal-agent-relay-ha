"""Relay callback address policy only. Never opens a socket."""
from dataclasses import dataclass, field
from itertools import islice
from ipaddress import ip_address, ip_network, IPv4Address, IPv6Address
import re
from typing import Callable, Iterable
from urllib.parse import urlsplit

IPAddress = IPv4Address | IPv6Address
Resolver = Callable[[str, int], Iterable[str]]
MAX_ADDRESS_COUNT = 32
MAX_URL_LENGTH = 2048
HOST = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")
PATH = re.compile(r"/[A-Za-z0-9._~/-]*")
IPV6_GLOBAL_UNICAST = ip_network("2000::/3")
EXTRA_BLOCK = tuple(map(ip_network, (
    "192.0.0.0/24", "192.88.99.0/24", "2001::/23",
    "2001:db8::/32", "2002::/16", "3fff::/20",
)))


class InvalidCallback(ValueError):
    """Safe to surface; never embeds URLs, paths, or addresses."""


@dataclass(frozen=True, slots=True)
class CallbackTarget:
    tls_name: str
    pinned_addresses: tuple[IPAddress, ...] = field(repr=False)
    request_target: str = field(repr=False)
    port: int = field(default=443, init=False)


def _dns_hostname(host: str) -> bool:
    if not isinstance(host, str) or len(host) > 253 or not HOST.fullmatch(host):
        return False
    if not host.rsplit(".", 1)[-1][0].isalpha():
        return False
    try:
        ip_address(host)
    except ValueError:
        return True
    return False


def _is_public_unicast(address: IPAddress) -> bool:
    if not address.is_global or any((
        address.is_multicast, address.is_reserved, address.is_unspecified,
        address.is_loopback, address.is_link_local, address.is_private,
    )):
        return False
    if isinstance(address, IPv6Address):
        if address.ipv4_mapped is not None or address not in IPV6_GLOBAL_UNICAST:
            return False
    return not any(address in block for block in EXTRA_BLOCK)


def canonical_callback(url: str) -> tuple[str, str]:
    """Parse a supported URL into canonical identity without resolving or dialing."""
    if (not isinstance(url, str) or len(url) > MAX_URL_LENGTH
            or not url.startswith("https://")
            or any(ord(ch) < 33 or ord(ch) > 126 for ch in url)
            or any(ch in url for ch in "%\\?#")):
        raise InvalidCallback("invalid callback URL")
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        raise InvalidCallback("invalid callback URL") from None
    if (host is None or not _dns_hostname(host)
            or parts.netloc not in (host, f"{host}:443")):
        raise InvalidCallback("callback authority is not approved")
    path = parts.path or "/"
    if not PATH.fullmatch(path) or "//" in path or set(path.split("/")) & {".", ".."}:
        raise InvalidCallback("invalid callback path")

    return host, path


def validate_callback(
    url: str, *, allowed_hosts: frozenset[str], resolve: Resolver,
) -> CallbackTarget:
    """Resolve an operator-approved provider URL fresh for one delivery attempt.

    Resolver MUST return all A/AAAA addresses (including its CNAME final
    addresses), or fail. This policy cannot validate partial answers. The
    transport MUST connect by one returned numeric address with TLS SNI, peer
    certificate verification and Host set to tls_name, and must neither
    re-resolve the original host nor use environmental proxies or redirects.
    The transport is not part of this module.
    """
    if not allowed_hosts or any(not _dns_hostname(h) for h in allowed_hosts):
        raise InvalidCallback("invalid provider hostname policy")
    host, path = canonical_callback(url)
    if host not in allowed_hosts:
        raise InvalidCallback("callback authority is not approved")

    try:
        results = resolve(host, 443)
        if isinstance(results, (str, bytes)):
            raise TypeError
        limited = tuple(islice(results, MAX_ADDRESS_COUNT + 1))
    except Exception:
        raise InvalidCallback("callback DNS resolution failed") from None
    if not 1 <= len(limited) <= MAX_ADDRESS_COUNT:
        raise InvalidCallback("invalid callback DNS answer count")
    addresses: list[IPAddress] = []
    for raw in limited:
        if not isinstance(raw, str) or '%' in raw:
            raise InvalidCallback("invalid callback DNS answer")
        try:
            address = ip_address(raw)
        except ValueError:
            raise InvalidCallback("invalid callback DNS answer") from None
        if not _is_public_unicast(address):
            raise InvalidCallback("non-public callback DNS answer")
        addresses.append(address)
    return CallbackTarget(host, tuple(dict.fromkeys(addresses)), path)
