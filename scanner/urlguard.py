"""URL validation and SSRF protection.

Rules (ACCEPTANCE.md): only http/https; no credentials in the URL; loopback,
link-local, private, reserved, multicast and other non-global addresses are
rejected -- both as IP literals and after DNS resolution (every returned
address must be public).  The validator is re-run on every redirect hop by
scanner.fetcher, and the fetcher connects to the *validated* IP (pinning), which
defeats DNS rebinding (a second lookup can never return a different address).
"""
import ipaddress
import re
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

ALLOWED_SCHEMES = ("http", "https")
DEFAULT_PORTS = (80, 443)
MAX_URL_LEN = 2048
_NONCANON_IP = re.compile(r"^(0x[0-9a-f]*|\d+)(\.(0x[0-9a-f]*|\d+))*$", re.I)
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class URLRejected(ValueError):
    """Raised with a short, user-safe reason."""


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    addresses: tuple  # validated IPs (empty when resolve=False)


def is_public_ip(ip):
    """True only for globally routable unicast addresses."""
    if isinstance(ip, str):
        ip = ipaddress.ip_address(ip)
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _NAT64:
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip.sixtofour is not None:
            ip = ip.sixtofour
    return ip.is_global and not ip.is_multicast and not ip.is_unspecified


def default_resolver(host, port):
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise URLRejected("hostname could not be resolved")
    seen, out = set(), []
    for info in infos:
        addr = info[4][0].split("%")[0]
        if addr not in seen:
            seen.add(addr)
            out.append(addr)
    return out


def normalize_input(raw):
    """'myblog.com' -> 'https://myblog.com'; other schemes are kept (and then
    rejected by validate_url)."""
    if not isinstance(raw, str):
        raise URLRejected("URL must be a string")
    raw = raw.strip()
    if not raw:
        raise URLRejected("URL is empty")
    if "://" not in raw and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:(?!\d)", raw):
        raw = "https://" + raw
    return raw


def validate_url(raw, *, resolve=True, resolver=default_resolver,
                 allowed_ports=DEFAULT_PORTS, ip_policy=is_public_ip):
    raw = normalize_input(raw)
    if len(raw) > MAX_URL_LEN:
        raise URLRejected("URL too long")
    if re.search(r"[\s\\\x00-\x1f\x7f]", raw):
        raise URLRejected("URL contains forbidden characters")
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        raise URLRejected("URL is malformed")
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise URLRejected("only http and https URLs are allowed")
    if parts.username is not None or parts.password is not None:
        raise URLRejected("credentials in URL are not allowed")
    host = (parts.hostname or "").rstrip(".").lower()
    if not host or len(host) > 253:
        raise URLRejected("URL has no valid host")
    scheme = parts.scheme.lower()
    port = port or (443 if scheme == "https" else 80)
    if allowed_ports is not None and port not in allowed_ports:
        raise URLRejected(f"port {port} is not allowed")

    addresses = ()
    try:  # IP literal (v4 or v6)
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
        if _NONCANON_IP.match(host):
            raise URLRejected("non-canonical IP address notation is not allowed")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            raise URLRejected("URL has no valid host")
    if literal is not None:
        if not ip_policy(literal):
            raise URLRejected("target address is not publicly routable")
        addresses = (str(literal),)
    elif resolve:
        found = resolver(host, port)
        if not found:
            raise URLRejected("hostname could not be resolved")
        for addr in found:  # ALL answers must be public, not just the first
            if not ip_policy(ipaddress.ip_address(addr)):
                raise URLRejected("hostname resolves to a non-public address")
        addresses = tuple(found)

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    shown_host = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    netloc = shown_host if port == default else f"{shown_host}:{port}"
    return Target(f"{scheme}://{netloc}{path}", scheme, host, port, path, addresses)
