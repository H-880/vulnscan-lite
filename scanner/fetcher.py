"""Optional live fetcher (passive: GET only, no payloads).

Safety controls:
 * every URL (initial + each redirect hop) goes through validate_url;
 * DNS is resolved ONCE per hop and the socket connects to that validated IP
   (pinned), so DNS rebinding cannot swap in an internal address;
 * redirects are followed manually, capped (max_redirects);
 * response bytes and total wall-clock time are capped;
 * optional allowlist of authorised hosts applies to every hop.
Returns an *observation* dict in the same format as fixtures/http_observations.json.
"""
import http.client
import logging
import socket
import ssl
import time
from datetime import datetime, timezone
from urllib.parse import urljoin
from .urlguard import (URLRejected, validate_url, default_resolver, is_public_ip, DEFAULT_PORTS)

UA = "VulnScanLite/1.0 (passive security header check)"


class _Pinned:
    def _open(self):
        return socket.create_connection((self._ip, self.port), self.timeout)


class PinnedHTTP(_Pinned, http.client.HTTPConnection):
    def __init__(self, host, port, ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self):
        self.sock = self._open()


class PinnedHTTPS(_Pinned, http.client.HTTPSConnection):
    def __init__(self, host, port, ip, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._ip = ip

    def connect(self):
        raw = self._open()
        self.sock = self._context.wrap_socket(raw, server_hostname=self.host)  # verifies chain + hostname
        self.tls_info = _tls_info(self.sock)  # read now: http.client closes the socket after a 'Connection: close' reply


def _tls_info(sock):
    cert = sock.getpeercert() or {}
    info = {"verified": True}
    if cert.get("notAfter"):
        ts = ssl.cert_time_to_seconds(cert["notAfter"])
        info["expires_at"] = datetime.fromtimestamp(ts, timezone.utc).isoformat().replace("+00:00", "Z")
    cipher = sock.cipher()
    if cipher:
        info.update(cipher=cipher[0], protocol=cipher[1], bits=cipher[2])
    return info


def fetch(url, *, resolver=default_resolver, ip_policy=is_public_ip, allowed_ports=DEFAULT_PORTS,
          allowed_hosts=None, max_redirects=3, max_bytes=262144, timeout=5.0, total_timeout=15.0,
          context=None, clock=time.monotonic):
    deadline = clock() + total_timeout
    obs = {"url": url, "requested_url": url, "redirects": []}
    context = context or ssl.create_default_context()
    current, hops = url, 0
    try:
        while True:
            target = validate_url(current, resolver=resolver, ip_policy=ip_policy, allowed_ports=allowed_ports)
            if allowed_hosts is not None and target.host not in allowed_hosts:
                raise URLRejected("host is not on the authorised target list")
            obs["url"] = target.url
            remaining = deadline - clock()
            if remaining <= 0:
                obs["fetch_error"] = "timeout"
                return obs
            ip, tmo = target.addresses[0], min(timeout, remaining)
            conn = (PinnedHTTPS(target.host, target.port, ip, tmo, context) if target.scheme == "https"
                    else PinnedHTTP(target.host, target.port, ip, tmo))
            try:
                conn.request("GET", target.path, headers={"User-Agent": UA, "Accept-Encoding": "identity",
                                                          "Accept": "text/html,*/*;q=0.5", "Connection": "close"})
                resp = conn.getresponse()
                if target.scheme == "https":
                    obs["tls"] = conn.tls_info
                headers = {}
                for k, v in resp.getheaders():
                    k = k.lower()
                    headers[k] = f"{headers[k]}, {v}" if k in headers else v
                loc = headers.get("location")
                if resp.status in (301, 302, 303, 307, 308) and loc:
                    hops += 1
                    if hops > max_redirects:
                        obs["fetch_error"] = "too_many_redirects"
                        return obs
                    current = urljoin(target.url, loc)
                    obs["redirects"].append(current)
                    continue
                obs["status"], obs["headers"] = resp.status, headers
                chunks, size = [], 0
                while size <= max_bytes:
                    if clock() > deadline:
                        obs["fetch_error"] = "timeout"
                        return obs
                    chunk = resp.read(min(8192, max_bytes + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                data = b"".join(chunks)[:max_bytes]
                obs["body_truncated"] = size > max_bytes
                if "html" in headers.get("content-type", "").lower():
                    obs["body"] = data.decode("utf-8", errors="replace")
                else:
                    obs["body"] = ""
                return obs
            finally:
                conn.close()
    except URLRejected as e:
        obs["fetch_error"] = f"url_rejected: {e}"
    except ssl.SSLCertVerificationError as e:
        obs["tls"] = {"verified": False, "error": e.verify_message or "certificate verification failed"}
        obs["fetch_error"] = "tls_verification_failed"
    except (socket.timeout, TimeoutError):
        obs["fetch_error"] = "timeout"
    except (OSError, http.client.HTTPException):
        obs["fetch_error"] = "connection_error"
    except Exception:  # a strange server must never crash a scan: report "could not observe" instead
        logging.getLogger("vulnscan.fetch").exception("unexpected fetch failure")
        obs["fetch_error"] = "connection_error"
    return obs
