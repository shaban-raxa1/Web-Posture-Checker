"""Minimal HTTP client built on http.client: no automatic redirects, TLS details
exposed, optional upstream proxy (e.g. Burp/ZAP), bounded body reads."""

import http.client
import socket
import ssl
import threading
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

UA = "webposture/1.0 (+security posture check)"


@dataclass
class Response:
    url: str
    status: int
    reason: str
    headers: list                       # list of (lower-name, value) - keeps duplicates (Set-Cookie)
    body: bytes = b""
    tls_version: str = ""
    tls_cipher: str = ""
    cert: dict = field(default_factory=dict)
    cert_error: str = ""
    elapsed_ms: float = 0.0
    redirect_loop: bool = False

    def header(self, name, default=None):
        name = name.lower()
        for k, v in self.headers:
            if k == name:
                return v
        return default

    def header_all(self, name):
        name = name.lower()
        return [v for k, v in self.headers if k == name]


class FetchError(Exception):
    pass


def _kill(sock, fired):
    fired.append(True)
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


class Client:
    def __init__(self, timeout=10, verify=True, proxy=None, user_agent=UA, max_body=256 * 1024, extra_headers=None,
                 deadline=None):
        self.timeout = timeout
        # hard cap per request: a server dripping one byte at a time never trips the
        # per-read socket timeout, so a watchdog shuts the socket down at the deadline
        self.deadline = deadline or max(10.0, timeout * 3)
        self.verify = verify
        self.proxy = urlsplit(proxy) if proxy else None
        self.ua = user_agent
        self.max_body = max_body
        self.extra = extra_headers or {}

    def _context(self, verify):
        ctx = ssl.create_default_context()
        # Python 3.13 enables strict RFC 5280 checks by default; browsers and curl don't, and
        # many internal CAs lack e.g. keyUsage. Match what users' browsers accept.
        if hasattr(ssl, "VERIFY_X509_STRICT"):
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def _conn(self, u, verify):
        host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
        if self.proxy:
            ph, pp = self.proxy.hostname, self.proxy.port or 8080
            if u.scheme == "https":
                c = http.client.HTTPSConnection(ph, pp, timeout=self.timeout, context=self._context(verify))
                c.set_tunnel(host, port)
            else:
                c = http.client.HTTPConnection(ph, pp, timeout=self.timeout)
            return c, True
        if u.scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=self.timeout, context=self._context(verify)), False
        return http.client.HTTPConnection(host, port, timeout=self.timeout), False

    def request(self, url, method="GET", headers=None, body=None, read_body=True):
        import time
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise FetchError(f"not an http(s) URL: {url}")
        cert_error = ""
        verify = self.verify
        for attempt in (1, 2):
            conn, via_proxy = self._conn(u, verify)
            path = u.path or "/"
            if u.query:
                path += "?" + u.query
            target = url if (via_proxy and u.scheme == "http") else path
            h = {"User-Agent": self.ua, "Accept": "*/*", "Connection": "close", **self.extra, **(headers or {})}
            t0 = time.perf_counter()
            watchdog = None
            fired = []
            try:
                conn.request(method, target, body=body, headers=h)
                sock = conn.sock            # getresponse() may close the connection object
                watchdog = threading.Timer(self.deadline, _kill, args=(sock, fired))
                watchdog.daemon = True
                watchdog.start()
                r = conn.getresponse()
                break
            except ssl.SSLCertVerificationError as e:
                conn.close()
                if attempt == 2 or not verify:
                    raise FetchError(f"TLS error: {e}") from None
                cert_error = e.verify_message or str(e)
                verify = False            # retry to still read the site, but record the problem
            except (ssl.SSLError, socket.timeout, OSError, http.client.HTTPException, ValueError) as e:
                if watchdog:
                    watchdog.cancel()
                conn.close()
                if fired:
                    raise FetchError(f"no complete response within {self.deadline:.0f}s (server too slow)") from None
                msg = str(e) if len(str(e)) < 200 else str(e)[:200] + "..."
                raise FetchError(f"{e.__class__.__name__}: {msg}") from None
        tls_version = tls_cipher = ""
        cert = {}
        try:
            if isinstance(sock, ssl.SSLSocket) and sock.fileno() != -1:
                tls_version = sock.version() or ""
                tls_cipher = (sock.cipher() or ("",))[0]
                cert = sock.getpeercert() or {}
                if not cert:
                    der = sock.getpeercert(binary_form=True)
                    cert = {"_der": der} if der else {}
        except (ValueError, OSError):
            pass
        data = b""
        if read_body and method != "HEAD":
            try:
                data = r.read(self.max_body)
            except (http.client.IncompleteRead, OSError, socket.timeout) as e:
                data = getattr(e, "partial", b"") or b""
        resp = Response(url=url, status=r.status, reason=r.reason,
                        headers=[(k.lower(), v) for k, v in r.getheaders()], body=data,
                        elapsed_ms=(time.perf_counter() - t0) * 1000, cert_error=cert_error,
                        tls_version=tls_version, tls_cipher=tls_cipher, cert=cert)
        watchdog.cancel()
        conn.close()
        if fired:
            # the watchdog cut the response short: whatever we parsed is incomplete
            raise FetchError(f"no complete response within {self.deadline:.0f}s (server too slow)")
        return resp

    def follow(self, url, max_redirects=8, **kw):
        chain = []
        seen = set()
        for _ in range(max_redirects + 1):
            r = self.request(url, **kw)
            chain.append(r)
            loc = r.header("location")
            if r.status in (301, 302, 303, 307, 308) and loc:
                nxt = urljoin(url, loc)
                if nxt in seen or len(chain) > max_redirects:
                    r.redirect_loop = True
                    break
                seen.add(url)
                url = nxt
                continue
            break
        return chain
