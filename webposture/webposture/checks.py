"""The checks. Each returns a list of Finding."""

import hashlib
import os
import re
import secrets
import socket
import ssl
import tempfile
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit

from .http import FetchError

WEIGHTS = {"critical": 40, "high": 20, "medium": 10, "low": 3, "info": 0}
SEV_ORDER = ["critical", "high", "medium", "low", "info", "pass"]


@dataclass
class Finding:
    id: str
    category: str
    severity: str      # critical | high | medium | low | info | pass
    title: str
    detail: str = ""
    fix: str = ""

    def to_dict(self):
        return asdict(self)


def F(*a, **k):
    return Finding(*a, **k)


# --------------------------------------------------------------------- transport
def check_transport(client, u, check_http=True, scheme_given=True):
    """Audit the URL the user asked for, and assess HTTPS/redirect separately.

    Returns (findings, final_response, chain). final_response is the page at the
    requested URL after redirects, which is what the header/cookie/file checks use.
    """
    out = []
    host = u.hostname
    hostport = u.netloc.split("@")[-1]
    path = u.path or "/"
    target = f"{u.scheme}://{hostport}{path}"
    final, chain = None, []

    try:
        chain = client.follow(target)
        final = chain[-1]
    except FetchError as e:
        if u.scheme == "https" and not scheme_given:
            # user typed a bare hostname and HTTPS failed: fall back to HTTP
            out.append(F("TLS-00", "transport", "high", "HTTPS not available", f"https://{hostport}{path}: {e}",
                         "Serve the site over HTTPS with a valid certificate."))
            try:
                chain = client.follow(f"http://{host}{path}")
                final = chain[-1]
                out.append(F("TLS-01", "transport", "medium", "Site only reachable over plain HTTP",
                             f"http://{host}{path} -> {final.status}", "Serve the site over HTTPS."))
            except FetchError as e2:
                out.append(F("NET-00", "transport", "info", "Site not reachable", str(e2)))
            return out, final, chain
        out.append(F("NET-00", "transport", "critical" if u.scheme == "https" else "info",
                     "HTTPS not available" if u.scheme == "https" else "Site not reachable", f"{target}: {e}",
                     "Serve the site over HTTPS with a valid certificate." if u.scheme == "https" else ""))
        return out, None, []

    if u.scheme == "https" or final.url.startswith("https://"):
        out.append(F("TLS-00", "transport", "pass", "HTTPS available", f"{final.url} -> {final.status}"))

    if u.scheme == "http":
        redirected = [r for r in chain[:-1] if (r.header("location") or "").lower().startswith("https://")]
        if final.url.startswith("https://") and redirected:
            first = redirected[0]
            sev = "pass" if first.status in (301, 308) else "low"
            out.append(F("TLS-01", "transport", sev, "HTTP redirects to HTTPS",
                         f"{first.status} -> {first.header('location')}",
                         "" if sev == "pass" else "Use a permanent (301/308) redirect."))
        else:
            out.append(F("TLS-01", "transport", "medium", "HTTP does not redirect to HTTPS",
                         f"{target} answered {final.status} {final.reason} over plain HTTP",
                         "Redirect all HTTP requests to HTTPS with 301/308."))
            # does the same host offer HTTPS at all? (informational: may be a different vhost)
            try:
                hs = client.request(f"https://{host}{path}", read_body=False)
                out.append(F("TLS-00", "transport", "low", "HTTPS exists but this URL is served over HTTP",
                             f"https://{host}{path} answers {hs.status}; the HTTP site does not redirect to it",
                             "Redirect HTTP to HTTPS so users and cookies never travel in clear text."))
            except FetchError:
                out.append(F("TLS-00", "transport", "high", "HTTPS not available", f"https://{host}{path} unreachable",
                             "Serve the site over HTTPS with a valid certificate."))
    elif check_http and u.port in (None, 443):
        http_url = f"http://{host}{path}"
        try:
            r = client.request(http_url, read_body=False)
            loc = r.header("location", "")
            if r.status in (301, 302, 307, 308) and loc.lower().startswith("https://"):
                sev = "pass" if r.status in (301, 308) else "low"
                out.append(F("TLS-01", "transport", sev, "HTTP redirects to HTTPS", f"{r.status} -> {loc}",
                             "" if sev == "pass" else "Use a permanent (301/308) redirect."))
            else:
                out.append(F("TLS-01", "transport", "medium", "HTTP does not redirect to HTTPS",
                             f"{http_url} answered {r.status} {r.reason}" + (f" -> {loc}" if loc else ""),
                             "Redirect all HTTP requests to HTTPS with 301/308."))
        except FetchError:
            out.append(F("TLS-01", "transport", "pass", "Plain HTTP not offered", "connection refused or closed"))
    return out, final, chain


def decode_der(der):
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
        fh.write(pem)
        p = fh.name
    try:
        return ssl._ssl._test_decode_cert(p)
    except Exception:
        return {}
    finally:
        os.unlink(p)


def check_tls(resp, host, port=443, timeout=8, legacy=True):
    out = []
    if resp is None or not resp.url.startswith("https"):
        return out
    if resp.cert_error:
        out.append(F("TLS-02", "transport", "high", "Certificate does not validate", resp.cert_error,
                     "Install a certificate from a trusted CA that covers this hostname, with the full chain."))
    else:
        out.append(F("TLS-02", "transport", "pass", "Certificate chain and hostname valid"))
    cert = resp.cert
    if "_der" in cert:
        cert = decode_der(cert["_der"])
    if cert.get("notAfter"):
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        iss = dict(x[0] for x in cert.get("issuer", ()))
        issuer = iss.get("organizationName") or iss.get("commonName") or "unknown issuer"
        if days < 0:
            out.append(F("TLS-03", "transport", "critical", "Certificate expired", f"expired {-days} days ago"))
        elif days < 14:
            out.append(F("TLS-03", "transport", "high", "Certificate expires very soon", f"{days} days left ({issuer})",
                         "Renew now; automate renewal (certbot/ACME)."))
        elif days < 30:
            out.append(F("TLS-03", "transport", "medium", "Certificate expires within 30 days", f"{days} days left ({issuer})",
                         "Renew; automate renewal."))
        else:
            out.append(F("TLS-03", "transport", "pass", "Certificate validity", f"{days} days left ({issuer})"))
    if resp.tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(F("TLS-04", "transport", "high", f"Negotiated {resp.tls_version}", resp.tls_cipher,
                     "Disable TLS 1.0/1.1; offer TLS 1.2 and 1.3 only."))
    elif resp.tls_version:
        out.append(F("TLS-04", "transport", "pass", f"Negotiated {resp.tls_version}", resp.tls_cipher))
    if legacy:
        accepted = legacy_tls(host, port, timeout)
        if accepted:
            out.append(F("TLS-05", "transport", "medium", "Legacy TLS versions accepted", ", ".join(accepted),
                         "Disable TLS 1.0 and 1.1 on the server/load balancer."))
        elif accepted is not None:
            out.append(F("TLS-05", "transport", "pass", "TLS 1.0/1.1 rejected"))
    return out


def legacy_tls(host, port, timeout):
    found = []
    for name, ver in (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        try:
            ctx.minimum_version = ctx.maximum_version = ver
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        except (ValueError, ssl.SSLError):
            return None      # local OpenSSL can't even offer it: unknown
        try:
            with socket.create_connection((host, port), timeout=timeout) as s, \
                    ctx.wrap_socket(s, server_hostname=host) as ss:
                if ss.version() == name:
                    found.append(name)
        except (OSError, ssl.SSLError):
            pass
    return found


# --------------------------------------------------------------------- headers
def _directives(csp):
    d = {}
    for part in csp.split(";"):
        bits = part.strip().split()
        if bits:
            d[bits[0].lower()] = [b.lower() for b in bits[1:]]
    return d


def check_headers(resp):
    out = []
    if resp is None:
        return out
    h = resp.header
    is_https = resp.url.startswith("https")

    hsts = h("strict-transport-security")
    if is_https:
        if not hsts:
            out.append(F("HDR-01", "headers", "medium", "Strict-Transport-Security missing", "",
                         "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"))
        else:
            m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15552000:
                out.append(F("HDR-01", "headers", "low", "HSTS max-age under 180 days", hsts,
                             "Use max-age of at least 15552000 (180 days); 31536000 is typical."))
            else:
                out.append(F("HDR-01", "headers", "pass", "HSTS set", hsts))
            if "includesubdomains" not in hsts.lower():
                out.append(F("HDR-02", "headers", "info", "HSTS without includeSubDomains", hsts))

    csp = h("content-security-policy")
    csp_ro = h("content-security-policy-report-only")
    if not csp:
        sev = "low" if csp_ro else "medium"
        out.append(F("HDR-03", "headers", sev,
                     "Content-Security-Policy missing" + (" (report-only present)" if csp_ro else ""), "",
                     "Define a CSP; start with report-only, then enforce. Avoid 'unsafe-inline' for scripts."))
    else:
        d = _directives(csp)
        scripts = d.get("script-src", d.get("default-src", []))
        weak = []
        if "'unsafe-inline'" in scripts and not any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
                                                   for s in scripts):
            weak.append("'unsafe-inline' scripts")
        if "'unsafe-eval'" in scripts:
            weak.append("'unsafe-eval'")
        if "*" in scripts or "https:" in scripts or "http:" in scripts or "data:" in scripts:
            weak.append("wildcard/scheme script sources")
        if "default-src" not in d and "script-src" not in d:
            weak.append("no default-src/script-src")
        if weak:
            out.append(F("HDR-03", "headers", "low", "CSP present but weak", "; ".join(weak),
                         "Tighten script-src: use nonces or hashes, drop unsafe-inline/unsafe-eval and wildcards."))
        else:
            out.append(F("HDR-03", "headers", "pass", "Content-Security-Policy set", csp[:120]))

    xfo = (h("x-frame-options") or "").upper()
    fa = "frame-ancestors" in (csp or "").lower()
    if not xfo and not fa:
        out.append(F("HDR-04", "headers", "medium", "No clickjacking protection",
                     "neither X-Frame-Options nor CSP frame-ancestors",
                     "Add CSP frame-ancestors 'self' (and X-Frame-Options: SAMEORIGIN for old browsers)."))
    elif xfo.startswith("ALLOW-FROM") and not fa:
        out.append(F("HDR-04", "headers", "low", "X-Frame-Options ALLOW-FROM is obsolete", xfo,
                     "Use CSP frame-ancestors instead."))
    else:
        out.append(F("HDR-04", "headers", "pass", "Clickjacking protection", xfo or "frame-ancestors"))

    if (h("x-content-type-options") or "").lower() != "nosniff":
        out.append(F("HDR-05", "headers", "low", "X-Content-Type-Options: nosniff missing", "",
                     "Add: X-Content-Type-Options: nosniff"))
    else:
        out.append(F("HDR-05", "headers", "pass", "X-Content-Type-Options: nosniff"))

    rp = (h("referrer-policy") or "").lower()
    if not rp:
        out.append(F("HDR-06", "headers", "low", "Referrer-Policy missing", "",
                     "Add: Referrer-Policy: strict-origin-when-cross-origin"))
    elif "unsafe-url" in rp or rp == "no-referrer-when-downgrade":
        out.append(F("HDR-06", "headers", "low", "Referrer-Policy leaks full URLs", rp,
                     "Use strict-origin-when-cross-origin or no-referrer."))
    else:
        out.append(F("HDR-06", "headers", "pass", "Referrer-Policy", rp))

    if not h("permissions-policy"):
        out.append(F("HDR-07", "headers", "info", "Permissions-Policy missing", "",
                     "Disable unused browser features, e.g. camera=(), microphone=(), geolocation=()"))
    if not h("cross-origin-opener-policy"):
        out.append(F("HDR-08", "headers", "info", "Cross-Origin-Opener-Policy missing", "", "Consider COOP: same-origin"))

    leaks = []
    server = h("server") or ""
    if re.search(r"\d", server):
        leaks.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator", "x-drupal-cache", "x-runtime"):
        v = h(name)
        if v:
            leaks.append(f"{name}: {v}")
    if leaks:
        out.append(F("HDR-09", "headers", "low", "Software versions disclosed", "; ".join(leaks),
                     "Remove version details (server_tokens off, expose_php Off, remove X-Powered-By)."))
    else:
        out.append(F("HDR-09", "headers", "pass", "No version disclosure in headers"))

    if re.search(rb"<title>\s*Index of /", resp.body[:2000], re.I):
        out.append(F("HDR-10", "content", "medium", "Directory listing enabled at the site root", "",
                     "Disable autoindex / Options -Indexes."))
    return out


# --------------------------------------------------------------------- cookies
SESSIONISH = re.compile(r"sess|sid|token|auth|jwt|login|remember|csrf|xsrf|^id$|user", re.I)


def check_cookies(resp, all_responses=()):
    out = []
    cookies = []
    for r in [resp, *all_responses]:
        if r is None:
            continue
        cookies += r.header_all("set-cookie")
    seen = set()
    for c in cookies:
        parts = [p.strip() for p in c.split(";")]
        if "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0]
        if name in seen:
            continue
        seen.add(name)
        attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else "") for p in parts[1:]}
        problems = []
        important = bool(SESSIONISH.search(name))
        if "secure" not in attrs and resp is not None and resp.url.startswith("https"):
            problems.append("no Secure")
        if "httponly" not in attrs and important and not re.search(r"csrf|xsrf", name, re.I):
            problems.append("no HttpOnly")
        ss = attrs.get("samesite", "").lower()
        if not ss:
            problems.append("no SameSite")
        elif ss == "none" and "secure" not in attrs:
            problems.append("SameSite=None without Secure")
        if problems:
            sev = "medium" if important and ("no Secure" in problems or "no HttpOnly" in problems) else "low"
            out.append(F("CK-01", "cookies", sev, f"Cookie '{name}' missing protections", ", ".join(problems),
                         "Set cookies with Secure; HttpOnly; SameSite=Lax (or Strict)."))
        else:
            out.append(F("CK-01", "cookies", "pass", f"Cookie '{name}' flags OK"))
    return out


# --------------------------------------------------------------------- CORS / methods
def check_cors(client, url):
    out = []
    evil = "https://webposture-cors-test.example"
    try:
        r = client.request(url, headers={"Origin": evil}, read_body=False)
    except FetchError:
        return out
    acao = r.header("access-control-allow-origin", "")
    acac = (r.header("access-control-allow-credentials", "") or "").lower() == "true"
    if acao == evil:
        out.append(F("CORS-01", "cors", "high" if acac else "medium",
                     "CORS reflects arbitrary origins" + (" with credentials" if acac else ""),
                     f"Origin: {evil} -> Access-Control-Allow-Origin: {acao}; credentials={acac}",
                     "Allow-list specific trusted origins; never reflect the Origin header."))
    elif acao == "*" and acac:
        out.append(F("CORS-01", "cors", "medium", "CORS wildcard with credentials", "browsers reject it, but it shows intent",
                     "Remove Access-Control-Allow-Credentials or use explicit origins."))
    else:
        try:
            r2 = client.request(url, headers={"Origin": "null"}, read_body=False)
            if r2.header("access-control-allow-origin") == "null":
                out.append(F("CORS-02", "cors", "medium", "CORS trusts the 'null' origin",
                             "sandboxed iframes and file:// pages send Origin: null",
                             "Do not allow-list 'null'."))
        except FetchError:
            pass
        if not out:
            out.append(F("CORS-01", "cors", "pass", "CORS does not reflect untrusted origins",
                         f"ACAO: {acao or '(none)'}"))
    return out


def check_methods(client, url):
    out = []
    try:
        r = client.request(url, method="OPTIONS", read_body=False)
        allow = (r.header("allow") or r.header("access-control-allow-methods") or "").upper()
    except FetchError:
        allow = ""
    risky = [m for m in ("TRACE", "PUT", "DELETE", "CONNECT", "PROPFIND") if re.search(rf"\b{m}\b", allow)]
    try:
        t = client.request(url, method="TRACE", headers={"X-Webposture-Trace": "1"})
        if t.status == 200 and b"x-webposture-trace" in t.body.lower():
            risky = [m for m in risky if m != "TRACE"] + ["TRACE (echoes request)"]
    except FetchError:
        pass
    if risky:
        out.append(F("MTH-01", "methods", "medium" if any("TRACE" in m for m in risky) else "low",
                     "Risky HTTP methods enabled", ", ".join(sorted(set(risky))) + (f" (Allow: {allow})" if allow else ""),
                     "Disable TRACE and any write methods not needed by the application."))
    else:
        out.append(F("MTH-01", "methods", "pass", "No risky HTTP methods advertised", allow or "(no Allow header)"))
    return out


# --------------------------------------------------------------------- exposed files
def _env_like(b):
    return len(re.findall(rb"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", b)) >= 2


PROBES = [
    # path, severity, title, validator(body bytes) -> bool
    ("/.git/HEAD", "high", "Git repository exposed", lambda b: b.startswith(b"ref: refs/") or re.fullmatch(rb"[0-9a-f]{40}\s*", b) is not None),
    ("/.git/config", "high", "Git config exposed", lambda b: b"[core]" in b),
    ("/.env", "critical", ".env file exposed (likely secrets)", _env_like),
    ("/.env.production", "critical", ".env.production exposed", _env_like),
    ("/.aws/credentials", "critical", "AWS credentials exposed", lambda b: b"aws_access_key_id" in b.lower()),
    ("/id_rsa", "critical", "Private SSH key exposed", lambda b: b"PRIVATE KEY-----" in b),
    ("/wp-config.php.bak", "critical", "WordPress config backup exposed", lambda b: b"DB_PASSWORD" in b),
    ("/wp-config.php~", "critical", "WordPress config backup exposed", lambda b: b"DB_PASSWORD" in b),
    ("/config.php.bak", "high", "PHP config backup exposed", lambda b: b"<?php" in b),
    ("/.htpasswd", "high", ".htpasswd exposed", lambda b: re.search(rb"(?m)^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", b) is not None),
    ("/.svn/wc.db", "high", "Subversion metadata exposed", lambda b: b.startswith(b"SQLite format 3")),
    ("/backup.zip", "high", "Backup archive exposed", lambda b: b.startswith(b"PK\x03\x04")),
    ("/backup.sql", "high", "Database dump exposed", lambda b: re.search(rb"CREATE TABLE|INSERT INTO", b) is not None),
    ("/dump.sql", "high", "Database dump exposed", lambda b: re.search(rb"CREATE TABLE|INSERT INTO", b) is not None),
    ("/actuator/env", "high", "Spring Boot actuator /env exposed", lambda b: b"propertySources" in b),
    ("/actuator/heapdump", "high", "Spring Boot heap dump exposed", lambda b: b.startswith(b"JAVA PROFILE")),
    ("/server-status", "medium", "Apache server-status exposed", lambda b: b"Apache Server Status" in b),
    ("/phpinfo.php", "medium", "phpinfo() page exposed", lambda b: b"phpinfo()" in b or b"PHP Version" in b),
    ("/info.php", "medium", "phpinfo() page exposed", lambda b: b"phpinfo()" in b or b"PHP Version" in b),
    ("/web.config", "medium", "web.config exposed", lambda b: b"<configuration" in b),
    ("/docker-compose.yml", "medium", "docker-compose.yml exposed", lambda b: b"services:" in b),
    ("/.DS_Store", "low", ".DS_Store exposed (file names leak)", lambda b: b[4:8] == b"Bud1"),
    ("/crossdomain.xml", "low", "Permissive crossdomain.xml", lambda b: b'domain="*"' in b),
    ("/swagger.json", "info", "API description public (swagger.json)", lambda b: b'"swagger"' in b or b'"openapi"' in b),
    ("/openapi.json", "info", "API description public (openapi.json)", lambda b: b'"openapi"' in b),
]


def check_exposed(client, base, workers=4):
    out = []
    try:
        rnd = client.request(base.rstrip("/") + "/" + secrets.token_hex(8) + ".html")
        soft = (rnd.status, hashlib.sha1(rnd.body).hexdigest()) if rnd.status == 200 else None
    except FetchError:
        soft = None

    def probe(p):
        path, sev, title, ok = p
        try:
            r = client.request(base.rstrip("/") + path)
        except FetchError:
            return None
        if r.status != 200 or not r.body:
            return None
        if soft and hashlib.sha1(r.body).hexdigest() == soft[1]:
            return None
        try:
            hit = ok(r.body)
        except Exception:
            hit = False
        if hit:
            return F("EXP-" + path.strip("/").replace("/", "-")[:20], "exposure", sev, title,
                     f"{base.rstrip('/')}{path} returned {len(r.body)} bytes matching its signature",
                     "Remove the file from the web root and block dotfiles/backups in the server config. "
                     "Rotate any secrets it contained.")
        return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        out = [f for f in ex.map(probe, PROBES) if f]
    if not out:
        out.append(F("EXP-00", "exposure", "pass", f"No sensitive files found ({len(PROBES)} paths checked)"))

    # security.txt and robots.txt are informational
    try:
        st = client.request(base.rstrip("/") + "/.well-known/security.txt")
        if st.status == 200 and b"contact:" in st.body.lower():
            out.append(F("INF-01", "info", "pass", "security.txt published"))
        else:
            out.append(F("INF-01", "info", "info", "No security.txt", "",
                         "Publish /.well-known/security.txt (RFC 9116) so researchers can report issues."))
    except FetchError:
        pass
    try:
        rb = client.request(base.rstrip("/") + "/robots.txt")
        if rb.status == 200:
            dis = re.findall(rb"(?im)^disallow:\s*(\S+)", rb.body)
            interesting = [d.decode("latin-1") for d in dis if re.search(rb"admin|backup|private|secret|internal|api|dev|test|old", d, re.I)]
            if interesting:
                out.append(F("INF-02", "info", "info", "robots.txt lists interesting paths", ", ".join(interesting[:10]),
                             "robots.txt is public; don't rely on it to hide sensitive areas."))
    except FetchError:
        pass
    return out


# --------------------------------------------------------------------- scoring
def grade(findings):
    score = 100
    for f in findings:
        score -= WEIGHTS.get(f.severity, 0)
    score = max(0, score)
    g = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    if any(f.severity == "critical" for f in findings):
        g = "F"
    return score, g


def normalise_target(t):
    """Returns (urlsplit, base_url, scheme_given)."""
    given = "://" in t
    if not given:
        t = "https://" + t
    u = urlsplit(t)
    if u.scheme not in ("http", "https") or not u.hostname or any(ch.isspace() for ch in t) \
            or any(ord(ch) < 32 for ch in t):
        raise ValueError(f"bad target: {t!r} (expected a URL like https://example.com or a hostname)")
    try:
        u.port
    except ValueError:
        raise ValueError(f"bad port in target: {t!r}") from None
    base = urlunsplit((u.scheme, u.netloc, u.path or "/", "", ""))
    return u, base, given
