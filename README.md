# webposture

Web security posture audit from the command line. It checks a site's TLS, redirects, security headers, cookies, CORS, HTTP methods and exposed sensitive files, then grades it A–F with a specific fix for every finding.

It is meant for the first hour of a web assessment, for checking your own sites before an audit, and for CI gates on staging. It's quick, has no dependencies, keeps false positives low, and writes reports you can hand to developers.

## Checks

| Area | What it looks at |
|---|---|
| Transport | HTTPS availability, HTTP→HTTPS redirect (301/308), certificate validity and hostname, days to expiry, negotiated TLS version, TLS 1.0/1.1 still accepted |
| Headers | HSTS (max-age, includeSubDomains), CSP presence **and quality** (unsafe-inline, unsafe-eval, wildcards), clickjacking (XFO / frame-ancestors), nosniff, Referrer-Policy, Permissions-Policy, COOP |
| Disclosure | `Server` versions, `X-Powered-By`, `X-AspNet-Version`, directory listing |
| Cookies | Secure, HttpOnly, SameSite on session-like cookies |
| CORS | Arbitrary origin reflection (with or without credentials), `null` origin trust |
| Methods | TRACE (and whether it echoes the request), PUT, DELETE, PROPFIND |
| Exposed files | `.git`, `.env`, AWS credentials, SSH private keys, WordPress config backups, `.htpasswd`, SVN, backup zips, SQL dumps, Spring actuator `/env` and `/heapdump`, `server-status`, phpinfo, `web.config`, `docker-compose.yml`, `.DS_Store`, crossdomain.xml, Swagger/OpenAPI |
| Info | security.txt, interesting `robots.txt` entries |

**Low false positives:** each sensitive file has to match a content signature (for example, `.git/HEAD` must start with `ref: refs/`). Responses are also compared against a random-path baseline, so sites that return 200 for every URL don't light up the report.

## Install

```bash
sudo apt install ./webposture_1.1.0_all.deb      # Kali / Parrot / Debian / Ubuntu
```

or `pipx install git+https://github.com/<you>/webposture`, or build the package with `./packaging/build-deb.sh`.

## Usage

```bash
webposture example.com
webposture https://app.example.com --all                       # include passed checks
webposture -f sites.txt --format md -o posture-report.md       # one report for many sites
webposture https://app.example.com --proxy http://127.0.0.1:8080 -k   # through Burp/ZAP
webposture https://app.example.com -H "Cookie: session=..."    # authenticated page
webposture https://staging.example.com --passive --fail-on medium     # CI gate, no probes
```

```
http://testsite.example/
Grade F  (score 0/100)   status 200   Apache/2.4.29 (Ubuntu)

  CRITICAL EXP-.env         .env file exposed (likely secrets)
                            http://testsite.example/.env returned 56 bytes matching its signature
                            fix: Remove the file from the web root and block dotfiles/backups ... Rotate any secrets it contained.
  HIGH     CORS-01          CORS reflects arbitrary origins with credentials
  HIGH     EXP-.git-HEAD    Git repository exposed
  HIGH     TLS-00           HTTPS not available
  MEDIUM   CK-01            Cookie 'PHPSESSID' missing protections
                            no HttpOnly, no SameSite
  MEDIUM   HDR-03           Content-Security-Policy missing
  MEDIUM   MTH-01           Risky HTTP methods enabled
                            DELETE, PUT, TRACE (echoes request)
  ...
  critical: 1  high: 3  medium: 5  low: 4  info: 4
```

## Grading

Start at 100 and subtract per finding: critical 40, high 20, medium 10, low 3. Any critical finding means F. A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50.

Exit code 2 when a finding at or above `--fail-on` (default `high`) exists, so it can be used in pipelines.

## Modes

- Default: the page request plus a few dozen lightweight probes (CORS, OPTIONS/TRACE, sensitive paths), 4 at a time.
- `--passive`: only the normal page response. Nothing an IDS would notice.
- `--no-probe`: everything except the sensitive-file checks.

## Tests

```bash
python3 -m pytest tests/
```

The tests run a deliberately weak HTTP site and a hardened HTTPS site locally and check every finding.

## Legal

Only test sites you own or are authorised to assess.

## License

MIT
