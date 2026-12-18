"""webposture command line."""

import argparse
import json
import os
import sys
import time
from urllib.parse import urlsplit

from . import __version__
from .checks import (SEV_ORDER, check_cookies, check_cors, check_exposed, check_headers, check_methods,
                     check_tls, check_transport, grade, normalise_target)
from .http import Client, FetchError

COL = {"critical": "\033[1;41m", "high": "\033[1;31m", "medium": "\033[33m", "low": "\033[36m",
       "info": "\033[2m", "pass": "\033[32m", "end": "\033[0m", "bold": "\033[1m"}


def audit(target, client, opts):
    t0 = time.time()
    u, base, given = normalise_target(target)
    findings = []
    tf, final, chain = check_transport(client, u, check_http=not opts.no_http_check, scheme_given=given)
    findings += tf
    if final is None:
        # never grade a site we could not actually inspect
        return {"target": target, "final_url": None, "status": None, "score": None, "grade": "?",
                "error": "; ".join(f.detail for f in findings if f.severity in ("critical", "high", "info"))[:300],
                "findings": [f.to_dict() for f in findings], "seconds": round(time.time() - t0, 1)}
    if final.redirect_loop:
        from .checks import Finding
        findings.append(Finding("NET-01", "transport", "medium", "Redirect loop",
                                f"stopped after {len(chain)} redirects at {final.url}",
                                "Fix the redirect rules; browsers will show an error page."))

    fu = urlsplit(final.url)
    origin = f"{fu.scheme}://{fu.netloc}"
    if fu.scheme == "https":
        findings += check_tls(final, fu.hostname, fu.port or 443, timeout=opts.timeout, legacy=not opts.no_legacy_tls)
    findings += check_headers(final)
    findings += check_cookies(final, chain[:-1])
    if not opts.passive:
        findings += check_cors(client, final.url)
        findings += check_methods(client, final.url)
        if not opts.no_probe:
            findings += check_exposed(client, origin, workers=opts.workers)
    findings.sort(key=lambda f: (SEV_ORDER.index(f.severity), f.category, f.id))
    score, g = grade(findings)
    return {"target": target, "final_url": final.url, "status": final.status,
            "redirects": [r.url for r in chain[:-1]], "tls": final.tls_version,
            "server": final.header("server", ""), "score": score, "grade": g,
            "findings": [f.to_dict() for f in findings], "seconds": round(time.time() - t0, 1)}


def render_text(r, color, show_pass):
    c = (lambda k, s: f"{COL[k]}{s}{COL['end']}") if color else (lambda k, s: s)
    if r["grade"] == "?":
        return "\n".join([c("bold", r["target"]), c("high", "NOT GRADED: could not get a usable response"),
                          f"  {r.get('error', '')}"])
    out = [c("bold", f"{r['target']}") + (f"  ->  {r['final_url']}" if r["final_url"] and r["final_url"] != r["target"] else ""),
           f"Grade {c('bold', r['grade'])}  (score {r['score']}/100)"
           + (f"   status {r['status']}   {r.get('tls') or ''}   {r.get('server') or ''}" if r["status"] else "")
           + f"   {r['seconds']}s", ""]
    for f in r["findings"]:
        if f["severity"] == "pass" and not show_pass:
            continue
        tag = c(f["severity"], f"{f['severity'].upper():<8}")
        out.append(f"  {tag} {f['id']:<14} {f['title']}")
        if f["detail"]:
            out.append(f"  {'':8} {'':14} {f['detail'][:160]}")
        if f["fix"] and f["severity"] not in ("pass",):
            out.append(f"  {'':8} {'':14} fix: {f['fix']}")
    counts = {}
    for f in r["findings"]:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    out.append("")
    out.append("  " + "  ".join(f"{k}: {counts[k]}" for k in SEV_ORDER if k in counts))
    return "\n".join(out)


def render_md(results):
    out = ["# Web security posture report", ""]
    out.append("| Target | Grade | Score | Critical | High | Medium | Low |")
    out.append("|---|---|---|---|---|---|---|")
    for r in results:
        n = lambda s: sum(1 for f in r["findings"] if f["severity"] == s)
        out.append(f"| {r['target']} | **{r['grade']}** | {r['score'] if r['score'] is not None else '-'} | {n('critical')} | {n('high')} | {n('medium')} | {n('low')} |")
    for r in results:
        out += ["", f"## {r['target']}", "", f"Final URL: {r['final_url']}  ", f"Grade **{r['grade']}** ({r['score']}/100)", "",
                "| Severity | ID | Finding | Detail | Fix |", "|---|---|---|---|---|"]
        for f in r["findings"]:
            if f["severity"] == "pass":
                continue
            out.append(f"| {f['severity']} | {f['id']} | {f['title']} | {f['detail'].replace('|', '/')[:150]} | {f['fix']} |")
    return "\n".join(out)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="webposture",
                                 description="Web security posture audit: TLS, redirects, security headers, cookies, "
                                             "CORS, HTTP methods and exposed sensitive files. Graded A-F.",
                                 epilog="Only test sites you own or are authorised to assess.")
    ap.add_argument("targets", nargs="*", help="URL or hostname (https:// assumed)")
    ap.add_argument("-V", "--version", action="version", version=f"webposture {__version__}")
    ap.add_argument("-f", "--file", help="file with one target per line")
    ap.add_argument("--format", choices=["text", "json", "md"], default="text")
    ap.add_argument("-o", "--output", help="write report to file")
    ap.add_argument("--passive", action="store_true", help="only look at the normal page response (no CORS/method/file probes)")
    ap.add_argument("--no-probe", action="store_true", help="skip the sensitive-file checks")
    ap.add_argument("--no-legacy-tls", action="store_true", help="skip TLS 1.0/1.1 probes")
    ap.add_argument("--no-http-check", action="store_true", help="don't test the plain-HTTP redirect")
    ap.add_argument("-k", "--insecure", action="store_true", help="don't verify certificates (still reported)")
    ap.add_argument("--proxy", help="send requests through an HTTP proxy, e.g. http://127.0.0.1:8080 (Burp/ZAP)")
    ap.add_argument("-H", "--header", action="append", default=[], help="extra header, e.g. 'Cookie: a=b' (repeatable)")
    ap.add_argument("-A", "--user-agent", default=None)
    ap.add_argument("-t", "--timeout", type=float, default=10)
    ap.add_argument("-w", "--workers", type=int, default=4, help="parallel probes per target (default 4)")
    ap.add_argument("--all", action="store_true", help="show passed checks too")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low", "never"], default="high",
                    help="exit 2 if a finding at or above this severity exists (default high)")
    ap.add_argument("--no-color", action="store_true")
    args = ap.parse_args(argv)

    targets = list(args.targets)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            targets += [l.split("#", 1)[0].strip() for l in fh if l.split("#", 1)[0].strip()]
    if not targets:
        ap.error("give at least one target")

    extra = {}
    for h in args.header:
        if ":" not in h:
            ap.error(f"bad header: {h}")
        k, v = h.split(":", 1)
        extra[k.strip()] = v.strip()
    kw = {"timeout": args.timeout, "verify": not args.insecure, "proxy": args.proxy, "extra_headers": extra}
    if args.user_agent:
        kw["user_agent"] = args.user_agent
    client = Client(**kw)

    results = []
    for t in targets:
        try:
            results.append(audit(t, client, args))
        except (ValueError, FetchError) as e:
            results.append({"target": t, "final_url": None, "status": None, "score": None, "grade": "?",
                            "error": str(e),
                            "findings": [{"id": "ERR", "category": "error", "severity": "info",
                                          "title": "Audit failed", "detail": str(e), "fix": ""}], "seconds": 0})

    color = sys.stdout.isatty() and not args.no_color and not args.output and os.environ.get("NO_COLOR") is None
    if args.format == "json":
        text = json.dumps(results if len(results) > 1 else results[0], indent=2)
    elif args.format == "md":
        text = render_md(results)
    else:
        text = "\n\n".join(render_text(r, color, args.all) for r in results)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        print(text)

    if any(r["grade"] == "?" for r in results):
        return 1                      # could not audit: never report success
    if args.fail_on == "never":
        return 0
    floor = SEV_ORDER.index(args.fail_on)
    bad = any(SEV_ORDER.index(f["severity"]) <= floor for r in results for f in r["findings"]
              if f["severity"] in SEV_ORDER[:5])
    return 2 if bad else 0
