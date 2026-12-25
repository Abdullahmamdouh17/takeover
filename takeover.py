#!/usr/bin/env python3
"""
takeover - subdomain takeover detection through dangling CNAMEs.

For every hostname you give it: resolves the CNAME chain over DNS-over-HTTPS,
matches the target against the fingerprints of services that hand out
hostnames (GitHub Pages, S3, Heroku, Azure, Netlify, ...), then fetches the
host and looks for the service's own "nothing is hosted here" signature.

No third-party dependencies: Python 3.8+ standard library only.

Only run it against domains you own or are authorised to test.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

DOH = "https://dns.google/resolve?name={name}&type={rtype}"
UA = "takeover/1.0 (+authorised security testing)"

# service -> (hostname suffix, signature strings in the body of a dead page)
FINGERPRINTS = {
    "GitHub Pages": ("github.io", ["There isn't a GitHub Pages site here", "Site not found &middot; GitHub Pages", "Site not found"]),
    "Amazon S3": ("s3.amazonaws.com", ["NoSuchBucket", "The specified bucket does not exist"]),
    "Heroku": ("herokuapp.com", ["No such app", "heroku | no such app"]),
    "Azure": ("azurewebsites.net", ["404 Web Site not found", "Error 404 - Web app not found"]),
    "Netlify": ("netlify.app", ["Not Found - Request ID", "page not found"]),
    "Vercel": ("vercel.app", ["The deployment could not be found", "DEPLOYMENT_NOT_FOUND"]),
    "Bitbucket": ("bitbucket.io", ["Repository not found"]),
    "Shopify": ("myshopify.com", ["Sorry, this shop is currently unavailable"]),
    "Fastly": ("fastly.net", ["Fastly error: unknown domain"]),
    "WordPress.com": ("wordpress.com", ["doesn't exist", "does not exist"]),
    "Pantheon": ("pantheonsite.io", ["The gods are wise", "404 unknown site"]),
    "Read the Docs": ("readthedocs.io", ["404", "not found"]),
    "Surge.sh": ("surge.sh", ["project not found"]),
    "Unbounce": ("unbouncepages.com", ["The requested URL was not found"]),
}


def doh(name: str, rtype: str = "CNAME", timeout: int = 15) -> dict:
    url = DOH.format(name=urllib.parse.quote(name), rtype=rtype)
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/dns-json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", "replace"))


def cname_chain(host: str, depth: int = 6) -> list[str]:
    chain = []
    current = host
    for _ in range(depth):
        try:
            data = doh(current, "CNAME")
        except Exception as exc:
            chain.append(f"<dns error: {exc}>")
            break
        answers = [a for a in data.get("Answer", []) if a.get("type") == 5]
        if not answers:
            break
        target = answers[-1]["data"].rstrip(".").lower()
        chain.append(target)
        current = target
    return chain


def classify(target: str) -> tuple[str, list[str]] | None:
    for service, (suffix, signatures) in FINGERPRINTS.items():
        if target.endswith(suffix):
            return service, signatures
    return None


def page_signature(host: str, timeout: int = 12) -> tuple[int, str]:
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                body = resp.read(40000).decode("utf-8", "replace")
                return resp.status, body
        except urllib.error.HTTPError as exc:
            body = exc.read(40000).decode("utf-8", "replace") if exc.fp else ""
            return exc.code, body
        except Exception:
            continue
    return 0, ""


def check(host: str) -> dict:
    chain = cname_chain(host)
    result = {"host": host, "cname": chain, "service": "", "verdict": "no dangling CNAME", "evidence": ""}
    if chain and chain[0].startswith("<dns error"):
        return result
    # the candidate is the end of the CNAME chain, or the host itself when it
    # already sits on a provider's domain (that is what a dangling CNAME points at)
    candidate = chain[-1] if chain else host
    match = classify(candidate)
    if not match:
        return result
    service, signatures = match
    result["service"] = service
    status, body = page_signature(host)
    hit = next((s for s in signatures if s.lower() in body.lower()), "")
    if hit:
        result["verdict"] = "TAKEOVER"
        result["evidence"] = f"HTTP {status}, body contains {hit!r}"
    elif status == 0:
        result["verdict"] = "dangling, host unreachable"
    else:
        result["verdict"] = "service alive, not claimable"
        result["evidence"] = f"HTTP {status}"
    return result


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Detect subdomain takeovers through dangling CNAMEs.",
        epilog="Only test hostnames you own or are authorised to test.",
    )
    parser.add_argument("hosts", nargs="*", help="hostnames to check")
    parser.add_argument("-f", "--file", help="file with one hostname per line")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args()

    hosts = list(args.hosts)
    if args.file:
        with open(args.file, encoding="utf-8") as fh:
            hosts += [line.strip() for line in fh if line.strip() and not line.startswith("#")]
    if not hosts:
        parser.error("give at least one hostname, or use -f")

    results = [check(h.strip().lower()) for h in hosts]
    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            chain = " -> ".join(r["cname"]) if r["cname"] else "(no CNAME)"
            print(f"{r['host']:<40} {r['verdict']:<28} {r['service']:<14} {chain}")
            if r["evidence"]:
                print(f"{'':<40} {r['evidence']}")
    bad = [r for r in results if r["verdict"] == "TAKEOVER"]
    print(f"[*] {len(results)} hostnames checked, {len(bad)} takeover(s)", file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
