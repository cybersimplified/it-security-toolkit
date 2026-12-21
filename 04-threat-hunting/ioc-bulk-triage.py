#!/usr/bin/env python3
"""ioc-bulk-triage.py - bulk triage of file hashes and domains using public Cyber Simplified lookups.

Read-only and privacy-aware:
  * Only sends the indicator itself (a hash or a domain) to the public lookup endpoints.
  * Never uploads files; hash your files locally first (for example: sha256sum suspicious.bin).
  * Rate-limited by design (default 1 request per second, max 200 indicators per run) to respect
    the service's public limits.
  * Python 3.8+ standard library only.

Endpoints used (public, no key):
  https://getcybersimplified.com/api/check/hash?h=<md5|sha1|sha256>
  https://getcybersimplified.com/api/check/dnsbl?d=<domain>

Usage:
  python3 ioc-bulk-triage.py indicators.txt
  python3 ioc-bulk-triage.py indicators.txt --csv results.csv
  sha256sum /path/to/file | awk '{print $1}' | python3 ioc-bulk-triage.py -

indicators.txt: one indicator per line; blank lines and lines starting with # are ignored.
Supported: MD5, SHA-1, SHA-256 hashes and domain names. Other values are reported as unsupported.

Exit codes: 0 = completed, 2 = usage error.
"""
import argparse
import csv
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = "https://getcybersimplified.com"
UA = "it-security-toolkit-ioc-triage/1.0 (+https://github.com/cybersimplified/it-security-toolkit)"
HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
MAX_INDICATORS = 200


def classify(value):
    if HASH_RE.match(value):
        return "hash"
    if DOMAIN_RE.match(value):
        return "domain"
    return "unsupported"


def get_json(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read(2 * 1024 * 1024).decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        return e.code, None
    except Exception:
        return None, None


def summarize(kind, data):
    if not isinstance(data, dict):
        return "lookup_failed", ""
    if "error" in data:
        return "error", str(data.get("error"))[:120]
    if kind == "hash":
        verdict = str(data.get("verdict", "unknown"))
        label = str(data.get("label") or data.get("family") or "")
        return verdict, label[:120]
    # domain blocklist check
    results = data.get("results") or []
    listed = []
    for item in results if isinstance(results, list) else []:
        if isinstance(item, dict) and (item.get("listed") is True or str(item.get("status", "")).lower() == "listed"):
            listed.append(str(item.get("list") or item.get("name") or "blocklist"))
    if listed:
        return "listed", ", ".join(listed)[:120]
    if results:
        return "not_listed", "%d blocklists checked" % len(results)
    return "no_data", "no MX/IP or blocklist data returned"


def main():
    ap = argparse.ArgumentParser(description="Bulk IOC triage via public Cyber Simplified lookups.")
    ap.add_argument("input", help="file with one indicator per line, or - for stdin")
    ap.add_argument("--csv", help="write results to this CSV file")
    ap.add_argument("--delay", type=float, default=1.0, help="seconds between requests (minimum 0.5, default 1.0)")
    args = ap.parse_args()

    try:
        lines = sys.stdin.read().splitlines() if args.input == "-" else open(args.input, encoding="utf-8").read().splitlines()
    except OSError as e:
        print("Cannot read input: %s" % e, file=sys.stderr)
        return 2

    seen, indicators = set(), []
    for line in lines:
        v = line.strip().lower() if HASH_RE.match(line.strip()) else line.strip()
        if not v or v.startswith("#") or v in seen:
            continue
        seen.add(v)
        indicators.append(v)
    if not indicators:
        print("No indicators found.", file=sys.stderr)
        return 2
    if len(indicators) > MAX_INDICATORS:
        print("Too many indicators (%d). Limit is %d per run; split the list." % (len(indicators), MAX_INDICATORS), file=sys.stderr)
        return 2
    delay = max(0.5, args.delay)

    rows = []
    for i, ind in enumerate(indicators):
        kind = classify(ind)
        if kind == "unsupported":
            rows.append({"indicator": ind, "type": kind, "verdict": "unsupported", "detail": "use a hash or domain"})
            continue
        if kind == "hash":
            url = BASE + "/api/check/hash?" + urllib.parse.urlencode({"h": ind})
        else:
            url = BASE + "/api/check/dnsbl?" + urllib.parse.urlencode({"d": ind})
        status, data = get_json(url)
        if status == 429:
            time.sleep(10)
            status, data = get_json(url)
        verdict, detail = summarize(kind, data)
        if status is None:
            verdict, detail = "lookup_failed", "network error or timeout"
        elif status != 200 and verdict == "lookup_failed":
            detail = "HTTP %s" % status
        rows.append({"indicator": ind, "type": kind, "verdict": verdict, "detail": detail})
        if i < len(indicators) - 1:
            time.sleep(delay)

    print("%-66s %-8s %-16s %s" % ("INDICATOR", "TYPE", "VERDICT", "DETAIL"))
    for r in rows:
        print("%-66s %-8s %-16s %s" % (r["indicator"][:66], r["type"], r["verdict"][:16], r["detail"]))
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=["indicator", "type", "verdict", "detail"])
            w.writeheader()
            w.writerows(rows)
        print("\nCSV written: %s" % args.csv)
    print("\nVerdicts are triage leads from public sources, not final determinations. Investigate in context.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
