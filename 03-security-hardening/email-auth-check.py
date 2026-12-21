#!/usr/bin/env python3
"""email-auth-check.py - check SPF, DKIM and DMARC DNS records for a domain (read-only).

Performs public DNS TXT lookups with the system "dig" tool when installed, otherwise with
DNS-over-HTTPS (Google Public DNS, falling back to Cloudflare). No third-party Python packages.
DKIM selectors cannot be discovered reliably from DNS alone, so pass the selectors your mail
provider uses with --dkim-selector (common examples: google, selector1, selector2, s1, k1).

Usage:
  python3 email-auth-check.py example.com
  python3 email-auth-check.py example.com --dkim-selector google --dkim-selector selector1
  python3 email-auth-check.py example.com --json

Exit codes: 0 = no problems found, 1 = at least one warning or missing record, 2 = usage error.
"""
import argparse
import json
import re
import json
import shutil
import urllib.parse
import urllib.request
import subprocess
import sys

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$", re.I)
SELECTOR_RE = re.compile(r"^[a-z0-9._-]{1,63}$", re.I)


DNS_JSON_RESOLVERS = (
    "https://dns.google/resolve",
    "https://cloudflare-dns.com/dns-query",
)


def _unquote_txt(raw):
    raw = raw.strip()
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', raw)
    return "".join(parts) if parts else raw


def _dig_txt(name):
    out = subprocess.run(["dig", "+short", "+time=5", "+tries=2", "TXT", name],
                         capture_output=True, text=True, timeout=20)
    records = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if line and not line.startswith(";"):
            records.append(_unquote_txt(line))
    return records


def _doh_txt(name):
    # DNS-over-HTTPS JSON lookup, used when dig is not installed.
    last = None
    for base in DNS_JSON_RESOLVERS:
        url = base + "?" + urllib.parse.urlencode({"name": name, "type": "TXT"})
        req = urllib.request.Request(url, headers={"Accept": "application/dns-json",
                                                   "User-Agent": "it-security-toolkit-email-auth-check/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                data = json.loads(r.read(1024 * 1024).decode("utf-8", "replace"))
        except Exception as e:
            last = str(e)
            continue
        return [_unquote_txt(str(a.get("data", ""))) for a in (data.get("Answer") or []) if a.get("type") == 16]
    raise RuntimeError(last or "DNS-over-HTTPS lookup failed")


def txt_lookup(name):
    try:
        if shutil.which("dig"):
            return _dig_txt(name), None
        return _doh_txt(name), None
    except (subprocess.TimeoutExpired, OSError, RuntimeError) as e:
        return None, str(e)


def check_spf(domain):
    records, err = txt_lookup(domain)
    res = {"record": None, "findings": []}
    if err:
        res["findings"].append(("WARN", "DNS lookup failed: %s" % err))
        return res
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        res["findings"].append(("WARN", "No SPF record found"))
        return res
    res["record"] = spf[0]
    if len(spf) > 1:
        res["findings"].append(("WARN", "Multiple SPF records found (%d); RFC 7208 allows only one" % len(spf)))
    low = spf[0].lower()
    if re.search(r"(^|\s)\+?all\s*$", low) or " +all" in low:
        res["findings"].append(("WARN", "SPF ends with +all, which authorizes any sender"))
    elif "?all" in low:
        res["findings"].append(("INFO", "SPF uses ?all (neutral); consider ~all or -all after testing"))
    elif "~all" in low:
        res["findings"].append(("OK", "SPF uses ~all (softfail)"))
    elif "-all" in low:
        res["findings"].append(("OK", "SPF uses -all (fail)"))
    else:
        res["findings"].append(("INFO", "SPF has no explicit 'all' mechanism"))
    lookups = len(re.findall(r"(^|\s)[+~?-]?(include:|a[:\s]|mx[:\s]|ptr|exists:|redirect=)", low + " "))
    if lookups > 8:
        res["findings"].append(("INFO", "SPF has about %d DNS-lookup mechanisms; the limit is 10" % lookups))
    return res


def check_dmarc(domain):
    records, err = txt_lookup("_dmarc." + domain)
    res = {"record": None, "findings": []}
    if err:
        res["findings"].append(("WARN", "DNS lookup failed: %s" % err))
        return res
    dmarc = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dmarc:
        res["findings"].append(("WARN", "No DMARC record found at _dmarc.%s" % domain))
        return res
    res["record"] = dmarc[0]
    tags = dict((k.strip().lower(), v.strip()) for k, v in
                (p.split("=", 1) for p in dmarc[0].split(";") if "=" in p))
    policy = tags.get("p", "").lower()
    if policy == "none":
        res["findings"].append(("INFO", "DMARC policy p=none (monitoring only); plan to move to quarantine or reject"))
    elif policy in ("quarantine", "reject"):
        res["findings"].append(("OK", "DMARC policy p=%s" % policy))
    else:
        res["findings"].append(("WARN", "DMARC policy tag p= is missing or invalid"))
    if "rua" not in tags:
        res["findings"].append(("INFO", "No DMARC aggregate report address (rua=) configured"))
    else:
        res["findings"].append(("OK", "DMARC aggregate reports: %s" % tags["rua"]))
    pct = tags.get("pct")
    if pct and pct != "100":
        res["findings"].append(("INFO", "DMARC pct=%s applies the policy to a subset of mail" % pct))
    return res


def check_dkim(domain, selectors):
    out = []
    for sel in selectors:
        name = "%s._domainkey.%s" % (sel, domain)
        records, err = txt_lookup(name)
        item = {"selector": sel, "name": name, "record": None, "findings": []}
        if err:
            item["findings"].append(("WARN", "DNS lookup failed: %s" % err))
        else:
            keys = [r for r in records if "p=" in r.lower() or "v=dkim1" in r.lower()]
            if not keys:
                item["findings"].append(("WARN", "No DKIM key found for selector %s" % sel))
            else:
                item["record"] = keys[0]
                m = re.search(r"(^|;)\s*p=([^;]*)", keys[0])
                if m and not m.group(2).strip():
                    item["findings"].append(("WARN", "DKIM selector %s has an empty public key (revoked)" % sel))
                else:
                    item["findings"].append(("OK", "DKIM key published for selector %s" % sel))
        out.append(item)
    return out


def main():
    ap = argparse.ArgumentParser(description="Check SPF, DKIM and DMARC records (read-only DNS lookups).")
    ap.add_argument("domain")
    ap.add_argument("--dkim-selector", action="append", default=[], help="DKIM selector to check (repeatable)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    domain = args.domain.strip().rstrip(".").lower()
    if not DOMAIN_RE.match(domain):
        print("Invalid domain.", file=sys.stderr)
        return 2
    for s in args.dkim_selector:
        if not SELECTOR_RE.match(s):
            print("Invalid DKIM selector: %r" % s, file=sys.stderr)
            return 2

    report = {"domain": domain, "spf": check_spf(domain), "dmarc": check_dmarc(domain),
              "dkim": check_dkim(domain, args.dkim_selector)}
    findings = report["spf"]["findings"] + report["dmarc"]["findings"]
    for d in report["dkim"]:
        findings += d["findings"]
    if not args.dkim_selector:
        findings.append(("INFO", "DKIM not checked: pass --dkim-selector <selector>"))

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("Email authentication check for %s" % domain)
        for label, sec in (("SPF", report["spf"]), ("DMARC", report["dmarc"])):
            print("\n== %s ==" % label)
            if sec["record"]:
                print("Record: %s" % sec["record"])
            for lvl, msg in sec["findings"]:
                print("[%-4s] %s" % (lvl, msg))
        print("\n== DKIM ==")
        if not report["dkim"]:
            print("[INFO] DKIM not checked: pass --dkim-selector <selector>")
        for d in report["dkim"]:
            if d["record"]:
                print("Record (%s): %s" % (d["selector"], d["record"][:120]))
            for lvl, msg in d["findings"]:
                print("[%-4s] %s" % (lvl, msg))
    return 1 if any(l == "WARN" for l, _ in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
