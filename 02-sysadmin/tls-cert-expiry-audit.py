#!/usr/bin/env python3
"""tls-cert-expiry-audit.py - audit TLS certificate expiry for a list of hosts.

Read-only: opens a TLS connection to each host, reads the certificate and reports days remaining.
Uses only the Python 3.8+ standard library. Certificate verification is enabled, so hosts with an
expired, self-signed or mismatched certificate are reported as verification failures.

Usage:
  python3 tls-cert-expiry-audit.py example.com www.example.org
  python3 tls-cert-expiry-audit.py --file hosts.txt --warn-days 30
  python3 tls-cert-expiry-audit.py example.com:8443 --json

hosts.txt: one host or host:port per line; blank lines and lines starting with # are ignored.

Exit codes: 0 = all certificates valid beyond the warning window,
            1 = at least one certificate expires within the warning window or has expired,
            2 = usage error or at least one host could not be checked.
"""
import argparse
import concurrent.futures
import datetime as dt
import json
import re
import socket
import ssl
import sys

HOST_RE = re.compile(r"^[A-Za-z0-9._-]+(:\d{1,5})?$")


def parse_target(value):
    value = value.strip()
    if not HOST_RE.match(value):
        raise ValueError("invalid host: %r" % value)
    if ":" in value:
        host, port = value.rsplit(":", 1)
        return host, int(port)
    return value, 443


def check(target, timeout):
    host, port = target
    result = {"host": host, "port": port}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                result["tls_version"] = tls.version()
    except ssl.SSLCertVerificationError as e:
        result.update(status="verification_failed", detail=str(e.verify_message or e))
        return result
    except (socket.timeout, socket.gaierror, ConnectionError, OSError) as e:
        result.update(status="unreachable", detail=str(e))
        return result
    except ssl.SSLError as e:
        result.update(status="tls_error", detail=str(e))
        return result

    expires = dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), dt.timezone.utc)
    days = (expires - dt.datetime.now(dt.timezone.utc)).total_seconds() / 86400
    issuer = dict(x[0] for x in cert.get("issuer", ()))
    subject = dict(x[0] for x in cert.get("subject", ()))
    result.update(
        status="ok",
        subject=subject.get("commonName", ""),
        issuer=issuer.get("organizationName") or issuer.get("commonName", ""),
        expires_utc=expires.strftime("%Y-%m-%d %H:%M UTC"),
        days_remaining=round(days, 1),
        san=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:10],
    )
    return result


def main():
    ap = argparse.ArgumentParser(description="Audit TLS certificate expiry (read-only).")
    ap.add_argument("hosts", nargs="*", help="host or host:port")
    ap.add_argument("--file", help="file with one host or host:port per line")
    ap.add_argument("--warn-days", type=float, default=30, help="warn when fewer days remain (default 30)")
    ap.add_argument("--timeout", type=float, default=10, help="connection timeout in seconds (default 10)")
    ap.add_argument("--workers", type=int, default=8, help="parallel checks (default 8, max 20)")
    ap.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = ap.parse_args()

    raw = list(args.hosts)
    if args.file:
        try:
            with open(args.file, encoding="utf-8") as f:
                raw += [s for s in (l.strip() for l in f) if s and not s.startswith("#")]
        except OSError as e:
            print("Cannot read %s: %s" % (args.file, e), file=sys.stderr)
            return 2
    if not raw:
        ap.print_help()
        return 2
    try:
        targets = [parse_target(v) for v in raw]
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 2

    workers = max(1, min(args.workers, 20))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda t: check(t, args.timeout), targets))

    warn = error = False
    for r in results:
        if r["status"] == "ok":
            if r["days_remaining"] < 0:
                r["status"] = "expired"
                warn = True
            elif r["days_remaining"] <= args.warn_days:
                r["status"] = "expiring_soon"
                warn = True
        else:
            error = True

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print("%-40s %-6s %-20s %10s  %-20s %s" % ("HOST", "PORT", "STATUS", "DAYS", "EXPIRES", "ISSUER / DETAIL"))
        for r in results:
            print("%-40s %-6s %-20s %10s  %-20s %s" % (
                r["host"][:40], r["port"], r["status"],
                r.get("days_remaining", "-"), r.get("expires_utc", "-"),
                str(r.get("issuer", r.get("detail", "")))[:50]))
    if error:
        return 2
    return 1 if warn else 0


if __name__ == "__main__":
    sys.exit(main())
