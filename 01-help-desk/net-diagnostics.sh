#!/usr/bin/env bash
# net-diagnostics.sh - cross-platform network, DNS and TLS diagnostics for help desk triage.
#
# Read-only: runs lookups and connection tests only. It never changes network settings.
# Works on Linux and macOS with bash 3.2+. Uses: dig (or nslookup), curl, openssl, ping.
#
# Usage:
#   ./net-diagnostics.sh example.com
#   ./net-diagnostics.sh example.com --port 8443
#   ./net-diagnostics.sh example.com --resolver 1.1.1.1
#
# Exit codes: 0 = checks ran, 2 = usage error.

set -u

HOST=""
PORT=443
RESOLVER=""

usage() {
  sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --resolver) RESOLVER="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "Unknown option: $1" >&2; usage; exit 2 ;;
    *) HOST="$1"; shift ;;
  esac
done

if [ -z "$HOST" ]; then usage; exit 2; fi
# Allow only hostname / IP characters so the target is never interpreted by the shell.
if ! printf '%s' "$HOST" | grep -Eq '^[A-Za-z0-9._:-]+$'; then
  echo "Invalid host: use a hostname or IP address." >&2; exit 2
fi
if ! printf '%s' "$PORT" | grep -Eq '^[0-9]{1,5}$'; then
  echo "Invalid port." >&2; exit 2
fi
if [ -n "$RESOLVER" ] && ! printf '%s' "$RESOLVER" | grep -Eq '^[A-Za-z0-9._:-]+$'; then
  echo "Invalid resolver." >&2; exit 2
fi

have() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n=== %s ===\n' "$1"; }

echo "Network diagnostics for $HOST (port $PORT) - $(date '+%Y-%m-%d %H:%M:%S %Z')"

section "Local interfaces and default route"
if have ip; then
  ip -brief address 2>/dev/null
  ip route show default 2>/dev/null
elif have ifconfig; then
  ifconfig 2>/dev/null | grep -E '^[a-z0-9]+:|inet '
  netstat -rn 2>/dev/null | grep -E '^default' | head -3
else
  echo "No interface tool found."
fi

section "DNS resolution"
if have dig; then
  for type in A AAAA CNAME MX NS; do
    printf '%-6s ' "$type"
    if [ -n "$RESOLVER" ]; then
      dig +short "$HOST" "$type" @"$RESOLVER" | tr '\n' ' '; echo
    else
      dig +short "$HOST" "$type" | tr '\n' ' '; echo
    fi
  done
elif have nslookup; then
  nslookup "$HOST"
else
  echo "Neither dig nor nslookup is installed."
fi

section "Reachability (ICMP ping, 3 packets)"
if have ping; then
  if ping -c 3 "$HOST" >/dev/null 2>&1; then
    ping -c 3 "$HOST" 2>/dev/null | tail -2
  else
    echo "No ping reply (ICMP may be blocked by a firewall; this alone does not mean the host is down)."
  fi
else
  echo "ping is not installed."
fi

section "TCP connection and HTTP response"
if have curl; then
  curl -sS -o /dev/null --max-time 15 \
    -w 'URL: %{url_effective}\nHTTP status: %{http_code}\nRemote IP: %{remote_ip}\nDNS: %{time_namelookup}s  TCP: %{time_connect}s  TLS: %{time_appconnect}s  Total: %{time_total}s\n' \
    "https://$HOST:$PORT/" 2>&1
else
  echo "curl is not installed."
fi

section "TLS certificate summary"
if have openssl; then
  CERT=$(echo | openssl s_client -connect "$HOST:$PORT" -servername "$HOST" 2>/dev/null)
  if [ -n "$CERT" ]; then
    printf '%s\n' "$CERT" | openssl x509 -noout -subject -issuer -dates 2>/dev/null
    printf '%s\n' "$CERT" | openssl x509 -noout -ext subjectAltName 2>/dev/null | sed 's/^ *//'
    printf '%s\n' "$CERT" | grep -m1 -E 'Protocol *:|New, ' | sed 's/^ *//'
  else
    echo "Could not complete a TLS handshake on port $PORT."
  fi
else
  echo "openssl is not installed."
fi

echo
echo "Done. Share this output with your support team if the issue continues."
