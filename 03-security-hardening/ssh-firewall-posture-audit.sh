#!/usr/bin/env bash
# ssh-firewall-posture-audit.sh - read-only SSH daemon and host firewall posture review (Linux).
#
# Reports effective sshd settings (using "sshd -T" when run as root, otherwise parsing config files)
# and the status of ufw, firewalld, nftables or iptables. It never changes configuration.
#
# Usage:
#   ./ssh-firewall-posture-audit.sh
#   sudo ./ssh-firewall-posture-audit.sh     # recommended: shows effective sshd config and full firewall rules
#
# Exit codes: 0 = review completed, 1 = at least one HIGH finding, 2 = not Linux.

set -u
[ "$(uname -s)" = "Linux" ] || { echo "This audit supports Linux hosts." >&2; exit 2; }

HIGH=0; MED=0
finding() { # level message
  printf '[%-6s] %s\n' "$1" "$2"
  case "$1" in HIGH) HIGH=$((HIGH+1)) ;; MEDIUM) MED=$((MED+1)) ;; esac
}
section() { printf '\n=== %s ===\n' "$1"; }
have() { command -v "$1" >/dev/null 2>&1; }

echo "SSH and firewall posture audit - $(hostname) - $(date '+%Y-%m-%d %H:%M:%S %Z')"
[ "$(id -u)" -eq 0 ] || echo "Note: running without root; some settings and firewall rules may be hidden."

section "SSH daemon configuration"
SSHD_CONF=""
if have sshd && [ "$(id -u)" -eq 0 ]; then
  SSHD_CONF=$(sshd -T 2>/dev/null)
fi
if [ -z "$SSHD_CONF" ]; then
  # Fall back to reading config files (Include files can override; treat as indicative).
  for f in /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf; do
    [ -r "$f" ] && SSHD_CONF="$SSHD_CONF
$(grep -Ev '^[[:space:]]*(#|$)' "$f" | tr 'A-Z' 'a-z')"
  done
  echo "Source: sshd configuration files (effective values may differ if Match blocks apply)."
else
  echo "Source: sshd -T (effective configuration)."
fi

get_opt() { printf '%s\n' "$SSHD_CONF" | awk -v k="$1" 'tolower($1)==k {v=$2} END {print v}'; }

if [ -z "$(printf '%s' "$SSHD_CONF" | tr -d '[:space:]')" ]; then
  echo "No readable sshd configuration found (is OpenSSH server installed?)."
else
  PRA=$(get_opt permitrootlogin)
  case "$PRA" in
    no|prohibit-password|without-password) finding OK "PermitRootLogin = $PRA" ;;
    yes) finding HIGH "PermitRootLogin = yes (direct root login with password allowed)" ;;
    "") finding INFO "PermitRootLogin not set explicitly (modern OpenSSH default: prohibit-password)" ;;
    *) finding MEDIUM "PermitRootLogin = $PRA" ;;
  esac

  PA=$(get_opt passwordauthentication)
  case "$PA" in
    no) finding OK "PasswordAuthentication = no" ;;
    yes) finding MEDIUM "PasswordAuthentication = yes (prefer key-based authentication)" ;;
    "") finding INFO "PasswordAuthentication not set explicitly (OpenSSH default: yes)" ;;
  esac

  KBD=$(get_opt kbdinteractiveauthentication)
  [ "$KBD" = "yes" ] && finding MEDIUM "KbdInteractiveAuthentication = yes (can allow password-style logins)"

  EMPTY=$(get_opt permitemptypasswords)
  [ "$EMPTY" = "yes" ] && finding HIGH "PermitEmptyPasswords = yes" || finding OK "PermitEmptyPasswords disabled"

  X11=$(get_opt x11forwarding)
  [ "$X11" = "yes" ] && finding LOW "X11Forwarding = yes (disable if not needed)"

  MAXA=$(get_opt maxauthtries)
  if [ -n "$MAXA" ] && [ "$MAXA" -gt 6 ] 2>/dev/null; then finding LOW "MaxAuthTries = $MAXA (consider 4-6)"; fi

  PORTS=$(printf '%s\n' "$SSHD_CONF" | awk 'tolower($1)=="port" {print $2}' | tr '\n' ' ')
  [ -n "$PORTS" ] && finding INFO "SSH port(s): $PORTS" || finding INFO "SSH port(s): 22 (default)"

  ALLOWU=$(printf '%s\n' "$SSHD_CONF" | awk 'tolower($1)=="allowusers" || tolower($1)=="allowgroups"' | head -3)
  if [ -n "$ALLOWU" ]; then finding OK "Access restricted with AllowUsers/AllowGroups"; else finding LOW "No AllowUsers/AllowGroups restriction found"; fi
fi

section "Listening SSH sockets"
if have ss; then ss -tlnp 2>/dev/null | awk 'NR==1 || /:22[[:space:]]/'; fi

section "Host firewall"
FOUND_FW=0
if have ufw; then
  FOUND_FW=1
  echo "-- ufw --"
  UFW=$(ufw status verbose 2>/dev/null)
  if [ -n "$UFW" ]; then
    printf '%s\n' "$UFW"
    printf '%s\n' "$UFW" | grep -q "Status: inactive" && finding MEDIUM "ufw is installed but inactive"
  else
    echo "ufw status requires root."
  fi
fi
if have firewall-cmd; then
  FOUND_FW=1
  echo "-- firewalld --"
  if firewall-cmd --state 2>/dev/null | grep -q running; then
    firewall-cmd --get-active-zones 2>/dev/null
    firewall-cmd --list-all 2>/dev/null
  else
    finding MEDIUM "firewalld is installed but not running"
  fi
fi
if have nft; then
  RULES=$(nft list ruleset 2>/dev/null)
  if [ -n "$RULES" ]; then
    FOUND_FW=1
    echo "-- nftables --"
    printf '%s\n' "$RULES" | grep -E 'table |chain |policy' | sed 's/^[[:space:]]*//'
    printf '%s\n' "$RULES" | grep -q 'policy accept' && finding LOW "An nftables base chain uses 'policy accept' (review exposure)"
  fi
fi
if [ "$FOUND_FW" -eq 0 ] && have iptables; then
  echo "-- iptables --"
  IPT=$(iptables -S 2>/dev/null)
  if [ -n "$IPT" ]; then printf '%s\n' "$IPT" | head -40; FOUND_FW=1; else echo "iptables rules require root."; fi
fi
[ "$FOUND_FW" -eq 1 ] || finding MEDIUM "No active host firewall detected or firewall rules not readable"

section "Summary"
echo "HIGH findings: $HIGH   MEDIUM findings: $MED"
echo "Review findings against your organization's hardening baseline (for example CIS Benchmarks or vendor guidance)."
[ "$HIGH" -eq 0 ] || exit 1
exit 0
