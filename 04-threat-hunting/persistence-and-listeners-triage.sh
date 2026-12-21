#!/usr/bin/env bash
# persistence-and-listeners-triage.sh - read-only triage of listening ports and common persistence locations (Linux).
#
# Lists listening TCP/UDP sockets with owning processes, cron entries, systemd timers and enabled
# services, startup files, recently modified executables in common writable paths, and accounts
# with UID 0. It never stops processes, deletes files or changes configuration.
#
# Usage:
#   ./persistence-and-listeners-triage.sh
#   sudo ./persistence-and-listeners-triage.sh        # shows process owners for all sockets
#   ./persistence-and-listeners-triage.sh > triage-$(hostname).txt
#
# Review findings in context: many entries are legitimate software.

set -u
[ "$(uname -s)" = "Linux" ] || { echo "This triage script supports Linux hosts." >&2; exit 2; }
have() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n=== %s ===\n' "$1"; }

echo "Persistence and listening-port triage - $(hostname) - $(date '+%Y-%m-%d %H:%M:%S %Z')"
[ "$(id -u)" -eq 0 ] || echo "Note: running without root; process names for other users' sockets may be hidden."

section "Listening sockets"
if have ss; then
  ss -tulpn 2>/dev/null
elif have netstat; then
  netstat -tulpn 2>/dev/null
else
  echo "Neither ss nor netstat is installed."
fi

section "Listening processes running from writable or temporary paths"
if have ss; then
  ss -tulpnH 2>/dev/null | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u | while read -r pid; do
    exe=$(readlink -f "/proc/$pid/exe" 2>/dev/null) || continue
    case "$exe" in
      /tmp/*|/var/tmp/*|/dev/shm/*|/home/*) echo "REVIEW pid=$pid exe=$exe cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)" ;;
      *" (deleted)") echo "REVIEW pid=$pid executable deleted from disk: $exe" ;;
    esac
  done
fi

section "System cron"
for f in /etc/crontab; do [ -r "$f" ] && { echo "-- $f"; grep -Ev '^[[:space:]]*(#|$)' "$f"; }; done
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
  [ -d "$d" ] && { echo "-- $d"; ls -la "$d" 2>/dev/null | tail -n +2; }
done

section "User crontabs"
for d in /var/spool/cron/crontabs /var/spool/cron; do
  if [ -d "$d" ] && [ -r "$d" ]; then
    for f in "$d"/*; do
      [ -f "$f" ] || continue
      echo "-- $f"; grep -Ev '^[[:space:]]*(#|$)' "$f" 2>/dev/null
    done
  fi
done

section "systemd timers"
if have systemctl; then systemctl list-timers --all --no-pager 2>/dev/null | head -40; fi

section "Enabled systemd services"
if have systemctl; then systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null | head -80; fi

section "Recently modified systemd unit files (last 14 days)"
find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /run/systemd/system -type f -mtime -14 2>/dev/null | head -40

section "Startup and profile scripts"
ls -la /etc/rc.local /etc/profile.d /etc/init.d 2>/dev/null | head -60

section "LD_PRELOAD"
[ -s /etc/ld.so.preload ] && { echo "REVIEW /etc/ld.so.preload exists:"; cat /etc/ld.so.preload; } || echo "/etc/ld.so.preload not present or empty."

section "Accounts with UID 0"
awk -F: '$3==0 {print $1 " (shell " $7 ")"}' /etc/passwd

section "Accounts with interactive shells"
awk -F: '$7 ~ /(bash|sh|zsh|fish)$/ {print $1 " uid=" $3 " shell=" $7}' /etc/passwd

section "SSH authorized_keys files and modification times"
for d in /root /home/*; do
  f="$d/.ssh/authorized_keys"
  [ -r "$f" ] && ls -la --time-style=long-iso "$f" 2>/dev/null && printf '  keys: %s\n' "$(grep -cEv '^[[:space:]]*(#|$)' "$f")"
done

section "Executables modified in the last 7 days under /tmp, /var/tmp, /dev/shm"
find /tmp /var/tmp /dev/shm -type f -mtime -7 -perm /111 2>/dev/null | head -40

section "Kernel modules loaded (first 40)"
lsmod 2>/dev/null | head -41

echo
echo "Triage complete. Compare results with a known-good baseline for this host."
