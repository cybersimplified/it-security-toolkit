#!/usr/bin/env bash
# system-health-snapshot.sh - read-only system health snapshot for Linux and macOS help desk triage.
#
# Collects OS version, uptime, CPU load, memory, disk usage, top processes, network summary and
# recent system errors. It never modifies the system. Output goes to stdout; redirect it to a file to share.
#
# Usage:
#   ./system-health-snapshot.sh
#   ./system-health-snapshot.sh > health-snapshot.txt
#
# Note: review the output before sharing; process lists include command names.

set -u
have() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n=== %s ===\n' "$1"; }
OS=$(uname -s)

echo "System health snapshot - $(hostname) - $(date '+%Y-%m-%d %H:%M:%S %Z')"

section "Operating system"
if [ "$OS" = "Linux" ] && [ -r /etc/os-release ]; then
  grep -E '^PRETTY_NAME=' /etc/os-release | cut -d= -f2 | tr -d '"'
fi
uname -srm
if [ "$OS" = "Darwin" ] && have sw_vers; then sw_vers; fi

section "Uptime and load"
uptime

section "CPU"
if [ "$OS" = "Linux" ]; then
  printf 'Logical CPUs: '; nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo
  grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2 | sed 's/^ //'
else
  sysctl -n hw.ncpu 2>/dev/null | sed 's/^/Logical CPUs: /'
  sysctl -n machdep.cpu.brand_string 2>/dev/null
fi

section "Memory"
if [ "$OS" = "Linux" ] && have free; then
  free -h
else
  vm_stat 2>/dev/null | head -8
  sysctl -n hw.memsize 2>/dev/null | awk '{printf "Physical memory: %.1f GB\n", $1/1024/1024/1024}'
fi

section "Disk usage (filesystems at or above 85% are flagged)"
df -hP 2>/dev/null | awk 'NR==1 || $1 !~ /^(tmpfs|devtmpfs|overlay|none|map)/'
df -hP 2>/dev/null | awk 'NR>1 {gsub("%","",$5); if ($5+0 >= 85) print "WARNING: " $6 " is " $5 "% full"}'

section "Top 10 processes by CPU"
if ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pcpu >/dev/null 2>&1; then
  ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pcpu | head -11
else
  ps -Ao pid,user,pcpu,pmem,etime,comm -r 2>/dev/null | head -11
fi

section "Top 10 processes by memory"
if ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pmem >/dev/null 2>&1; then
  ps -eo pid,user,pcpu,pmem,etime,comm --sort=-pmem | head -11
else
  ps -Ao pid,user,pcpu,pmem,etime,comm -m 2>/dev/null | head -11
fi

section "Network"
if have ip; then ip -brief address 2>/dev/null; else ifconfig 2>/dev/null | grep -E '^[a-z0-9]+:|inet '; fi

section "Recent errors"
if [ "$OS" = "Linux" ] && have journalctl; then
  journalctl -p err -n 20 --no-pager 2>/dev/null || echo "Journal not readable by this user (use sudo for full logs)."
elif [ "$OS" = "Darwin" ] && have log; then
  log show --last 1h --predicate 'messageType == error' --style compact 2>/dev/null | tail -20
else
  tail -20 /var/log/syslog 2>/dev/null || echo "No readable system log."
fi

section "Pending reboot indicator"
if [ -f /var/run/reboot-required ]; then echo "A reboot is required to finish updates."; else echo "No reboot-required flag found."; fi

echo
echo "Snapshot complete."
