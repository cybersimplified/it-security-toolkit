#!/usr/bin/env bash
# verify-backup-integrity.sh - verify backup files against a SHA-256 manifest (read-only).
#
# Never modifies, moves or deletes backups. Works on Linux (sha256sum) and macOS (shasum).
#
# Usage:
#   Create a manifest of every regular file under a backup directory
#   (writes only to stdout; redirect it to a file stored outside the backup directory):
#     ./verify-backup-integrity.sh --create /backups > /secure/manifests/backups-2026-12-21.sha256
#
#   Verify backups against a manifest:
#     ./verify-backup-integrity.sh /backups /secure/manifests/backups-2026-12-21.sha256
#
#   Also list files present in the directory but missing from the manifest:
#     ./verify-backup-integrity.sh --list-untracked /backups manifest.sha256
#
# Manifest format: the standard sha256sum format, one line per file: <hash>  <relative path>
#
# Exit codes: 0 = all listed files present and matching,
#             1 = at least one mismatch, missing file or unsafe manifest path,
#             2 = usage error.

set -u
usage() { sed -n '2,22p' "$0" | sed 's/^# \{0,1\}//'; }

if command -v sha256sum >/dev/null 2>&1; then
  hash_file() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
  hash_file() { shasum -a 256 "$1" | awk '{print $1}'; }
else
  echo "Need sha256sum or shasum." >&2; exit 2
fi

MODE=verify
LIST_UNTRACKED=0
POS=()
for a in "$@"; do
  case "$a" in
    --create) MODE=create ;;
    --list-untracked) LIST_UNTRACKED=1 ;;
    -h|--help) usage; exit 0 ;;
    --*) echo "Unknown option: $a" >&2; exit 2 ;;
    *) POS+=("$a") ;;
  esac
done
set -- "${POS[@]}"

ARGS=$#
if [ "$MODE" = "create" ]; then
  [ "$LIST_UNTRACKED" -eq 0 ] || { echo "--list-untracked cannot be combined with --create." >&2; exit 2; }
  [ "$ARGS" -eq 1 ] || { usage; exit 2; }
  DIR="$1"
  [ -d "$DIR" ] || { echo "Not a directory: $DIR" >&2; exit 2; }
  cd "$DIR" || exit 2
  find . -type f -print0 | sort -z | while IFS= read -r -d '' f; do
    printf '%s  %s\n' "$(hash_file "$f")" "$f"
  done
  exit 0
fi

if [ "$LIST_UNTRACKED" -eq 1 ]; then
  [ "$ARGS" -eq 2 ] || { usage; exit 2; }
else
  [ "$ARGS" -eq 2 ] || { usage; exit 2; }
fi
DIR="$1"; MANIFEST="$2"
[ -d "$DIR" ] || { echo "Not a directory: $DIR" >&2; exit 2; }
[ -f "$MANIFEST" ] || { echo "Manifest not found: $MANIFEST" >&2; exit 2; }
MANIFEST=$(cd "$(dirname "$MANIFEST")" && pwd)/$(basename "$MANIFEST")

echo "Verifying $DIR against $MANIFEST - $(date '+%Y-%m-%d %H:%M:%S %Z')" >&2
TOTAL=0; OK=0; BAD=0; MISSING=0
LISTED=$(mktemp)
trap 'rm -f "$LISTED"' EXIT

while IFS= read -r line || [ -n "$line" ]; do
  [ -n "$line" ] || continue
  case "$line" in \#*) continue ;; esac
  HASH=$(printf '%s' "$line" | awk '{print $1}')
  FILE=$(printf '%s' "$line" | sed -E 's/^[0-9a-fA-F]+ [ *]//')
  case "$FILE" in
    /*|../*|*/../*|*/..) echo "UNSAFE    manifest path rejected: $FILE"; BAD=$((BAD+1)); continue ;;
  esac
  printf '%s\n' "$FILE" | sed 's#^\./##' >> "$LISTED"
  TOTAL=$((TOTAL+1))
  if [ ! -f "$DIR/$FILE" ]; then
    echo "MISSING   $FILE"; MISSING=$((MISSING+1)); continue
  fi
  ACTUAL=$(cd "$DIR" && hash_file "$FILE")
  if [ "$ACTUAL" = "$HASH" ]; then
    OK=$((OK+1))
  else
    echo "MISMATCH  $FILE"; BAD=$((BAD+1))
  fi
done < "$MANIFEST"

if [ "$LIST_UNTRACKED" -eq 1 ]; then
  PRESENT=$(mktemp)
  ( cd "$DIR" && find . -type f -print | sed 's#^\./##' | sort ) > "$PRESENT"
  sort -u "$LISTED" > "$LISTED.sorted"
  comm -23 "$PRESENT" "$LISTED.sorted" | sed 's/^/UNTRACKED /'
  rm -f "$PRESENT" "$LISTED.sorted"
fi

echo "Checked: $TOTAL  OK: $OK  Mismatched/unsafe: $BAD  Missing: $MISSING"
if [ "$BAD" -gt 0 ] || [ "$MISSING" -gt 0 ]; then exit 1; fi
exit 0
