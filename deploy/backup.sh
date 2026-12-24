#!/usr/bin/env bash
# Writes one encrypted backup of the database. The guide is docs/backup-restore.md.
# Usage: backup.sh [folder]   (default: deploy/backups)
set -euo pipefail
umask 077

if [ $# -gt 1 ]; then
  echo "Usage: backup.sh [folder]" >&2
  exit 2
fi
mkdir -p "${1:-$(dirname "$0")/backups}"
folder=$(cd "${1:-$(dirname "$0")/backups}" && pwd)
cd "$(dirname "$0")"

# Public keys only. The private key must not be on this server (D103).
recipients=secrets/backup-recipients.txt
if [ ! -s "$recipients" ]; then
  echo "$recipients is missing. Create it first: docs/backup-restore.md, \"Set up\"." >&2
  exit 1
fi

file=$folder/heimdall-$(date -u +%Y%m%dT%H%M%SZ).dump.age
trap 'rm -f "$file.partial"' EXIT

# The plain dump never touches the disk. A failure of pg_dump or age stops the script, and no .age file appears.
docker compose exec -T postgres pg_dump -U postgres -Fc heimdall | age -R "$recipients" -o "$file.partial"
mv "$file.partial" "$file"

echo "$file"
