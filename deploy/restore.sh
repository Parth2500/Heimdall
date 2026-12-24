#!/usr/bin/env bash
# Restores a backup and ends every access that it brings back. The guide is docs/backup-restore.md.
# Usage: restore.sh <backup file> <age identity file>
set -Eeuo pipefail

if [ $# -ne 2 ]; then
  echo "Usage: restore.sh <backup file> <age identity file>" >&2
  exit 2
fi
backup=$(realpath -e "$1")
identity=$(realpath -e "$2")
cd "$(dirname "$0")"

sql() { docker compose exec -T postgres psql -U postgres -X -q -At -v ON_ERROR_STOP=1 "$@"; }

# A separate assignment, so that a failure of docker stops the script.
running=$(docker compose ps -q --status running --status restarting heimdall)
if [ -n "$running" ]; then
  echo "The server runs. Stop it first: docker compose stop heimdall" >&2
  exit 1
fi

# age authenticates the file in chunks. Read all of it once, so a damaged file stops here.
echo "Checking the backup file..."
age -d -i "$identity" "$backup" > /dev/null

# The backup goes into a new database. The current one stays as it is until the last step.
echo "Restoring..."
trap 'echo "The restore failed. The database heimdall did not change." >&2' ERR
sql -d postgres -c "SET client_min_messages = warning" -c "DROP DATABASE IF EXISTS heimdall_restore"
sql -d postgres -c 'CREATE DATABASE heimdall_restore OWNER heimdall_owner'
age -d -i "$identity" "$backup" |
  docker compose exec -T postgres pg_restore -U postgres -d heimdall_restore --single-transaction --exit-on-error

echo "Ending all sessions, tokens, and codes..."
sql -d heimdall_restore --single-transaction -f - < postgres/after-restore.sql
sql -d heimdall_restore -c 'ANALYZE'

# The private signing keys in the backup need the master key that encrypted them (D97).
key_ids=$(sql -d heimdall_restore -c "SELECT DISTINCT split_part(private_key_ref, ':', 2) FROM signing_keys
  WHERE status IN ('pending', 'active') AND private_key_ref LIKE 'aesgcm:%'")
for id in $key_ids; do
  found=
  for key in secrets/*.key; do
    [ -e "$key" ] || continue
    [ "$(base64 -d < "$key" | sha256sum | cut -c1-16)" = "${id,,}" ] && found=1
  done
  if [ -z "$found" ]; then
    echo "WARNING: no file in secrets/ is the master key $id. Put the old master key back before you start the server." >&2
  fi
done

# Both names change in one transaction, or neither does. An open connection to heimdall makes this fail.
old=heimdall_before_$(date -u +%Y%m%dt%H%M%Sz)
sql -d postgres --single-transaction \
  -c "ALTER DATABASE heimdall RENAME TO $old" \
  -c 'ALTER DATABASE heimdall_restore RENAME TO heimdall'

echo "Restored. The database from before is now $old."
echo "Do not start the server yet. Repeat the security changes made after the backup: docs/backup-restore.md, \"Restore\", step 5."
