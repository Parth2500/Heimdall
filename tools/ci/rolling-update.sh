#!/usr/bin/env bash
# During a rolling update, the old servers run against the new schema (docs/operations.md, Migrations). This runs the
# integration tests of a base commit with the new migrations of the working tree added to them. The base code and its
# model snapshot stay, so only the schema is new. Usage: tools/ci/rolling-update.sh <base commit>
set -euo pipefail

base=${1:?usage: rolling-update.sh <base commit>}
cd "$(git rev-parse --show-toplevel)"
migrations=src/Heimdall.Infrastructure/Persistence/Migrations
old=$(mktemp -d)
trap 'rm -rf "$old"' EXIT
git archive "$base" | tar -x -C "$old"

added=0
for file in "$migrations"/*.cs; do
  if [[ ! -e "$old/$file" ]]; then
    cp "$file" "$old/$file"
    echo "new in this change: $file"
    added=1
  fi
done

if [[ $added == 0 ]]; then
  echo "No new migration. Nothing to check."
  exit 0
fi

# CI=true makes a run without Docker fail instead of skip.
cd "$old" && CI=true dotnet test tests/Heimdall.IntegrationTests
