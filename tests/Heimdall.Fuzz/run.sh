#!/usr/bin/env bash
# Fuzzes one parser with libFuzzer (docs/development.md, Fuzzing).
# Usage: tests/Heimdall.Fuzz/run.sh <target> [seconds]
# A finding is written to .local/fuzz/<target>/findings and printed as base64, and the script fails.
set -euo pipefail

target="${1:?usage: run.sh <jwt|dpop-proof|client-assertion|oauth-form|public-jwk> [seconds]}"
seconds="${2:-60}"

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$root/.local/fuzz"
driver="$work/libfuzzer-dotnet"
bin="$work/$target/bin"

if [[ ! -d "$here/corpus/$target" ]]; then
  echo "Unknown target: $target" >&2
  exit 2
fi

mkdir -p "$work/$target/corpus" "$work/$target/findings"

# The driver connects libFuzzer to the .NET process. The commit and the hash pin its source, tag v2025.05.02.0904.
if [[ ! -x "$driver" ]]; then
  commit=bd39d4e88d715ab460a929943645be2a186cde52
  sha256=90f019e2e9ad3a0b93c7ecc2c5afb2fbfc8b5aab6aac51c7e0d349ec79354f36
  curl -sSfL --retry 3 -o "$work/libfuzzer-dotnet.cc" \
    "https://raw.githubusercontent.com/Metalnem/libfuzzer-dotnet/$commit/libfuzzer-dotnet.cc"
  echo "$sha256  $work/libfuzzer-dotnet.cc" | sha256sum --check --quiet
  "${CXX:-clang++}" -O2 -fsanitize=fuzzer "$work/libfuzzer-dotnet.cc" -o "$driver"
fi

# SharpFuzz changes the assemblies in place, so each run starts from a clean copy. Never deploy this folder.
rm -rf "$bin"
cd "$root"
dotnet tool restore
dotnet publish "$here/Heimdall.Fuzz.csproj" --configuration Release --output "$bin"
for assembly in Domain Application Infrastructure Api; do
  dotnet sharpfuzz "$bin/Heimdall.$assembly.dll"
done

# The first folder gets the new inputs. The committed corpus is only read.
# -max_len: the reader refuses a body over 16 KiB, and one token part is at most 8 KiB.
status=0
"$driver" --target_path="$bin/Heimdall.Fuzz" --target_arg="$target" \
  -dict="$here/parsers.dict" \
  -artifact_prefix="$work/$target/findings/" \
  -max_total_time="$seconds" -timeout=5 -max_len=17000 -print_final_stats=1 \
  "$work/$target/corpus" "$here/corpus/$target" || status=$?

if [[ $status -ne 0 ]]; then
  for finding in "$work/$target/findings"/*; do
    [[ -f "$finding" ]] || continue
    echo "Finding: $finding"
    base64 --wrap=0 "$finding"
    echo
  done
fi
exit "$status"
