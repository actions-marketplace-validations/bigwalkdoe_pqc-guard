#!/usr/bin/env bash
# Verify vendored schemas still match the immutable upstream revisions documented in
# .github/schemas/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."
check() {
  local file="$1" expected="$2"
  local actual
  actual="$(sha256sum "$file" | awk '{print $1}')"
  if [[ "$actual" != "$expected" ]]; then
    echo "ERROR: $file digest $actual does not match $expected" >&2
    exit 1
  fi
  echo "ok $file $actual"
}
check .github/schemas/cyclonedx-1.6.schema.json 18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d
check .github/schemas/sarif-2.1.0.schema.json c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e
