#!/usr/bin/env bash
set -euo pipefail

# Live TLS probe matrix for pqc-guard scan-tls.
# Usage: ./scripts/run-tls-matrix.sh [endpoint ...]
# Default endpoints cover TLS1.2/TLS1.3/hybrid-indeterminate cases observed on 2026-12-16.

ENDPOINTS=("$@")
if [ ${#ENDPOINTS[@]} -eq 0 ]; then
  ENDPOINTS=(
    google.com:443
    cloudflare.com:443
    github.com:443
    tls-v1-2.badssl.com:1012
    tls13.badssl.com:443
  )
fi

echo "# pqc-guard TLS live matrix"
echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "openssl: $(openssl version 2>&1 | head -1)"
echo

for ep in "${ENDPOINTS[@]}"; do
  echo "=== $ep ==="
  cargo run --quiet --bin pqc-guard -- scan-tls "$ep" --format json || echo "{\"endpoint\":\"$ep\",\"error\":true}"
  for ver in 1.2 1.3; do
    echo "=== $ep (tls $ver) ==="
    cargo run --quiet --bin pqc-guard -- scan-tls "$ep" --format json --tls-version "$ver" || echo "{\"endpoint\":\"$ep\",\"tls_version\":\"$ver\",\"error\":true}"
  done
  echo
done
