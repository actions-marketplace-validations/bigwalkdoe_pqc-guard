#!/usr/bin/env bash
set -euo pipefail

# Build an air-gapped / VPC deployment bundle for pqc-guard.
# Produces: dist/airgap/pqc-guard-airgap-<version>.tar.gz + manifest.json + .sig

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

VERSION="${PQC_VERSION:-$(grep '^version' Cargo.toml | head -1 | sed 's/.*= *"\(.*\)"/\1/')}"
OUT="$ROOT/dist/airgap"
STAGE="$OUT/stage"
rm -rf "$OUT"; mkdir -p "$OUT" "$STAGE"

cargo build --release --features dashboard
cp target/release/pqc-guard-dashboard "$STAGE/"
cp Dockerfile "$STAGE/"
cp fly.toml "$STAGE/" 2>/dev/null || true
cp README.md "$STAGE/" 2>/dev/null || true

ARCHIVE="$OUT/pqc-guard-airgap-${VERSION}.tar.gz"
tar -czf "$ARCHIVE" -C "$STAGE" .

SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
cat > "$OUT/manifest.json" <<EOF
{
  "schema": "pqc-guard-airgap/v1",
  "version": "$VERSION",
  "archive": "$(basename "$ARCHIVE")",
  "sha256": "$SHA"
}
EOF

SIGNING_KEY="${AIRGAP_SIGNING_KEY:-dev-airgap-signing-key}"
SIG=$(openssl dgst -sha256 -hmac "$SIGNING_KEY" "$OUT/manifest.json" | awk '{print $NF}')
echo "$SIG" > "$OUT/manifest.sig"

echo "Built $ARCHIVE"
echo "sha256: $SHA"
echo "signature: $SIG"