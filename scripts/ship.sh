#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
msg="${1:-chore: update}"
cargo fmt
cargo fmt --check
cargo build --features dashboard
cargo test --features dashboard
git add -A
git commit -m "$msg"
git push origin main
