#!/usr/bin/env bash
# Fail when published version metadata disagrees with Cargo.toml or, on a release tag, with the tag.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo_version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)"
if [[ -z "$cargo_version" ]]; then
  echo "ERROR: could not read package version from Cargo.toml" >&2
  exit 1
fi

fail=0
check_equal() {
  local label="$1" expected="$2" actual="$3"
  if [[ "$expected" != "$actual" ]]; then
    echo "ERROR: $label version $actual does not match Cargo.toml $expected" >&2
    fail=1
  else
    echo "ok $label $actual"
  fi
}

lock_version="$(awk '/^name = "pqc-guard"$/{found=1; next} found && /^version = /{gsub(/[",]/, "", $3); print $3; exit}' Cargo.lock)"
check_equal "Cargo.lock" "$cargo_version" "$lock_version"

readme_badge="$(sed -n 's/.*badge\/version-\([0-9][0-9.]*\)-.*/\1/p' README.md | head -1)"
check_equal "README badge" "$cargo_version" "$readme_badge"

readme_action="$(sed -n 's/.*bigwalkdoe\/pqc-guard@[0-9a-f]\{40\} # v\([0-9][0-9.]*\).*/\1/p' README.md | head -1)"
check_equal "README Action pin" "$cargo_version" "$readme_action"

landing="$(sed -n "s/.*What's New in v\([0-9][0-9.]*\).*/\1/p" docs/index.html | head -1)"
check_equal "landing page" "$cargo_version" "$landing"

mcp_version="$(sed -n 's/^    version = "\([0-9][0-9.]*\)",$/\1/p' src/mcp/tools.rs | head -1)"
check_equal "MCP server" "$cargo_version" "$mcp_version"

if [[ "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
  tag="${GITHUB_REF_NAME#v}"
  check_equal "release tag" "$cargo_version" "$tag"
fi

if [[ "$fail" -ne 0 ]]; then
  echo "version metadata is inconsistent; update every published surface together" >&2
  exit 1
fi
echo "version metadata consistent: $cargo_version"
