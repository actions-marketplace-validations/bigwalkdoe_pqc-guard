#!/usr/bin/env python3
"""Verify a pqc-guard release bundle without trusting an adjacent checksum file.

Checks performed:
  1. Every manifest artifact exists and matches its recorded SHA-256.
  2. The SPDX SBOM declares the archive digest as a package checksum.
  3. The SBOM annotation records the same source commit, repository and workflow as the manifest.
  4. Optional expected source identity (repository, commit, ref, workflow, version) matches.

This complements `gh attestation verify`, which proves which workflow produced the bytes. This
script proves the SBOM is bound to those same bytes and source revision.

Usage:
  verify-release.py --manifest pqc-guard-x86_64.release.json --artifacts-dir dist \
      --expect-repository bigwalkdoe/pqc-guard --expect-commit "$GITHUB_SHA" \
      --expect-ref "refs/tags/$GITHUB_REF_NAME" --expect-version "$GITHUB_REF_NAME"
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def fail(message: str) -> None:
    raise SystemExit(f"release verification failed: {message}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_binding(comment: str) -> dict[str, str]:
    prefix = "pqc-guard release binding:"
    if not comment.startswith(prefix):
        return {}
    fields: dict[str, str] = {}
    for part in comment[len(prefix) :].split(";"):
        key, _, value = part.strip().partition("=")
        if key and value:
            fields[key] = value
    return fields


def verify(args: argparse.Namespace) -> dict:
    manifest_path = Path(args.manifest)
    artifacts_dir = Path(args.artifacts_dir)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read manifest {manifest_path}: {error}")

    if manifest.get("schema") != "pqc-guard-release/v1":
        fail(f"unexpected manifest schema {manifest.get('schema')!r}")

    source = manifest.get("source") or {}
    checks = {
        "repository": (args.expect_repository, source.get("repository")),
        "commit": (args.expect_commit, source.get("commit")),
        "ref": (args.expect_ref, source.get("ref")),
        "workflow": (args.expect_workflow, source.get("workflow")),
        "version": (args.expect_version, manifest.get("version")),
    }
    for label, (expected, actual) in checks.items():
        if expected and expected != actual:
            fail(f"expected {label} {expected!r}, manifest says {actual!r}")

    artifacts = manifest.get("artifacts") or []
    by_suffix: dict[str, dict] = {}
    for entry in artifacts:
        name = entry.get("name")
        if not isinstance(name, str) or "/" in name or name in ("", ".", ".."):
            fail(f"unsafe artifact name in manifest: {name!r}")
        path = artifacts_dir / name
        if not path.is_file():
            fail(f"manifest artifact missing: {path}")
        actual = sha256_file(path)
        if actual != entry.get("sha256"):
            fail(f"digest mismatch for {name}: manifest {entry.get('sha256')} != actual {actual}")
        if name.endswith(".tar.gz"):
            by_suffix["archive"] = entry
        elif name.endswith(".spdx.json"):
            by_suffix["sbom"] = entry
    if "archive" not in by_suffix:
        fail("manifest does not list a .tar.gz release archive")
    if "sbom" not in by_suffix:
        fail("manifest does not list a .spdx.json SBOM")

    archive = by_suffix["archive"]
    sbom_path = artifacts_dir / by_suffix["sbom"]["name"]
    try:
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(f"cannot read SBOM {sbom_path}: {error}")

    archive_digest = archive["sha256"]
    bound = []
    for package in sbom.get("packages", []):
        for checksum in package.get("checksums", []):
            if (
                checksum.get("algorithm") == "SHA256"
                and checksum.get("checksumValue") == archive_digest
            ):
                bound.append(package)
    if not bound:
        fail(
            "SBOM has no package checksum matching the archive digest "
            f"{archive_digest}; artifact and SBOM are not bound"
        )

    annotation_fields = {}
    for annotation in sbom.get("annotations", []):
        if annotation.get("annotator") == "Tool: pqc-guard-release":
            fields = parse_binding(str(annotation.get("comment", "")))
            if fields.get("artifact_sha256") == archive_digest:
                annotation_fields = fields
                break
    if not annotation_fields:
        fail("SBOM has no pqc-guard release annotation bound to the archive digest")

    for key in ("source_commit", "source_repository", "signer_workflow"):
        expected = {
            "source_commit": source.get("commit"),
            "source_repository": source.get("repository"),
            "signer_workflow": source.get("workflow"),
        }[key]
        if annotation_fields.get(key) != expected:
            fail(
                f"SBOM annotation {key} {annotation_fields.get(key)!r} does not match "
                f"manifest {expected!r}"
            )
    if annotation_fields.get("target") != manifest.get("target"):
        fail("SBOM annotation target does not match manifest target")

    return {
        "artifact": archive["name"],
        "artifact_sha256": archive_digest,
        "sbom": by_suffix["sbom"]["name"],
        "commit": source.get("commit"),
        "target": manifest.get("target"),
        "version": manifest.get("version"),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--artifacts-dir", required=True)
    parser.add_argument("--expect-repository")
    parser.add_argument("--expect-commit")
    parser.add_argument("--expect-ref")
    parser.add_argument("--expect-workflow")
    parser.add_argument("--expect-version")
    args = parser.parse_args()
    result = verify(args)
    print("release bundle verified: " + json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
