#!/usr/bin/env python3
"""Create the pqc-guard release manifest that ties archive, SBOM and source identity together."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--workflow", required=True)
    args = parser.parse_args()

    artifact = Path(args.artifact)
    sbom = Path(args.sbom)
    if not artifact.is_file():
        raise SystemExit(f"artifact not found: {artifact}")
    if not sbom.is_file():
        raise SystemExit(f"SBOM not found: {sbom}")
    if len(args.commit) != 40 or any(c not in "0123456789abcdef" for c in args.commit):
        raise SystemExit(f"source commit must be a full 40-character lowercase hex SHA: {args.commit}")

    manifest = {
        "schema": "pqc-guard-release/v1",
        "name": "pqc-guard",
        "version": args.version,
        "target": args.target,
        "source": {
            "repository": args.repository,
            "commit": args.commit,
            "ref": args.ref,
            "workflow": args.workflow,
        },
        "artifacts": [
            {"name": artifact.name, "sha256": sha256_file(artifact)},
            {"name": sbom.name, "sha256": sha256_file(sbom)},
        ],
    }
    output = Path(args.output)
    output.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
