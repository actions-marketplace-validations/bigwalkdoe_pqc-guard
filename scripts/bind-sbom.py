#!/usr/bin/env python3
"""Bind an SPDX JSON SBOM to the exact release archive it describes.

The build already attests the archive with GitHub artifact attestations. This script makes the
binding explicit inside the SBOM itself: the archive's SHA-256 becomes a declared package
checksum, and a document annotation records the source repository, commit, workflow and target.

Usage:
  bind-sbom.py --artifact dist/pqc-guard-x86_64.tar.gz \
               --sbom dist/pqc-guard-x86_64.spdx.json \
               --output dist/pqc-guard-x86_64.spdx.json \
               --version 0.6.0 --target x86_64-unknown-linux-gnu \
               --commit "$GITHUB_SHA" --repository bigwalkdoe/pqc-guard \
               --workflow bigwalkdoe/pqc-guard/.github/workflows/release.yml
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ARCHIVE_SPDX_ID = "SPDXRef-Package-pqc-guard-release-archive"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def bind(args: argparse.Namespace) -> dict:
    artifact = Path(args.artifact)
    sbom_path = Path(args.sbom)
    output = Path(args.output)

    if not artifact.is_file():
        raise SystemExit(f"artifact not found: {artifact}")
    if not sbom_path.is_file():
        raise SystemExit(f"SBOM not found: {sbom_path}")

    artifact_digest = sha256_file(artifact)
    document = json.loads(sbom_path.read_text(encoding="utf-8"))
    if document.get("spdxVersion") is None:
        raise SystemExit("input is not an SPDX JSON document (missing spdxVersion)")
    if not isinstance(document.get("packages"), list):
        raise SystemExit("input SPDX document has no packages array")

    annotation = {
        "annotationDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "annotationType": "OTHER",
        "annotator": "Tool: pqc-guard-release",
        "comment": (
            "pqc-guard release binding: "
            f"artifact={artifact.name}; artifact_sha256={artifact_digest}; "
            f"version={args.version}; target={args.target}; "
            f"source_repository={args.repository}; source_commit={args.commit}; "
            f"signer_workflow={args.workflow}"
        ),
    }
    annotations = document.setdefault("annotations", [])
    annotations[:] = [
        item
        for item in annotations
        if not (
            item.get("annotator") == annotation["annotator"]
            and str(item.get("comment", "")).startswith("pqc-guard release binding:")
        )
    ]
    annotations.append(annotation)

    archive_package = {
        "SPDXID": ARCHIVE_SPDX_ID,
        "name": artifact.name,
        "versionInfo": args.version,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "checksums": [{"algorithm": "SHA256", "checksumValue": artifact_digest}],
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "comment": (
            "Release archive covered by pqc-guard release binding; "
            f"source_commit={args.commit}; target={args.target}"
        ),
    }
    packages = [p for p in document["packages"] if p.get("SPDXID") != ARCHIVE_SPDX_ID]
    packages.append(archive_package)
    document["packages"] = packages

    describes = document.setdefault("documentDescribes", [])
    if ARCHIVE_SPDX_ID not in describes:
        describes.append(ARCHIVE_SPDX_ID)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return {
        "artifact": artifact.name,
        "artifact_sha256": artifact_digest,
        "sbom": output.name,
        "sbom_sha256": sha256_file(output),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--artifact", required=True)
    parser.add_argument("--sbom", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--workflow", required=True)
    args = parser.parse_args()
    result = bind(args)
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
