#!/usr/bin/env python3
"""Negative and positive tests for the release bundle trust chain.

Run with `python3 -m unittest scripts/test_release_verification.py` from the repository root.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIND = ROOT / "scripts" / "bind-sbom.py"
MANIFEST = ROOT / "scripts" / "create-release-manifest.py"
VERIFY = ROOT / "scripts" / "verify-release.py"

COMMIT = "0123456789abcdef0123456789abcdef01234567"
REPOSITORY = "bigwalkdoe/pqc-guard"
WORKFLOW = f"{REPOSITORY}/.github/workflows/release.yml"
VERSION = "0.6.0"
TARGET = "x86_64-unknown-linux-gnu"


class ReleaseVerificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="pqc-guard-release-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.archive = self.tmp / f"pqc-guard-{TARGET}.tar.gz"
        self.archive.write_bytes(b"release bytes")
        self.sbom = self.tmp / f"pqc-guard-{TARGET}.spdx.json"
        self.sbom.write_text(
            json.dumps(
                {
                    "spdxVersion": "SPDX-2.3",
                    "SPDXID": "SPDXRef-DOCUMENT",
                    "name": "pqc-guard",
                    "packages": [],
                    "documentDescribes": [],
                }
            )
            + "\n",
            encoding="utf-8",
        )
        self.manifest = self.tmp / f"pqc-guard-{TARGET}.release.json"
        self.bind()

    def invoke(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(args, text=True, capture_output=True, check=False)

    def bind(self) -> None:
        result = self.invoke(
            sys.executable,
            str(BIND),
            "--artifact",
            str(self.archive),
            "--sbom",
            str(self.sbom),
            "--output",
            str(self.sbom),
            "--version",
            VERSION,
            "--target",
            TARGET,
            "--commit",
            COMMIT,
            "--repository",
            REPOSITORY,
            "--workflow",
            WORKFLOW,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.invoke(
            sys.executable,
            str(MANIFEST),
            "--artifact",
            str(self.archive),
            "--sbom",
            str(self.sbom),
            "--output",
            str(self.manifest),
            "--version",
            VERSION,
            "--target",
            TARGET,
            "--commit",
            COMMIT,
            "--repository",
            REPOSITORY,
            "--ref",
            "refs/tags/v0.6.0",
            "--workflow",
            WORKFLOW,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def verify(self, *extra: str) -> subprocess.CompletedProcess:
        return self.invoke(
            sys.executable,
            str(VERIFY),
            "--manifest",
            str(self.manifest),
            "--artifacts-dir",
            str(self.tmp),
            *extra,
        )

    def test_valid_bundle_passes_with_expected_identity(self) -> None:
        result = self.verify(
            "--expect-repository",
            REPOSITORY,
            "--expect-commit",
            COMMIT,
            "--expect-ref",
            "refs/tags/v0.6.0",
            "--expect-workflow",
            WORKFLOW,
            "--expect-version",
            VERSION,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("release bundle verified", result.stdout)

    def test_modified_artifact_fails_even_if_archive_is_rewritten(self) -> None:
        self.archive.write_bytes(b"tampered release bytes")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("digest mismatch", result.stderr)

    def test_modified_artifact_fails_when_adjacent_sbom_is_rewritten(self) -> None:
        self.archive.write_bytes(b"tampered release bytes")
        # Recompute only the SBOM checksum: the archive digest binding must still fail.
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        for entry in manifest["artifacts"]:
            if entry["name"].endswith(".spdx.json"):
                import hashlib

                entry["sha256"] = hashlib.sha256(self.sbom.read_bytes()).hexdigest()
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)

    def test_wrong_source_commit_is_rejected(self) -> None:
        result = self.verify("--expect-commit", "f" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected commit", result.stderr)

    def test_wrong_publisher_workflow_is_rejected(self) -> None:
        result = self.verify("--expect-workflow", "attacker/pqc-guard/.github/workflows/release.yml")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected workflow", result.stderr)

    def test_sbom_not_bound_to_archive_is_rejected(self) -> None:
        document = json.loads(self.sbom.read_text(encoding="utf-8"))
        document["packages"] = []
        document["annotations"] = []
        self.sbom.write_text(json.dumps(document), encoding="utf-8")
        manifest = json.loads(self.manifest.read_text(encoding="utf-8"))
        import hashlib

        for entry in manifest["artifacts"]:
            if entry["name"].endswith(".spdx.json"):
                entry["sha256"] = hashlib.sha256(self.sbom.read_bytes()).hexdigest()
        self.manifest.write_text(json.dumps(manifest), encoding="utf-8")
        result = self.verify()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("not bound", result.stderr)


if __name__ == "__main__":
    unittest.main()
