#!/usr/bin/env python3
"""Verify an air-gapped pqc-guard bundle: archive checksum + signed manifest."""
from __future__ import annotations
import argparse, hashlib, hmac, json, subprocess, sys
from pathlib import Path

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1024 * 1024), b""):
            h.update(c)
    return h.hexdigest()

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="dist/airgap")
    ap.add_argument("--key", default="dev-airgap-signing-key")
    args = ap.parse_args()
    d = Path(args.dir)
    manifest = json.loads((d / "manifest.json").read_text())
    archive = d / manifest["archive"]
    assert archive.exists(), f"missing archive {archive}"
    actual = sha256_file(archive)
    assert actual == manifest["sha256"], f"checksum mismatch: {actual} != {manifest['sha256']}"
    sig = (d / "manifest.sig").read_text().strip()
    expected = hmac.new(args.key.encode(), (d / "manifest.json").read_bytes(), hashlib.sha256).hexdigest()
    assert hmac.compare_digest(sig, expected), "signature mismatch"
    print("airgap bundle verified: checksum + signature OK")
    return 0

if __name__ == "__main__":
    sys.exit(main())