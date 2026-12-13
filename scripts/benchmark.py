#!/usr/bin/env python3
"""Reproducible pqc-guard scan benchmark.

Generates a deterministic source tree under a temporary directory, runs the pqc-guard binary
several times, and prints hardware, corpus, scanner version and timing results. No network
access is required. The generated corpus contains 1,000 files of 50 lines each by default.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

TEMPLATE = """package main

import (
\t"crypto/rsa"
)

func f%d() {{
\trsa.GenerateKey(nil, 2048)
\t// sha1 placeholder
}}
"""


def generate(root: Path, files: int) -> tuple[int, int]:
    total_lines = 0
    for index in range(files):
        path = root / f"file{index:05d}.go"
        path.write_text(TEMPLATE % index, encoding="utf-8")
        total_lines += TEMPLATE.count("\n") + 1
    return files, total_lines


def scanner_version(binary: str) -> str:
    return subprocess.check_output([binary, "--version"], text=True).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="./target/release/pqc-guard")
    parser.add_argument("--files", type=int, default=1000)
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    binary = args.binary
    with tempfile.TemporaryDirectory(prefix="pqc-guard-bench-") as temp_dir:
        root = Path(temp_dir) / "corpus"
        root.mkdir()
        file_count, line_count = generate(root, args.files)
        output = Path(tempfile.gettempdir()) / "pqc-guard-bench.json"

        timings: list[float] = []
        for _ in range(args.runs):
            start = time.perf_counter()
            subprocess.run(
                [binary, "scan", str(root), "--format", "json", "--output", str(output)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            timings.append(time.perf_counter() - start)

        result = {
            "binary": binary,
            "scanner_version": scanner_version(binary),
            "hardware": {
                "os": platform.platform(),
                "machine": platform.machine(),
                "cpu": platform.processor() or "unknown",
                "logical_cpus": os.cpu_count(),
            },
            "corpus": {
                "files": file_count,
                "lines_per_file": TEMPLATE.count("\n") + 1,
                "total_lines": line_count,
                "generated": "deterministic Go files, one RSA keygen per file",
            },
            "runs": args.runs,
            "seconds": {
                "min": min(timings),
                "median": statistics.median(timings),
                "max": max(timings),
                "all": timings,
            },
        }
        rendered = json.dumps(result, indent=2)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
