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
import re
import shutil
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


def parse_peak_rss_kib(stderr_text: str) -> int | None:
    """Parse Maximum resident set size (kB) from /usr/bin/time -v output."""
    match = re.search(
        r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text
    )
    return int(match.group(1)) if match else None


def run_with_peak_rss(
    binary: str, args: list[str]
) -> tuple[float, int | None]:
    """Run the binary once under /usr/bin/time -v, returning (wall seconds, peak RSS kib)."""
    time_bin = shutil.which("time")
    if time_bin is None:
        raise RuntimeError("/usr/bin/time is required for peak-RSS measurement")
    start = time.perf_counter()
    result = subprocess.run(
        [time_bin, "-v", binary, *args],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    elapsed = time.perf_counter() - start
    peak_rss = parse_peak_rss_kib(result.stderr)
    return elapsed, peak_rss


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
        peak_rss_kibs: list[int] = []
        for _ in range(args.runs):
            elapsed, peak_rss = run_with_peak_rss(
                binary,
                ["scan", str(root), "--format", "json", "--output", str(output)],
            )
            timings.append(elapsed)
            if peak_rss is not None:
                peak_rss_kibs.append(peak_rss)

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
            "peak_rss_kib": {
                "min": min(peak_rss_kibs),
                "median": statistics.median(peak_rss_kibs),
                "max": max(peak_rss_kibs),
                "all": peak_rss_kibs,
            },
        }
        rendered = json.dumps(result, indent=2)
        if args.output:
            args.output.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
