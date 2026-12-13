#!/usr/bin/env python3
"""Parse exporter output with third-party libraries, independent of our serializer.

CI runs this after schema validation so a self-consistent but mis-shaped document is still
caught by the libraries consumers actually use. Exits non-zero on any parse failure.
"""
import json
import sys

import cyclonedx.schema
import cyclonedx.validation.json
from sarif.loader import load_sarif_file


def parse_sarif(path: str) -> None:
    with open(path, encoding="utf-8") as handle:
        raw = json.load(handle)
    assert raw["version"] == "2.1.0", raw["version"]
    sarif_file = load_sarif_file(path)
    assert sarif_file.runs, "SARIF has no runs"
    run = sarif_file.runs[0]
    assert run.get_tool_name() == "pqc-guard", run.get_tool_name()
    results = run.get_results()
    assert results, "SARIF has no results"
    assert all(result.get("ruleId") for result in results), "result without ruleId"
    print(f"sarif: {len(results)} result(s) parsed by sarif-tools")


def parse_cbom(path: str) -> None:
    from cyclonedx.schema import SchemaVersion

    with open(path, encoding="utf-8") as handle:
        raw = handle.read()
    validator = cyclonedx.validation.json.JsonStrictValidator(SchemaVersion.V1_6)
    error = validator.validate_str(raw)
    if error is not None:
        raise SystemExit(f"cyclonedx-python-lib rejected CBOM: {error}")
    parsed = json.loads(raw)
    assert parsed["bomFormat"] == "CycloneDX"
    assert parsed["specVersion"] == "1.6"
    print(f"cbom: {len(parsed.get('components', []))} component(s) parsed by cyclonedx-python-lib")


if __name__ == "__main__":
    parse_sarif(sys.argv[1])
    parse_cbom(sys.argv[2])
