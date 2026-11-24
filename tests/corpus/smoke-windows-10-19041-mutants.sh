#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_path="$project_dir/tests/corpus/expected-windows-10-19041-mutants.json"

python3 - "$binary" "$image" "$expected_path" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))
expected = {row["offset"]: row["name"] for row in reference["rows"]}

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True
    ).stdout)

def compare(actual):
    assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert actual["status"] == "found" and not actual["truncated"], actual
    assert len(actual["mutants"]) == 740, len(actual["mutants"])
    rows = {
        row["kernel_virtual_address"] & ((1 << 48) - 1): row
        for row in actual["mutants"] if row["kernel_virtual_address"] is not None
    }
    assert len(rows) == 740
    assert rows.keys() <= expected.keys(), rows.keys() - expected.keys()
    missing = expected.keys() - rows.keys()
    assert len(missing) == 2, (len(missing), missing)
    for address, row in rows.items():
        assert row["name"] == expected[address], (hex(address), row["name"], expected[address])
    type_check = next(item for item in actual["completed_checks"] if "object type validation" in item)
    assert "available=true" in type_check and "verified=740" in type_check, type_check
    return actual

actual = compare(call(["windows-mutants", image, "--max-results", "10000", "--json"]))
limited = call(["windows-mutants", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert 0 < len(limited["mutants"]) <= 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_mutants")
assert summary["status"] == "found" and summary["count"] == 740, summary
assert summary["partial_count"] == 729 and not summary["truncated"], summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_mutants", "arguments": {"path": image, "max_results": 10000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n",
    text=True, capture_output=True, check=True,
).stdout)
mcp = compare(response["result"]["structuredContent"])
assert len(mcp["mutants"]) == 740

print("Windows 10 build 19041 PDB mutantscan smoke passed: all 740 recovered addresses and names match Volatility 3; two reference offsets remain unmatched; limits, general analysis, and Codex MCP are checked")
PY
