#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected="$project_dir/tests/corpus/expected-windows-11-mutants.json"

python3 - "$binary" "$image" "$expected" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True
    ).stdout)

actual = call(["windows-mutants", image, "--max-results", "1000", "--json"])
assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert actual["status"] == "found" and not actual["truncated"], actual
assert len(reference["rows"]) == reference["rows_total"] == 723
expected = {row["offset"]: row["name"] for row in reference["rows"]}
rows = {row["kernel_virtual_address"] & ((1 << 48) - 1): row for row in actual["mutants"]}
assert len(rows) == 709
assert set(rows) <= set(expected), (set(rows) - set(expected))
assert len(set(expected) - set(rows)) == 14
name_matches = sum(rows[offset].get("name") == expected[offset] for offset in rows)
assert name_matches == 709, name_matches

limited = call(["windows-mutants", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert 0 < len(limited["mutants"]) <= 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_mutants")
assert summary["status"] == "found" and summary["count"] == 709
assert summary["partial_count"] == 699 and not summary["truncated"], summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_mutants", "arguments": {"path": image, "max_results": 1000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n",
    text=True, capture_output=True, check=True,
).stdout)
mcp = response["result"]["structuredContent"]
assert mcp["status"] == "found" and len(mcp["mutants"]) == 709

print("Windows 11 PDB mutantscan smoke passed: all 709 recovered offsets and names match the Volatility reference; 14 reference offsets remain unrecovered; limits, general analysis, and Codex MCP pass")
PY
