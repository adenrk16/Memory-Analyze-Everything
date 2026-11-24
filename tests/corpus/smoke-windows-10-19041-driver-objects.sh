#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected="$project_dir/tests/corpus/expected-windows-10-19041-driver-objects.json"

python3 - "$binary" "$image" "$expected" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))
expected = {row[0]: row[1:] for row in reference["rows"]}

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True
    ).stdout)

def compare(actual):
    assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert actual["status"] == "found" and not actual["truncated"], actual
    assert len(actual["drivers"]) == reference["rows_with_readable_object_names"] == 141
    rows = {row["object_name"]: row for row in actual["drivers"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys() - rows.keys())
    for name, row in rows.items():
        start, size, service_key, driver_name = expected[name]
        observed = [
            row["driver_start"] & ((1 << 48) - 1),
            row["driver_size"],
            row["service_key_name"],
            row["driver_name"].split("\\")[-1],
        ]
        assert observed == [start, size, service_key, driver_name], (name, observed, expected[name])
    return actual

actual = compare(call(["windows-driver-objects", image, "--max-results", "1000", "--json"]))
limited = call(["windows-driver-objects", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["drivers"]) == 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_driver_objects")
assert summary["status"] == "found" and summary["count"] == 141 and not summary["truncated"], summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_driver_objects", "arguments": {"path": image, "max_results": 1000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n",
    text=True, capture_output=True, check=True,
).stdout)
mcp = compare(response["result"]["structuredContent"])
assert len(mcp["drivers"]) == 141

print("Windows 10 build 19041 PDB driver-object smoke passed: all 141 readable Volatility 3 objects match by name, start, size, and service key; one malformed reference name is excluded; limits, general analysis, and Codex MCP are checked")
PY
