#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_path="$project_dir/tests/corpus/expected-windows-10-19041-kernel-modules.json"

python3 - "$binary" "$image" "$expected_path" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))
expected = {row["base"]: row for row in reference["rows"]}

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True
    ).stdout)

def compare(actual):
    assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert actual["status"] == "found" and actual["list_status"] == "complete"
    assert not actual["truncated"] and len(actual["modules"]) == 176, actual
    rows = {row["dll_base"] & ((1 << 48) - 1): row for row in actual["modules"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected))
    for base, row in rows.items():
        ref = expected[base]
        assert (row["list_entry_virtual_address"] & ((1 << 48) - 1)) == ref["offset"], ref
        assert row["base_name"] == ref["name"], ref
        assert row["full_name"] == ref["path"], ref
        assert row["size_of_image"] == ref["size"], ref
        assert row["active_list_member"] is True, ref
    return actual

actual = compare(call(["windows-kernel-modules", image, "--max-results", "1000", "--json"]))
limited = call(["windows-kernel-modules", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert 0 < len(limited["modules"]) <= 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_kernel_modules")
assert summary["status"] == "found" and summary["count"] == 176, summary
assert summary["partial_count"] == 19 and not summary["truncated"], summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_kernel_modules", "arguments": {"path": image, "max_results": 1000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n",
    text=True, capture_output=True, check=True,
).stdout)
mcp = compare(response["result"]["structuredContent"])
assert len(mcp["modules"]) == 176

print("Windows 10 build 19041 PDB kernel-module smoke passed: all 176 linked modules match Volatility 3 by list offset, base, size, and names; limits, general analysis, and Codex MCP are checked")
PY
