#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected="$project_dir/tests/corpus/expected-windows-11-services.json"

python3 - "$binary" "$image" "$expected" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))
expected = {(row["name"], row["order"]): row for row in reference["rows"]}

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True
    ).stdout)

def compare(actual):
    assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert actual["status"] == "found" and not actual["truncated"], actual
    assert len(actual["services"]) == 688
    rows = {(row["service_name"], row["order"]): row for row in actual["services"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys()-rows.keys())
    address_matches = 0
    named_binary_matches = 0
    for key, row in rows.items():
        ref = expected[key]
        actual_types = {value.strip() for value in row["service_type_name"].split(",")}
        assert row["display_name"] == ref["display"], key
        assert row["process_id"] == ref["pid"], key
        assert row["start_type_name"] == ref["start"], key
        assert row["state_name"] == ref["state"], key
        assert actual_types == set(ref["types"]), (key, actual_types, ref["types"])
        if row["virtual_address"] in ref["offsets"]:
            address_matches += 1
        if row["binary_path"]:
            if ref["binary_paths"]:
                assert row["binary_path"] in ref["binary_paths"], (key, row["binary_path"], ref["binary_paths"])
                named_binary_matches += 1
    assert address_matches == 98, address_matches
    assert named_binary_matches == 90, named_binary_matches
    assert actual["service_process_id"] == 784
    assert actual["active_control_set"] == "ControlSet001"
    assert actual["registry_service_status"] == "incomplete"
    assert len(actual["registry_services"]) == 735
    assert any("traversal status=incomplete" in item for item in actual["registry_service_checks"])
    return actual

actual = compare(call(["windows-services", image, "--max-results", "5000", "--json"]))
limited = call(["windows-services", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert 0 < len(limited["services"]) <= 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_services")
assert summary["status"] == "found" and summary["count"] == 688 and not summary["truncated"], summary
assert summary["partial_count"] == 103, summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_services", "arguments": {"path": image, "max_results": 5000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n",
    text=True, capture_output=True, check=True,
).stdout)
mcp = compare(response["result"]["structuredContent"])
assert len(mcp["services"]) == 688

print("Windows 11 PDB svcscan smoke passed: all 688 service/order pairs match Volatility semantics; 98 addresses and 90 binary paths match; registry incompleteness, limits, general analysis, and Codex MCP are checked")
PY
