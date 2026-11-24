#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected="$project_dir/tests/corpus/expected-windows-10-19041-services.json"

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
    assert len(actual["services"]) == reference["unique_service_order_pairs"]
    rows = {(row["service_name"], row["order"]): row for row in actual["services"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys() - rows.keys())
    address_matches = 0
    binary_matches = 0
    for key, row in rows.items():
        ref = expected[key]
        assert row["display_name"] == ref["display"], key
        assert row["process_id"] in ref["pid"], (key, row["process_id"], ref["pid"])
        assert row["start_type_name"] in ref["start"], key
        assert row["state_name"] in ref["state"], key
        actual_types = {value.strip() for value in row["service_type_name"].split(",")}
        assert actual_types == set(ref["types"]), (key, actual_types, ref["types"])
        if row["virtual_address"] in ref["offsets"]:
            address_matches += 1
        if row["binary_path"] and row["binary_path"] in ref["binary_paths"]:
            binary_matches += 1
    assert address_matches == 101, address_matches
    assert binary_matches == 186, binary_matches
    assert actual["service_process_id"] == 684
    assert actual["registry_service_status"] == "incomplete"
    assert len(actual["registry_services"]) == 350
    return actual

actual = compare(call(["windows-services", image, "--max-results", "10000", "--json"]))
limited = call(["windows-services", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert 0 < len(limited["services"]) <= 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_services")
assert summary["status"] == "found" and summary["count"] == 646 and not summary["truncated"], summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_services", "arguments": {"path": image, "max_results": 10000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n",
    text=True, capture_output=True, check=True,
).stdout)
mcp = compare(response["result"]["structuredContent"])
assert len(mcp["services"]) == 646

print("Windows 10 build 19041 PDB svcscan smoke passed: all 646 service/order pairs match Volatility 3 semantics; 101 virtual addresses and 186 binary paths match; result limits, general analysis, and Codex MCP are checked")
PY
