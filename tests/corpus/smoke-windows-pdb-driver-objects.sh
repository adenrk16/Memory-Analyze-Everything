#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows11_image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected="$project_dir/tests/corpus/expected-windows-11-driver-objects.json"

python3 - "$mae_binary" "$windows11_image" "$expected" <<'PY'
import json, subprocess, sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

actual = call(["windows-driver-objects", image, "--max-results", "1000", "--json"])
assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert actual["status"] == "found" and not actual["truncated"], actual
assert len(actual["drivers"]) == reference["rows_total"] == 150
expected = {row[0]: row[1:] for row in reference["rows"]}
by_address = {row["kernel_virtual_address"] & ((1 << 48) - 1): row for row in actual["drivers"]}
assert len(expected) == reference["unique_offsets"] == 150
assert by_address.keys() == expected.keys()
for address, row in by_address.items():
    start, size, service_key, object_name, driver_name = expected[address]
    observed = [row["driver_start"] & ((1 << 48) - 1), row["driver_size"], row["service_key_name"], row["object_name"], row["driver_name"]]
    assert observed == [start, size, service_key, object_name, driver_name], (hex(address), observed, expected[address])

limited = call(["windows-driver-objects", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["drivers"]) == 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_driver_objects")
assert summary["status"] == "found" and summary["count"] == 150 and not summary["truncated"], summary

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_driver_objects", "arguments":{"path":image,"max_results":1000}}}
response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
result = response["result"]["structuredContent"]
assert result["status"] == "found" and len(result["drivers"]) == 150, result

print("Windows 11 PDB driver-object smoke passed: all 150 Volatility offsets, starts, sizes, and names match; limits, general analysis, and Codex MCP pass")
PY
