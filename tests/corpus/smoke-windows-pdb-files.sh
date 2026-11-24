#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows11_image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected="$project_dir/tests/corpus/expected-windows-11-files.json"

python3 - "$mae_binary" "$windows11_image" "$expected" <<'PY'
import json, subprocess, sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path))

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

actual = call(["windows-files", image, "--max-results", "20000", "--json"])
assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert actual["status"] == "incomplete" and not actual["truncated"], actual
assert len(actual["files"]) == 13320, len(actual["files"])
assert sum(row["metadata_status"] != "complete" for row in actual["files"]) == 4823
assert all(row["kernel_virtual_address"] is not None for row in actual["files"])
by_address = {row["kernel_virtual_address"] & ((1 << 48) - 1): row for row in actual["files"]}
expected = {offset: name for offset, name in reference["rows"]}
omitted = set(reference["unreadable_or_malformed_offsets"])
assert len(reference["rows"]) == reference["unique_offsets"] == 7128
assert reference["rows_total"] == 7129
assert len(expected) == reference["unique_offsets"] == 7128
assert len(omitted) == 34
assert set(expected) - set(by_address) == omitted
for address, name in expected.items():
    if address in omitted:
        continue
    assert by_address[address]["file_name"] == name, (hex(address), by_address[address]["file_name"], name)
assert len(set(expected) & set(by_address)) == reference["validated_matches"] == 7094

limited = call(["windows-files", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["files"]) == 10

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_files")
assert summary["status"] == "incomplete" and summary["count"] == 13320 and summary["partial_count"] == 4823 and not summary["truncated"], summary

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_files", "arguments":{"path":image,"max_results":20000}}}
response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
result = response["result"]["structuredContent"]
assert result["status"] == "incomplete" and len(result["files"]) == 13320 and not result["truncated"], (result["status"], len(result["files"]), result["truncated"])

print("Windows 11 PDB filescan smoke passed: 7,094 Volatility offsets and names match, 34 reference offsets remain unmatched, and 4,823 candidates have partial metadata; CLI limits, general analysis, and Codex MCP pass")
PY
