#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-shimcache.json"

python3 - "$mae_binary" "$windows7_image" "$xp_image" "$expected_win7" <<'PY'
import json, subprocess, sys

binary, win7, xp, expected_path = sys.argv[1:]
expected = json.load(open(expected_path, encoding="utf-8"))["rows"]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

win7_result = call(["windows-shimcache", win7, "--max-results", "1000", "--json"])
assert win7_result["status"] == "found", win7_result["completed_checks"]
assert win7_result["selected_layout"] == "Windows 6.1.7601 x64"
assert win7_result["active_control_set"] == "ControlSet001"
assert win7_result["cache_magic"] == 0xBADC0FEE
assert win7_result["declared_entry_count"] == 221 and len(win7_result["entries"]) == 221
assert win7_result["registry_key_cell_index"] and win7_result["registry_hive_file_offset"]
for entry, (timestamp, path) in zip(win7_result["entries"], expected, strict=True):
    assert entry["status"] == "decoded", entry
    assert [entry["last_modified"], entry["path"]] == [timestamp, path], (entry, [timestamp, path])
    assert entry["insert_flags"] is not None and entry["shim_flags"] is not None

limited = call(["windows-shimcache", win7, "--max-results", "10", "--json"])
assert limited["truncated"] and limited["declared_entry_count"] == 221 and len(limited["entries"]) == 10

xp_result = call(["windows-shimcache", xp, "--json"])
assert xp_result["selected_layout"] == "Windows XP SP3 x86"
assert xp_result["status"] == "not_found_after_completed_checks" and not xp_result["entries"], xp_result

for image, expected_count, expected_status in ((win7, 221, "found"), (xp, 0, "not_found_after_completed_checks")):
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_shimcache")
    assert summary["status"] == expected_status and summary["count"] == expected_count, summary
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_shimcache", "arguments":{"path":image,"max_results":1000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == expected_status and len(result["entries"]) == expected_count, result

print("Windows Shimcache smoke passed: 221 Win7 rows match Volatility 2; XP absence matches Volatility, with limits, analysis summary, and Codex MCP checks")
PY
