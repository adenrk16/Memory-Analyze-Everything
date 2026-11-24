#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-registry-hives.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-registry-hives.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(actual, expected_path, count, layout):
    reference = json.load(open(expected_path))["rows"]
    assert actual["selected_layout"] == layout and actual["status"] == "found", actual
    assert not actual["truncated"] and len(actual["hives"]) == count
    assert actual["active_list_status"] == "complete" and actual["active_list_count"] == count
    assert all(row["active_list_member"] is True for row in actual["hives"])
    expected = {row[1]: row for row in reference}
    rows = {row["file_offset"]: row for row in actual["hives"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys()-rows.keys(), rows.keys()-expected.keys())
    for offset, row in rows.items():
        values = [row["virtual_address"], row["file_offset"], row["name"] or "[no name]"]
        assert values == expected[offset], (hex(offset), values, expected[offset])
        assert row["signature"] == 0xbee0bee0
    return actual

win7_result = compare(call(["windows-registry-hives", win7, "--max-results", "1000", "--json"]), expected_win7, 12, "Windows 6.1.7601 x64")
xp_result = compare(call(["windows-registry-hives", xp, "--max-results", "1000", "--json"]), expected_xp, 13, "Windows XP SP3 x86")
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result["completed_checks"]
assert all(row["physical_address"] == row["file_offset"] for row in win7_result["hives"])
assert "flat VMware file-offset hypothesis" in xp_result["page_frame_source"]
assert all(row["physical_address"] is None for row in xp_result["hives"])

limited = call(["windows-registry-hives", win7, "--max-results", "5", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["hives"]) == 5
for image, count in [(win7, 12), (xp, 13)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_registry_hives")
    assert summary["status"] == "found" and summary["count"] == count and not summary["truncated"], summary
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_registry_hives", "arguments":{"path":image,"max_results":1000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == "found" and len(result["hives"]) == count, result

print("Windows registry-hive smoke passed: all 12 Windows 7 and 13 XP Volatility hivelist rows match; limits, analysis summaries, and Codex MCP pass")
PY
