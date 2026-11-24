#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-driver-objects.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-driver-objects.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def check_rows(actual, expected_path, count, layout):
    expected = json.load(open(expected_path))
    assert actual["selected_layout"] == layout and actual["status"] == "found", (actual["selected_layout"], actual["status"])
    assert not actual["truncated"] and len(actual["drivers"]) == count
    refs = {row[0]: row for row in expected["rows"]}
    got = {row["file_offset"]: row for row in actual["drivers"]}
    assert set(got) == set(refs), (len(got), len(refs), set(refs)-set(got), set(got)-set(refs))
    for offset, ref in refs.items():
        row = got[offset]
        values = [row["file_offset"], row["pointer_count"], row["handle_count"], row["driver_start"], row["driver_size"], row["service_key_name"] or "", row["object_name"] or "", row["driver_name"] or ""]
        assert values == ref, (hex(offset), values, ref)
    return actual

win7_result = check_rows(call(["windows-driver-objects", win7, "--max-results", "1000", "--json"]), expected_win7, 110, "Windows 6.1.7601 x64")
xp_result = check_rows(call(["windows-driver-objects", xp, "--max-results", "1000", "--json"]), expected_xp, 89, "Windows XP SP3 x86")
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result["completed_checks"]
partial = [row for row in win7_result["drivers"] if row["metadata_status"] == "partial"]
assert any(row["driver_size"] == 0 for row in partial)
assert "flat VMware file-offset hypothesis" in xp_result["page_frame_source"]
assert all(row["physical_address"] is None for row in xp_result["drivers"])

limited = call(["windows-driver-objects", win7, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["drivers"]) == 10
for image, count in [(win7, 110), (xp, 89)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_driver_objects")
    assert summary["status"] == "found" and summary["count"] == count and not summary["truncated"], summary

for image, count in [(win7, 110), (xp, 89)]:
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_driver_objects", "arguments":{"path":image,"max_results":1000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    actual = response["result"]["structuredContent"]
    assert len(actual["drivers"]) == count and actual["status"] == "found", actual

print("Windows driver-object smoke passed: all 110 Windows 7 and 89 XP Volatility rows match; limits, analysis summaries, and Codex MCP pass")
PY
