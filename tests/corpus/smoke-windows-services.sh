#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-services.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-services.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(actual, expected_path, count, layout):
    reference = json.load(open(expected_path))["rows"]
    assert actual["selected_layout"] == layout and actual["status"] == "found", actual
    assert not actual["truncated"] and len(actual["services"]) == count
    expected = {row[0]: row for row in reference}
    rows = {row["virtual_address"]: row for row in actual["services"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys()-rows.keys(), rows.keys()-expected.keys())
    for address, row in rows.items():
        values = [row["virtual_address"], row["order"], row["start_type_name"], "-" if row["process_id"] is None else str(row["process_id"]), row["service_name"], row["display_name"], row["service_type_name"], row["state_name"], row["binary_path"] or "-"]
        assert values == expected[address], (hex(address), values, expected[address])
        assert row["file_offset"] is not None
    return actual

win7_result = compare(call(["windows-services", win7, "--max-results", "10000", "--json"]), expected_win7, 393, "Windows 6.1.7601 x64")
xp_result = compare(call(["windows-services", xp, "--max-results", "10000", "--json"]), expected_xp, 244, "Windows XP SP3 x86")
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result["completed_checks"]
assert win7_result["service_process_id"] == 480
assert all(row["physical_address"] == row["file_offset"] for row in win7_result["services"])
assert xp_result["service_process_id"] == 652
assert "flat VMware file-offset hypothesis" in xp_result["page_frame_source"]
assert all(row["physical_address"] is None for row in xp_result["services"])
assert any(row["service_name"] == "PDFRAME" for row in xp_result["services"])
assert win7_result["registry_service_status"] == "found"
assert win7_result["active_control_set"] == "ControlSet001"
assert len(win7_result["registry_services"]) > len(win7_result["services"])
schedule = next(row for row in win7_result["registry_services"] if row["service_name"].lower() == "schedule")
assert schedule["start_type"] == 2 and schedule["service_type"] == 32
assert schedule["image_path"].lower() == "%systemroot%\\system32\\svchost.exe -k netsvcs"
assert schedule["service_dll"].lower() == "%systemroot%\\system32\\schedsvc.dll"
assert xp_result["registry_service_status"] == "incomplete"
assert xp_result["registry_services"] == [] and xp_result["services"], xp_result

limited = call(["windows-services", win7, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["services"]) == 10
for image, count in [(win7, 393), (xp, 244)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_services")
    assert summary["status"] == "found" and summary["count"] == count and not summary["truncated"], summary
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_services", "arguments":{"path":image,"max_results":10000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == "found" and len(result["services"]) == count, result
    assert result["registry_service_status"] == ("found" if image == win7 else "incomplete")
    assert bool(result["registry_services"]) == (image == win7)

print("Windows service-scan smoke passed: all 393 Windows 7 and 244 XP Volatility rows match; active ControlSet registry settings, limits, analysis summaries, and Codex MCP pass")
PY
