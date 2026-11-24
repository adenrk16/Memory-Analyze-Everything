#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-mutants.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-mutants.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(actual, expected_path, count, layout):
    reference = json.load(open(expected_path))
    assert actual["selected_layout"] == layout and actual["status"] == "found", actual
    assert not actual["truncated"] and len(actual["mutants"]) == count
    expected = {row[0]: row for row in reference["rows"]}
    rows = {row["file_offset"]: row for row in actual["mutants"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys()-rows.keys(), rows.keys()-expected.keys())
    for offset, row in rows.items():
        values = [row["file_offset"], row["pointer_count"], row["handle_count"], str(row["signal_state"]), row["owner_thread"], row["cid"] or "", row["name"] or ""]
        assert values == expected[offset], (hex(offset), values, expected[offset])
    return actual

win7_result = compare(call(["windows-mutants", win7, "--max-results", "10000", "--json"]), expected_win7, 403, "Windows 6.1.7601 x64")
xp_result = compare(call(["windows-mutants", xp, "--max-results", "10000", "--json"]), expected_xp, 147, "Windows XP SP3 x86")
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result
assert all(row["physical_address"] == row["file_offset"] for row in win7_result["mutants"])
assert "flat VMware file-offset hypothesis" in xp_result["page_frame_source"]
assert all(row["physical_address"] is None for row in xp_result["mutants"])

limited = call(["windows-mutants", win7, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["mutants"]) == 10
for image, count in [(win7, 403), (xp, 147)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_mutants")
    assert summary["status"] == "found" and summary["count"] == count and not summary["truncated"], summary

for image, count in [(win7, 403), (xp, 147)]:
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_mutants", "arguments":{"path":image,"max_results":10000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == "found" and len(result["mutants"]) == count, result

print("Windows mutantscan smoke passed: all 403 Windows 7 and 147 XP Volatility rows match; limits, analysis summaries, and Codex MCP pass")
PY
