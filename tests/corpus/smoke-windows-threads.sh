#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-threads.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-threads.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(actual, expected_path, count, layout):
    reference = json.load(open(expected_path))
    assert actual["selected_layout"] == layout and actual["status"] == "found", actual
    assert not actual["truncated"] and len(actual["threads"]) == count
    expected = {row[0]: row for row in reference["rows"]}
    assert len(expected) == count
    assert all(row == expected[row[0]] for row in reference["rows"]), "Volatility emitted conflicting duplicate thread rows"
    rows = {row["file_offset"]: row for row in actual["threads"]}
    assert rows.keys() == expected.keys(), (len(rows), len(expected), expected.keys()-rows.keys(), rows.keys()-expected.keys())
    for offset, row in rows.items():
        values = [row["file_offset"], row["process_id"], row["thread_id"], row["start_address"], row["create_time"], row["exit_time"]]
        assert values == expected[offset], (hex(offset), values, expected[offset])
    return actual

win7_result = compare(call(["windows-threads", win7, "--max-results", "10000", "--json"]), expected_win7, 755, "Windows 6.1.7601 x64")
xp_result = compare(call(["windows-threads", xp, "--max-results", "10000", "--json"]), expected_xp, 324, "Windows XP SP3 x86")
assert all(row["physical_address"] == row["file_offset"] for row in win7_result["threads"])
assert "flat VMware file-offset hypothesis" in xp_result["page_frame_source"]
assert all(row["physical_address"] is None for row in xp_result["threads"])

limited = call(["windows-threads", win7, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["threads"]) == 10
for image, count in [(win7, 755), (xp, 324)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_threads")
    assert summary["status"] == "found" and summary["count"] == count and not summary["truncated"], summary

for image, count in [(win7, 755), (xp, 324)]:
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_threads", "arguments":{"path":image,"max_results":10000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == "found" and len(result["threads"]) == count, result

print("Windows thread-scan smoke passed: all 755 Windows 7 and 324 XP Volatility rows match; limits, analysis summaries, and Codex MCP pass")
PY
