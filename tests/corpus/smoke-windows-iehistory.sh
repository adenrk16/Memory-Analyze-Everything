#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-iehistory.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-iehistory.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def key(row):
    return (row["pid"], row["virtual_address"], row["url"], row["record_length"])

def focused(image, expected_path, expected_count, layout, exact):
    expected = {key(row) for row in json.load(open(expected_path, encoding="utf-8"))["rows"]}
    result = call(["windows-iehistory", image, "--max-results", "10000", "--json"])
    actual = {key(row) for row in result["records"]}
    assert result["selected_layout"] == layout and len(result["records"]) == expected_count, result
    assert actual == expected, (actual - expected, expected - actual)
    if exact:
        assert result["status"] == "found" and result["process_mapping_failures"] == 0
    else:
        assert result["status"] == "incomplete" and result["process_mapping_failures"] == 2, result
        assert sum(row["url_status"] == "partial" for row in result["records"]) == 2
    assert all(row["source_file_offset"] is not None for row in result["records"])
    return result

win7_result = focused(win7, expected_win7, 104, "Windows 6.1.7601 x64", False)
xp_result = focused(xp, expected_xp, 18, "Windows XP SP3 x86", True)
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result
partial_urls = [row for row in win7_result["records"] if row["url_status"] == "partial"]
assert {(row["pid"], row["virtual_address"]) for row in partial_urls} == {
    (1944, 0x5a37f80), (2080, 0x827f80)
}
limited = call(["windows-iehistory", xp, "--max-results", "5", "--json"])
assert limited["truncated"] and len(limited["records"]) == 5, limited

report = call(["analyze", win7, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_iehistory")
assert summary["status"] == "incomplete" and summary["count"] == 104
assert summary["partial_count"] == 2 and not summary["truncated"], summary

report = call(["analyze", xp, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_iehistory")
assert summary["count"] == 18 and not summary["truncated"], summary
request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_iehistory", "arguments":{"path":xp,"max_results":1000}}}
response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
mcp_result = response["result"]["structuredContent"]
assert len(mcp_result["records"]) == 18 and mcp_result["selected_layout"] == "Windows XP SP3 x86", mcp_result
request["params"]["arguments"]["path"] = win7
response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
mcp_result = response["result"]["structuredContent"]
assert len(mcp_result["records"]) == 104 and mcp_result["status"] == "incomplete", mcp_result
assert sum(row["url_status"] == "partial" for row in mcp_result["records"]) == 2

print("Windows IE history smoke passed: all 104 unique Win7 and 18 XP Volatility records match; duplicate Win7 rows are consolidated, two page-truncated URLs and two failed process walks remain incomplete; limits, general analysis, and both Codex MCP calls passed")
PY
