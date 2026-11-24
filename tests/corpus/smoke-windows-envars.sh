#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-envars.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-envars.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(image, fixture_path, layout, expected_status):
    expected = json.load(open(fixture_path))
    actual = call(["windows-envars", image, "--json"])
    assert actual["selected_layout"] == layout, actual["selected_layout"]
    assert actual["status"] == expected_status, actual["status"]
    assert not actual["truncated"], actual
    reference = {tuple(row) for row in expected["rows"]}
    recovered = {
        (
            row["pid"], row["image_name"], row["environment_block_address"],
            row["name"], row["value"],
        )
        for row in actual["variables"]
    }
    assert reference <= recovered, (len(reference), len(recovered), list(reference - recovered)[:5])
    extra = recovered - reference
    assert all(row[3].startswith("=") for row in extra), list(extra)[:10]
    assert len(reference) == len(expected["rows"])
    return actual

win7_result = compare(win7, expected_win7, "Windows 6.1.7601 x64", "incomplete")
xp_result = compare(xp, expected_xp, "Windows XP SP3 x86", "found")
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result
assert win7_result["page_frame_source"] == "parsed image physical map"
assert len(win7_result["variables"]) == 1606
assert sum(row["status"] == "unavailable" for row in win7_result["processes"]) == 4
assert xp_result["page_frame_source"] == "flat VMware file-offset hypothesis; physical map unavailable"
assert len(xp_result["variables"]) == 336

focused = call(["windows-envars", win7, "--pid", "880", "--json"])
assert focused["status"] == "found" and len(focused["variables"]) == 41
assert any(row["name"] == "APPDATA" and row["value"] == r"C:\Users\Jaffa\AppData\Roaming" for row in focused["variables"])
limited = call(["windows-envars", xp, "--max-results", "10", "--json"])
assert limited["truncated"] and len(limited["variables"]) == 10

analysis = call(["analyze", xp, "--json"])
summary = next(row for row in analysis["artifact_summaries"] if row["extractor"] == "windows_envars")
assert summary["status"] == "found" and summary["count"] == 336, summary

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_envars", "arguments":{"path":xp, "pid":1640}}}
response = json.loads(subprocess.run([binary, "mcp"], input=json.dumps(request)+"\n", text=True, capture_output=True, check=True).stdout)
mcp_result = response["result"]["structuredContent"]
assert mcp_result["status"] == "found"
assert mcp_result["variables"] and all(row["pid"] == 1640 for row in mcp_result["variables"])
assert mcp_result["page_frame_source"] == "flat VMware file-offset hypothesis; physical map unavailable"

print("Windows envars smoke passed: all 1,588 Win7 and 334 XP Volatility rows match; drive entries, limits, analysis, XP disclosure, and Codex MCP pass")
PY
