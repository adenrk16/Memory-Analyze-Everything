#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-malfind.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-malfind.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(image, expected_path, layout):
    expected = json.load(open(expected_path))["candidates"]
    result = call(["windows-malfind", image, "--json"])
    assert result["selected_layout"] == layout, result["selected_layout"]
    # The XP PAE reader now resolves every candidate sample from the flat-file
    # offset hypothesis. Windows 7 still has bounded/unreadable candidates.
    expected_status = "incomplete" if layout == "Windows 6.1.7601 x64" else "found"
    assert result["status"] == expected_status and not result["truncated"], result
    rows = {(row["pid"], row["start_address"]): row for row in result["candidates"]}
    assert len(rows) == len(result["candidates"]), (len(rows), len(result["candidates"]))
    expected_keys = {(reference["pid"], reference["address"]) for reference in expected}
    assert expected_keys.issubset(rows.keys()), expected_keys - rows.keys()
    readable = {key for key, row in rows.items() if row["content_status"] == "read"}
    assert readable.issubset(expected_keys), readable - expected_keys
    assert len(readable) == len(expected)
    if layout == "Windows XP SP3 x86":
        assert result["unreadable_or_bounded_vads"] == 0, result
    expected_by_key = {(reference["pid"], reference["address"]): reference for reference in expected}
    for key, row in rows.items():
        reference = expected_by_key.get(key)
        if reference is None:
            assert row["content_status"] == "partially_unavailable" and row["data_hex"] == ""
            continue
        assert row["process_image_name"] == reference["process"]
        assert row["vad_tag"] == reference["tag"]
        assert row["protection"] == reference["protection"]
        assert row["data_start_address"] == reference["address"]
        if row["content_status"] == "read":
            assert row["data_file_offset"] is not None
            assert row["data_hex"] == reference["sample_hex"], (reference, row["data_hex"])
        else:
            assert row["data_hex"] == "" and row["data_file_offset"] is None
    limited = call(["windows-malfind", image, "--max-results", "1", "--json"])
    assert limited["truncated"] and limited["status"] == "incomplete" and len(limited["candidates"]) == 1
    return result

win7_result = compare(win7, expected_win7, "Windows 6.1.7601 x64")
xp_result = compare(xp, expected_xp, "Windows XP SP3 x86")
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result["completed_checks"]
assert xp_result["page_frame_source"] == "flat VMware file-offset hypothesis; physical map unavailable"

for image, expected in [(win7, win7_result), (xp, xp_result)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_malfind")
    assert summary["status"] == expected["status"]
    assert summary["count"] == len(expected["candidates"])

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_malfind", "arguments":{"path":win7}}}
response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
assert response["result"]["structuredContent"]["status"] == "incomplete"

print("Windows malfind smoke passed: all readable Volatility 2 candidates/samples match; unreadable VADs remain partial, with limits, general analysis, XP source disclosure, and Codex MCP checked")
PY
