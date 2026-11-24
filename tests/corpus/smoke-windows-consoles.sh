#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-consoles.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-consoles.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

reference = json.load(open(expected_win7))["consoles"]
actual = call(["windows-consoles", win7, "--json"])
assert actual["status"] == "found" and actual["selected_layout"] == "Windows 6.1.7601 x64", actual
consoles = {console["pid"]: console for console in actual["consoles"]}
assert set(consoles) == {console["pid"] for console in reference}
for expected in reference:
    console = consoles[expected["pid"]]
    assert console["virtual_address"] == expected["address"]
    assert console["file_offset"] is not None
    assert [console["command_history_size"], console["history_buffer_count"], console["history_buffer_max"], console["original_title"]] == [expected["command_history_size"], expected["history_buffer_count"], expected["history_buffer_max"], expected["original_title"]]
    assert console["attached_process_list_status"] == "complete"
    assert console["attached_processes"] == expected["attached_processes"]
    assert len(console["histories"]) == len(expected["histories"])
    for history, expected_history in zip(console["histories"], expected["histories"]):
        assert [history["virtual_address"], history["application"], history["flags"], history["command_count"], history["last_added"], history["last_displayed"], history["first_command"], history["command_count_max"], history["process_handle"]] == [expected_history["address"], expected_history["application"], expected_history["flags"], expected_history["count"], expected_history["last_added"], expected_history["last_displayed"], expected_history["first_command"], expected_history["count_max"], expected_history["process_handle"]]
        assert [[row["index"], row["virtual_address"], row["command"]] for row in history["commands"]] == expected_history["commands"]
    assert len(console["screens"]) == len(expected["screens"])
    for screen, expected_screen in zip(console["screens"], expected["screens"]):
        assert [screen["virtual_address"], screen["width"], screen["height"], screen["rows"]] == [expected_screen["address"], expected_screen["width"], expected_screen["height"], expected_screen["rows"]]

xp_result = call(["windows-consoles", xp, "--json"])
assert json.load(open(expected_xp)) == {"consoles": []}
assert xp_result["selected_layout"] == "Windows XP SP3 x86" and xp_result["status"] == "not_found", xp_result
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result
limited = call(["windows-consoles", win7, "--max-results", "1", "--json"])
assert limited["truncated"] and limited["status"] == "incomplete" and len(limited["consoles"]) == 1

report = call(["analyze", win7, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_consoles")
assert summary["status"] == "found" and summary["count"] == 2 and not summary["truncated"]
for image, expected_status in [(win7, "found"), (xp, "not_found")]:
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_consoles", "arguments":{"path":image}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == expected_status, result

print("Windows consoles smoke passed: titles, histories, all screen rows, XP completed-empty result, limits, analysis summary, and Codex MCP pass")
PY
