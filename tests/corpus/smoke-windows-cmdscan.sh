#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-cmdscan.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-cmdscan.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

win7_result = call(["windows-cmdscan", win7, "--json"])
reference = json.load(open(expected_win7))["histories"]
assert win7_result["selected_layout"] == "Windows 6.1.7601 x64"
assert win7_result["status"] == "found" and not win7_result["truncated"]
histories = {row["pid"]: row for row in win7_result["histories"]}
assert set(histories) == {row["pid"] for row in reference}, (histories.keys(), [row["pid"] for row in reference], win7_result)
for expected in reference:
    actual = histories[expected["pid"]]
    assert [actual["virtual_address"], actual["application"], actual["flags"], actual["command_count"], actual["last_added"], actual["last_displayed"], actual["first_command"], actual["command_count_max"], actual["process_handle"]] == [expected["history"], expected["application"], expected["flags"], expected["count"], expected["last_added"], expected["last_displayed"], expected["first_command"], expected["count_max"], expected["process_handle"]]
assert histories[916]["file_offset"] is not None
for expected in reference:
    actual = histories[expected["pid"]]
    assert [(c["index"], c["virtual_address"], c["command"]) for c in actual["commands"]] == [tuple(row) for row in expected["commands"]]

xp_result = call(["windows-cmdscan", xp, "--json"])
assert json.load(open(expected_xp)) == {"histories": [], "rows": []}
assert xp_result["selected_layout"] == "Windows XP SP3 x86" and xp_result["status"] == "not_found", xp_result
assert "validated XP paging mode: PAE" in xp_result["completed_checks"], xp_result["completed_checks"]
assert any("command-history markers were reverse-mapped" in check for check in xp_result["completed_checks"])

limited = call(["windows-cmdscan", win7, "--max-results", "1", "--json"])
assert limited["truncated"] and limited["status"] == "incomplete" and len(limited["histories"]) == 1
for image, expected_count in [(win7, 6), (xp, 0)]:
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_command_history")
    assert summary["count"] == expected_count
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_cmdscan", "arguments":{"path":image}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["status"] == xp_result["status"] if image == xp else result["status"] == "found"

print("Windows cmdscan smoke passed: both Win7 Volatility histories, active commands, XP completed-empty result, limits, analysis summaries, and Codex MCP pass")
PY
