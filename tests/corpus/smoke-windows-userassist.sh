#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-userassist.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-userassist.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import collections, json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(image, hive, expected_path, layout, expected_count):
    reference = json.load(open(expected_path))["rows"]
    result = call(["windows-user-assist", image, "--hive", hive, "--max-results", "1000", "--json"])
    assert result["selected_layout"] == layout and len(result["entries"]) == expected_count, result
    assert result["userassist_keys"] == 2 and result["hives_considered"] >= 1
    actual = {}
    for entry in result["entries"]:
        key = (entry["registry_key_path"], entry["value_name"])
        assert key not in actual, key
        actual[key] = entry
    expected = {(row[0], row[2]): row for row in reference}
    assert actual.keys() == expected.keys(), (actual.keys() - expected.keys(), expected.keys() - actual.keys())
    timestamp_quirks = 0
    for key, entry in actual.items():
        row = expected[key]
        values = [
            entry["registry_key_path"], entry["registry_key_last_write"] or "-", entry["value_name"],
            entry["user_assist_id"] if entry["user_assist_id"] is not None else -1,
            entry["run_count"] if entry["run_count"] is not None else -1,
            entry["focus_count"] if entry["focus_count"] is not None else -1,
            entry["focused_time"] if entry["focused_time"] is not None else ("-" if entry["status"] == "unavailable" else "N/A"),
            entry["last_updated"] if entry["last_updated"] is not None else "-",
        ]
        if layout == "Windows 6.1.7601 x64" and entry["value_name"] == "UEME_CTLSESSION" and row[7] == "1970-01-01 00:00:00 UTC+0000":
            assert entry["last_updated"] is None and entry["last_updated_filetime"] is not None
            assert values[:7] == row[:7], (values, row)
            timestamp_quirks += 1
        else:
            assert values == row, (key, values, row)
        assert entry["registry_key_cell_index"] > 0 and entry["hive_file_offset"] > 0
    if layout == "Windows 6.1.7601 x64":
        assert timestamp_quirks == 2 and result["status"] == "incomplete", result
        assert sum(entry["status"] == "partial" for entry in actual.values()) == 2
    else:
        assert result["status"] == "incomplete"
        assert sum(entry["status"] == "unavailable" for entry in actual.values()) == 2
    return result

win7_result = compare(win7, "Jaffa", expected_win7, "Windows 6.1.7601 x64", 58)
xp_result = compare(xp, "Robert", expected_xp, "Windows XP SP3 x86", 34)
assert win7_result["entries"][0]["value_name"] == "Microsoft.Windows.GettingStarted"

limited = call(["windows-user-assist", win7, "--hive", "Jaffa", "--max-results", "10", "--json"])
assert limited["truncated"] and len(limited["entries"]) == 10, limited

analysis = call(["analyze", win7, "--json"])
summary = next(row for row in analysis["artifact_summaries"] if row["extractor"] == "windows_userassist")
assert summary["status"] == "incomplete" and summary["count"] == 58 and summary["partial_count"] == 2, summary

for image, hive, count in ((win7, "Jaffa", 58), (xp, "Robert", 34)):
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_userassist", "arguments":{"path":image,"hive_name":hive,"max_results":1000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert result["selected_layout"] and len(result["entries"]) == count, result
    assert result["requested_hive_name"] == hive

print("Windows UserAssist smoke passed: 58 Win7 and 34 XP rows match Volatility 2; ROT13, run/focus counts, timestamps, partial values, limits, general analysis, and MCP pass")
PY
