#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-shellbags.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-shellbags.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import collections, json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def normalize_entry(entry):
    return (
        entry["registry_key_path"],
        entry["registry_key_last_write"] or "",
        entry["file_name"],
        entry["created"] or "",
        entry["accessed"] or "",
        entry["attributes"] or "",
        entry["unicode_name"] or "",
        entry["path"] or "",
    )

def normalize_reference(row):
    return (row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8])

def compare(image, expected_path, count, layout):
    reference = json.load(open(expected_path, encoding="utf-8"))["rows"]
    result = call(["windows-shellbags", image, "--max-results", "10000", "--json"])
    assert result["selected_layout"] == layout and len(result["entries"]) == count, result
    expected_roots = 2 if layout == "Windows XP SP3 x86" else 6
    assert result["registry_keys_read"] > 0 and result["roots_checked"] == expected_roots
    actual_rows = collections.Counter(normalize_entry(entry) for entry in result["entries"])
    expected_rows = collections.Counter(normalize_reference(row) for row in reference)
    assert actual_rows == expected_rows, (actual_rows - expected_rows, expected_rows - actual_rows)
    assert all(entry["hive_file_offset"] > 0 and entry["registry_key_cell_index"] > 0 for entry in result["entries"])
    return result

win7_result = compare(win7, expected_win7, 31, "Windows 6.1.7601 x64")
xp_result = compare(xp, expected_xp, 5, "Windows XP SP3 x86")
limited = call(["windows-shellbags", win7, "--max-results", "10", "--json"])
assert limited["truncated"] and len(limited["entries"]) == 10, limited

for image, count in ((win7, 31), (xp, 5)):
    report = call(["analyze", image, "--json"])
    summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_shellbags")
    assert summary["count"] == count and not summary["truncated"], summary
    request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_shellbags", "arguments":{"path":image,"max_results":10000}}}
    response = json.loads(subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True).stdout)
    result = response["result"]["structuredContent"]
    assert len(result["entries"]) == count and result["selected_layout"], result

print("Windows Shellbags smoke passed: all 31 Win7 and 5 XP rows match Volatility 2, with limits, general analysis, and Codex MCP checks")
PY
