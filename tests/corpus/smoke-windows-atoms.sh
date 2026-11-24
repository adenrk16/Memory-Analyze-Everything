#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
win7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_path="$project_dir/tests/corpus/expected-windows-7-atoms.json"
xp_expected_path="$project_dir/tests/corpus/expected-cridex-xp-atoms.json"

python3 - "$mae_binary" "$win7_image" "$xp_image" "$expected_path" "$xp_expected_path" <<'PY'
import json, subprocess, sys

binary, win7, xp, expected_path, xp_expected_path = sys.argv[1:]
expected = json.load(open(expected_path))
xp_expected = json.load(open(xp_expected_path))

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def normalize(row):
    return (
        row["table_file_offset"], row["atom_id"], row["reference_count"],
        row["handle_index"], row["pinned"], row["name"],
    )

reference = [normalize(row) for row in expected["atoms"]]
actual = call(["windows-atoms", win7, "--max-results", "10000", "--json"])
assert actual["status"] == "found" and actual["selected_layout"] == "Windows 6.1.7601 x64", actual
assert actual["tables_scanned"] == expected["table_count"] == 14
assert actual["scanned_pool_tags"] == 20 and actual["pool_candidates"] == 14 and actual["rejected_candidates"] == 6
assert actual["unreadable_entries"] == 0 and not actual["truncated"]
assert len(actual["atoms"]) == len(reference) == 827
assert sorted(map(normalize, actual["atoms"])) == sorted(reference)
assert all(row["status"] == "decoded" and row["name_utf16le_hex"] for row in actual["atoms"])

limited = call(["windows-atoms", win7, "--max-results", "100", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"] and len(limited["atoms"]) == 100

xp_actual = call(["windows-atoms", xp, "--max-results", "10000", "--json"])
assert "validated XP paging mode: PAE" in xp_actual["completed_checks"], xp_actual
xp_reference = [normalize(row) for row in xp_expected["atoms"]]
assert xp_actual["status"] == "found" and xp_actual["selected_layout"] == "Windows XP SP3 x86", xp_actual
assert xp_actual["tables_scanned"] == xp_expected["table_count"] == 6
assert xp_actual["scanned_pool_tags"] == 8 and xp_actual["pool_candidates"] == 6 and xp_actual["rejected_candidates"] == 2
assert xp_actual["unreadable_entries"] == 0 and not xp_actual["truncated"]
assert len(xp_actual["atoms"]) == len(xp_reference) == 317
assert sorted(map(normalize, xp_actual["atoms"])) == sorted(xp_reference)
assert all(row["status"] == "decoded" and row["name_utf16le_hex"] for row in xp_actual["atoms"])

xp_limited = call(["windows-atoms", xp, "--max-results", "100", "--json"])
assert xp_limited["status"] == "incomplete" and xp_limited["truncated"] and len(xp_limited["atoms"]) == 100

analysis = call(["analyze", win7, "--json"])
summary = next(item for item in analysis["artifact_summaries"] if item["extractor"] == "windows_atoms")
assert summary["status"] == "found" and summary["count"] == 827 and summary["partial_count"] == 0

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_atoms", "arguments":{"path":win7,"max_results":10000}}}
response = json.loads(subprocess.run([binary, "mcp"], input=json.dumps(request)+"\n", text=True, capture_output=True, check=True).stdout)
mcp_result = response["result"]["structuredContent"]
assert mcp_result["status"] == "found" and len(mcp_result["atoms"]) == 827
assert sorted(map(normalize, mcp_result["atoms"])) == sorted(reference)

print("Windows atoms smoke passed: 827 Win7 rows and 317 XP rows match Volatility 2.6.1; bounds, analysis, and Codex MCP pass")
PY
