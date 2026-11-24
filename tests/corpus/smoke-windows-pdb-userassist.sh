#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
reference="$project_dir/tests/corpus/expected-windows-11-userassist.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import collections
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def normalize(row):
    return (
        row["registry_key_path"], row["value_name"], row["run_count"],
        row["focus_count"], row["focused_time"] or "",
        row.get("last_updated", row.get("mae_last_updated")) or "",
        row["status"], row["data_length"] if "data_length" in row
        else len(row["data_hex"]) // 2,
    )

expected = collections.Counter(normalize(row) for row in reference["rows"])
result = cli([
    "windows-user-assist", image, "--hive", "NTUSER.DAT",
    "--max-results", "1000", "--json",
])
assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS", result
assert result["userassist_keys"] == 9 and len(result["entries"]) == 26, result
assert result["status"] == "incomplete", result
assert collections.Counter(normalize(row) for row in result["entries"]) == expected
assert sum(row["status"] == "partial" for row in result["entries"]) == 2
print("Windows 11 UserAssist CLI rows match all 26 Volatility 3 decoded records")

# Verify every raw value against Volatility 3 output retained in the corpus.
tree = cli([
    "windows-registry", image, "--hive", "NTUSER.DAT",
    "--key", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
    "--max-depth", "6", "--json",
])
actual = {
    (key["path"], value["name"]): value["data_hex"]
    for key in tree["keys"] if key["path"].lower().endswith("\\count")
    for value in key["values"] if value.get("data_hex") is not None
}
for row in reference["rows"]:
    key = (row["registry_key_path"], row["registry_value_name"])
    assert actual.get(key) == row["data_hex"], key
assert len(actual) == len(reference["rows"]) == 26
print("All 26 UserAssist REG_BINARY values match the Volatility 3 reference bytes")

limited = cli([
    "windows-user-assist", image, "--hive", "NTUSER.DAT",
    "--max-results", "10", "--json",
])
assert len(limited["entries"]) == 10 and limited["truncated"], limited

report = cli(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"]
               if row["extractor"] == "windows_userassist")
assert summary["count"] == 26 and summary["status"] == "incomplete", summary
assert summary["partial_count"] == 2, summary
print("General analysis reports all 26 Windows 11 UserAssist rows")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_userassist", "arguments": {
        "path": image, "hive_name": "NTUSER.DAT", "max_results": 1000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert collections.Counter(normalize(row) for row in mcp_result["entries"]) == expected
assert mcp_result["selected_layout"] == result["selected_layout"]
print("Codex MCP returns the same Windows 11 UserAssist rows")
PY
