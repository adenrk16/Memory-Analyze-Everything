#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
reference="$project_dir/tests/corpus/expected-windows-11-shimcachemem.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import collections
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))
expected = reference["rows"]

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def normalize(row):
    return (row["index"], row["path"], row["last_modified"] or "", row["status"])

result = cli(["windows-shimcache", image, "--max-results", "1000", "--json"])
assert result["source"] == "ahcache.sys memory AVL list", result
assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS", result
assert result["declared_entry_count"] == len(expected) == 362, result
assert result["status"] == "incomplete" and not result["truncated"], result
assert [normalize(row) for row in result["entries"]] == [normalize(row) for row in expected]
assert sum(row["status"] == "partial" for row in result["entries"]) == 159
assert any("closure=complete" in check for check in result["completed_checks"]), result
assert all(row["source_virtual_address"] for row in result["entries"])
print("Windows 11 Shimcache CLI matches all 362 Volatility 3 paths and timestamps in order")

limited = cli(["windows-shimcache", image, "--max-results", "20", "--json"])
assert len(limited["entries"]) == 20 and limited["truncated"], limited
assert [normalize(row) for row in limited["entries"]] == [normalize(row) for row in expected[:20]]

analysis = cli(["analyze", image, "--json"])
summary = next(row for row in analysis["artifact_summaries"]
               if row["extractor"] == "windows_shimcache")
assert summary["count"] == 362 and summary["partial_count"] == 159, summary
assert summary["status"] == "incomplete", summary
print("General analysis reports the complete 362-row Shimcache traversal and partial timestamps")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_shimcache", "arguments": {
        "path": image, "max_results": 1000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert [normalize(row) for row in mcp_result["entries"]] == [normalize(row) for row in expected]
assert mcp_result["source"] == result["source"]
print("Codex MCP returns the same 362 Windows 11 Shimcache rows")
PY
