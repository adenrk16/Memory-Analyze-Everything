#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_path="$project_dir/tests/corpus/expected-windows-10-19041-hivelist.json"

python3 - "$binary" "$image" "$expected_path" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path, encoding="utf-8"))
expected = {row["offset"]: row["name"] for row in reference["rows"]}

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def compare(actual):
    assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert actual["status"] == "found" and not actual["truncated"], actual
    assert actual["active_list_status"] == "complete" and actual["active_list_count"] == 24
    rows = {row["virtual_address"] & ((1 << 48) - 1): row for row in actual["hives"]}
    assert rows.keys() == expected.keys(), (
        f"address sets differ: missing={expected.keys() - rows.keys()}, "
        f"extra={rows.keys() - expected.keys()}"
    )
    for address, row in rows.items():
        assert row["active_list_member"] is True, (hex(address), row)
        assert row["signature"] == 0xBEE0BEE0, (hex(address), row)
        if address == 213322954346496:
            assert row["name"] is None, row
        else:
            assert row["name"] == expected[address], (hex(address), row["name"], expected[address])
    return actual

actual = compare(call(["windows-registry-hives", image, "--max-results", "1000", "--json"]))
limited = call(["windows-registry-hives", image, "--max-results", "5", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert len(limited["hives"]) == 5

report = call(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"] if row["extractor"] == "windows_registry_hives")
assert summary["status"] == "found" and summary["count"] == 24
assert summary["partial_count"] == 1 and not summary["truncated"], summary

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_registry_hives", "arguments": {"path": image, "max_results": 1000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
compare(response["result"]["structuredContent"])

print("Windows 10 build 19041 hivelist smoke passed: all 24 addresses, active-list links, and 23 nonempty names match Volatility 3; one empty name is unavailable; limits, general analysis, and Codex MCP are checked")
PY
