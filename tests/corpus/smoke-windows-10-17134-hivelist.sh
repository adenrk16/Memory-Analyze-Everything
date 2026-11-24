#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_path="$project_dir/tests/corpus/expected-windows-10-17134-hivelist.json"

python3 - "$binary" "$image" "$expected_path" <<'PY'
import hashlib
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
reference = json.load(open(expected_path, encoding="utf-8"))
expected = {row["offset"]: row["name"] for row in reference["rows"]}

digest = hashlib.sha256()
with open(image, "rb") as source:
    for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
        digest.update(chunk)
assert digest.hexdigest() == reference["image_sha256"], digest.hexdigest()

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def compare(actual):
    assert actual["selected_layout"] == "PDB-derived AMD64 EPROCESS", actual
    assert actual["status"] == "found" and not actual["truncated"], actual
    assert actual["active_list_status"] == "incomplete", actual["active_list_status"]
    assert actual["active_list_count"] is None
    assert actual["scanned_pool_tags"] == 49, actual["scanned_pool_tags"]
    assert actual["pool_candidates"] == 23, actual["pool_candidates"]
    rows = {row["virtual_address"] & ((1 << 48) - 1): row for row in actual["hives"]}
    assert rows.keys() == expected.keys(), (
        f"address sets differ: missing={expected.keys() - rows.keys()}, "
        f"extra={rows.keys() - expected.keys()}"
    )
    for address, row in rows.items():
        assert row["signature"] == 0xBEE0BEE0, (hex(address), row)
        assert row["active_list_member"] is None, (hex(address), row)
        if expected[address] is None:
            assert row["name"] is None, row
        else:
            assert row["name"] == expected[address], (hex(address), row["name"], expected[address])

actual = call(["windows-registry-hives", image, "--max-results", "1000", "--json"])
compare(actual)

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_registry_hives", "arguments": {"path": image, "max_results": 1000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
compare(response["result"]["structuredContent"])

print("Windows 10 build 17134 hivelist smoke passed: all 23 big-pool hive addresses and names match Volatility 3; corrupt active-list status remains incomplete in CLI and Codex MCP")
PY
