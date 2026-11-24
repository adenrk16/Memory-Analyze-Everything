#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
reference="$project_dir/tests/corpus/expected-windows-11-registry.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

hives = cli(["windows-registry-hives", image, "--json"])
assert hives["status"] == "found" and not hives["truncated"], hives
assert hives["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert hives["active_list_status"] == "complete" and hives["active_list_count"] == 50
observed = {
    (hive["virtual_address"] & 0x0000ffffffffffff, hive.get("name"))
    for hive in hives["hives"]
}
expected = {
    (hive["virtual_address"], hive["name"])
    for hive in reference["hives"]
}
assert len(observed) == len(expected) == 50
assert observed == expected, (
    f"hive rows differ: missing={expected - observed}, extra={observed - expected}"
)
assert all(hive["active_list_member"] is True for hive in hives["hives"])
print("Windows 11 hive smoke passed: all 50 Volatility 3 address/name rows match and the active list closes")

target = reference["system_select"]
registry = cli([
    "windows-registry", image,
    "--hive", target["hive_name"], "--key", target["path"], "--json",
])
assert len(registry["keys"]) == 1, registry
key = registry["keys"][0]
assert key["path"] == target["path"]
assert key["subkeys_status"] == "complete" and key["values_status"] == "complete", key
observed_values = {
    (value["name"], value["type_name"], int.from_bytes(bytes.fromhex(value["data_hex"]), "little"))
    for value in key["values"]
}
expected_values = {
    (value["name"], value["type_name"], int(value["data"]))
    for value in target["values"]
}
assert observed_values == expected_values, (
    f"SYSTEM\\Select values differ: missing={expected_values - observed_values}, "
    f"extra={observed_values - expected_values}"
)
print("Windows 11 registry smoke passed: all SYSTEM\\Select DWORD values match Volatility 3")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_registry", "arguments": {
        "path": image, "hive_name": target["hive_name"], "key_path": target["path"],
    }},
}
mcp_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = mcp_response["result"]["structuredContent"]
assert len(mcp_result["keys"]) == 1
mcp_key = mcp_result["keys"][0]
mcp_values = {
    (value["name"], value["type_name"], int.from_bytes(bytes.fromhex(value["data_hex"]), "little"))
    for value in mcp_key["values"]
}
assert mcp_values == expected_values and mcp_key["values_status"] == "complete"
print("Codex MCP returns the same Windows 11 SYSTEM\\Select registry values")
PY
