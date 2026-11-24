#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
win7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"

python3 - "$mae_binary" "$win7_image" "$xp_image" "$project_dir/tests/corpus/expected-windows-7-shutdowntime.json" "$project_dir/tests/corpus/expected-cridex-xp-shutdowntime.json" <<'PY'
import json, subprocess, sys

binary, win7, xp, expected_win7_path, expected_xp_path = sys.argv[1:]
expected_win7 = json.load(open(expected_win7_path))
expected_xp = json.load(open(expected_xp_path))

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

win7_result = call(["windows-shutdown-time", win7, "--json"])
assert win7_result["status"] == "found" and win7_result["active_control_set"] == expected_win7["control_set"]
shutdown = win7_result["shutdown"]
assert shutdown["registry_key_path"] == expected_win7["registry_key_path"]
assert shutdown["value_name"] == expected_win7["value_name"] and shutdown["value_type"] == 3
assert shutdown["status"] == "decoded" and shutdown["shutdown_time"] == expected_win7["timestamp"]
assert shutdown["raw_data_hex"] and len(shutdown["raw_data_hex"]) == 16

registry = call(["windows-registry", win7, "--hive", "SYSTEM", "--key", expected_win7["registry_key_path"], "--json"])
assert len(registry["keys"]) == 1
raw_value = next(value for value in registry["keys"][0]["values"] if value["name"] == expected_win7["value_name"])
assert raw_value["type_name"] == expected_win7["value_type"] and raw_value["data_hex"] == shutdown["raw_data_hex"]

xp_result = call(["windows-shutdown-time", xp, "--json"])
assert xp_result["status"] == "incomplete" and xp_result["shutdown"] is None, xp_result
assert xp_result["active_control_set"] == "ControlSet001" and xp_result["control_set_source"] == "fallback"
assert expected_xp["status"] == "The requested key could not be found in the hive(s) searched"

analysis = call(["analyze", win7, "--json"])
summary = next(item for item in analysis["artifact_summaries"] if item["extractor"] == "windows_shutdown_time")
assert summary["status"] == "found" and summary["count"] == 1 and summary["partial_count"] == 0

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_shutdown_time", "arguments":{"path":xp}}}
response = json.loads(subprocess.run([binary, "mcp"], input=json.dumps(request)+"\n", text=True, capture_output=True, check=True).stdout)
mcp_result = response["result"]["structuredContent"]
assert mcp_result["status"] == xp_result["status"] and mcp_result["shutdown"] is None

print("Windows shutdowntime smoke passed: Win7 timestamp matches Volatility 2.6.1; XP key absence remains incomplete; registry bytes, general analysis, and Codex MCP pass")
PY
