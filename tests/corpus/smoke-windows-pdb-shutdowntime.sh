#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
reference="$project_dir/tests/corpus/expected-windows-11-shutdowntime.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
expected = json.load(open(reference_path, encoding="utf-8"))

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

result = cli(["windows-shutdown-time", image, "--json"])
assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS", result
assert result["status"] == "found" and result["active_control_set"] == expected["control_set"], result
assert result["shutdown"] is not None
row = result["shutdown"]
assert row["registry_key_path"] == expected["key_path"]
assert row["value_name"] == expected["value_name"]
assert row["value_type"] == 3
assert row["raw_data_hex"] == expected["raw_data_hex"]
assert row["shutdown_time_filetime"] == expected["filetime"]
assert row["shutdown_time"] == expected["timestamp"]
print("Windows 11 ShutdownTime CLI returns the recorded FILETIME and source bytes")

registry = cli([
    "windows-registry", image, "--hive", "SYSTEM", "--key", expected["key_path"],
    "--max-depth", "0", "--json",
])
key = next(key for key in registry["keys"] if key["path"] == expected["key_path"])
value = next(value for value in key["values"] if value["name"] == expected["value_name"])
assert value["data_hex"] == expected["raw_data_hex"]
print("ShutdownTime bytes match MAE's independent registry command output")

analysis = cli(["analyze", image, "--json"])
summary = next(row for row in analysis["artifact_summaries"]
               if row["extractor"] == "windows_shutdown_time")
assert summary["status"] == "found" and summary["count"] == 1, summary
print("General analysis reports the decoded Windows 11 ShutdownTime")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_shutdown_time", "arguments": {"path": image}},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert mcp_result["status"] == "found"
assert mcp_result["shutdown"]["raw_data_hex"] == expected["raw_data_hex"]
assert mcp_result["shutdown"]["shutdown_time_filetime"] == expected["filetime"]
print("Codex MCP returns the same Windows 11 ShutdownTime evidence")
PY
