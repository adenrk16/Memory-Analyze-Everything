#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
reference="$project_dir/tests/corpus/expected-windows-11-shellbags.json"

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
    return tuple(row[field] or "" for field in (
        "registry_key_path", "value_name", "shell_item_type", "file_name",
        "modified", "created", "accessed", "attributes", "unicode_name",
        "path", "data_length", "status",
    ))

expected = collections.Counter(normalize(row) for row in reference["rows"])
result = cli(["windows-shellbags", image, "--max-results", "10000", "--json"])
observed = collections.Counter(normalize(row) for row in result["entries"])
assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS", result
assert result["roots_checked"] == 6 and result["registry_keys_read"] == 139, result
assert result["status"] == "incomplete" and len(result["entries"]) == 8, result
assert observed == expected, (observed - expected, expected - observed)
print("Windows 11 Shellbags CLI rows match the recorded decoded corpus")

# Read the source tree through the public registry extractor and compare every
# BagMRU REG_BINARY value with bytes independently captured from Volatility 3.
tree = cli([
    "windows-registry", image, "--hive", "UsrClass.dat",
    "--key", "Local Settings\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\3",
    "--max-depth", "16", "--json",
])
actual_values = {
    (key["path"], value["name"]): value
    for key in tree["keys"] for value in key["values"]
}
for row in reference["rows"]:
    value = actual_values[(row["registry_key_path"], row["value_name"])]
    assert value["data_status"] == "read" and value["data_hex"] == row["data_hex"], value
address_space_pids = {
    key["address_space_pid"]
    for key in tree["keys"] if "BagMRU\\3" in key["path"]
}
assert len(address_space_pids) == 1 and None not in address_space_pids
assert next(iter(address_space_pids)) > 0, address_space_pids
print("All eight BagMRU REG_BINARY values match the Volatility 3 reference bytes")

report = cli(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"]
               if row["extractor"] == "windows_shellbags")
assert summary["count"] == len(reference["rows"]) and summary["status"] == "incomplete", summary
print("General analysis reports the eight decoded Windows 11 Shellbags rows")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_shellbags", "arguments": {
        "path": image, "max_results": 10000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert collections.Counter(normalize(row) for row in mcp_result["entries"]) == expected
assert mcp_result["selected_layout"] == result["selected_layout"]
print("Codex MCP returns the same eight Windows 11 Shellbags rows")
PY
