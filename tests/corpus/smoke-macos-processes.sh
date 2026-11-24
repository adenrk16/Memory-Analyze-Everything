#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/macos/MacDump.dmp}"
symbol_pack="/home/rayserver/memory/mae-validation/macos/volatility3-mac-symbols.zip"
expected="$project_dir/tests/corpus/expected-macos-mavericks-pslist.json"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_image_sha256="fc9d0123ec2d7411e0656b43540929ee63968e093140ecce2c91693b77f234ab"
expected_pack_sha256="fd12c8338724b175b0c5765af3313328b700ad53de4a00b4aa50e9a8bcef9129"
[[ "$(sha256sum "$image" | awk '{print $1}')" == "$expected_image_sha256" ]]
[[ "$(sha256sum "$symbol_pack" | awk '{print $1}')" == "$expected_pack_sha256" ]]

python3 - "$mae_binary" "$image" "$symbol_pack" "$expected" <<'PY'
import json
import os
import pathlib
import tempfile
import subprocess
import sys

binary, image, symbol_pack, expected_path = sys.argv[1:]
expected = json.load(open(expected_path))
rows = expected["rows"]
temporary = tempfile.TemporaryDirectory(prefix="mae-macos-symbol-discovery-")
root = pathlib.Path(temporary.name)
symbol_directory = root / "symbols" / "macos"
home_directory = root / "home"
symbol_directory.mkdir(parents=True)
home_directory.mkdir()
os.symlink(symbol_pack, symbol_directory / "mac.zip")
env = dict(os.environ, MAE_SYMBOLS_DIR=str(root / "symbols"), HOME=str(home_directory))

def verify(result):
    assert result["extractor"] == "macos_processes", result
    assert result["status"] == "complete", result["limitations"]
    assert result["truncated"] is False
    assert result["kernel_banner"].startswith("Darwin Kernel Version 13.2.0:"), result["kernel_banner"]
    assert result["kaslr_slide"] == 0x3c00000, result["kaslr_slide"]
    actual = result["processes"]
    assert len(actual) == len(rows) == 126, (len(actual), len(rows))
    projected = [
        (process["kernel_virtual_address"], process["name"], process["pid"],
         process["user_id"], process["group_id"], process["process_group_id"],
         process["parent_pid"])
        for process in actual
    ]
    reference = [
        (row["offset"], row["name"], row["pid"], row["uid"], row["gid"],
         row["pgid"], row["ppid"])
        for row in rows
    ]
    assert projected == reference, next(
        (i, got, want) for i, (got, want) in enumerate(zip(projected, reference)) if got != want
    ) if projected != reference else None

cli = subprocess.run(
    [binary, "macos-processes", image, "--json"],
    text=True, capture_output=True, check=True, env=env,
)
verify(json.loads(cli.stdout))

analysis = subprocess.run(
    [binary, "analyze", image, "--json"],
    text=True, capture_output=True, check=True, env=env,
)
report = json.loads(analysis.stdout)
assert report["os_assessment"]["family"] == "macos", report["os_assessment"]
summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "macos_processes")
assert summary["status"] == "complete" and summary["count"] == 126, summary

request = {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name":"mae_macos_processes","arguments":{"path":image,"max_results":10000}
}}
mcp = subprocess.run(
    [binary,"mcp"], input=json.dumps(request)+"\n", text=True,
    capture_output=True, check=True, env=env,
)
response = json.loads(mcp.stdout)
assert response["id"] == 1, response
verify(response["result"]["structuredContent"])
print("macOS process smoke passed: all 126 Mavericks 10.9.3 Volatility 2 rows match by address, PID, PPID, PGID, UID, GID, and name through CLI and Codex MCP")
PY
