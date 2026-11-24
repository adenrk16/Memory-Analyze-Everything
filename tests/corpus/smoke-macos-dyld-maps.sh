#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/macos/MacDump.dmp}"
symbol_pack="/home/rayserver/memory/mae-validation/macos/volatility3-mac-symbols.zip"
expected="$project_dir/tests/corpus/expected-macos-mavericks-dyld-maps.json"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_image_sha256="fc9d0123ec2d7411e0656b43540929ee63968e093140ecce2c91693b77f234ab"
expected_pack_sha256="fd12c8338724b175b0c5765af3313328b700ad53de4a00b4aa50e9a8bcef9129"
[[ "$(sha256sum "$image" | awk '{print $1}')" == "$expected_image_sha256" ]]
[[ "$(sha256sum "$symbol_pack" | awk '{print $1}')" == "$expected_pack_sha256" ]]

python3 - "$mae_binary" "$image" "$symbol_pack" "$expected" <<'PY'
import json
import os
import pathlib
import subprocess
import sys
import tempfile

binary, image, symbol_pack, expected_path = sys.argv[1:]
expected = json.load(open(expected_path))
assert expected["source"] == "Volatility Foundation Volatility Framework 2.6.1 mac_dyld_maps"
temporary = tempfile.TemporaryDirectory(prefix="mae-macos-dyld-symbols-")
root = pathlib.Path(temporary.name)
symbol_directory = root / "symbols" / "macos"
home_directory = root / "home"
symbol_directory.mkdir(parents=True)
home_directory.mkdir()
os.symlink(symbol_pack, symbol_directory / "mac.zip")
env = dict(os.environ, MAE_SYMBOLS_DIR=str(root / "symbols"), HOME=str(home_directory))

def call_cli(*args):
    return subprocess.run([binary, *args], text=True, capture_output=True, check=True, env=env)

def verify(report):
    assert report["extractor"] == "macos_dyld_maps", report
    assert report["kernel_banner"].startswith("Darwin Kernel Version 13.2.0:"), report["kernel_banner"]
    assert report["process_count"] == 126, report["process_count"]
    rows = [
        (process["pid"], image["image_load_address"], image["image_file_path"])
        for process in report["processes"]
        for image in process["images"]
        if image["image_file_path"] is not None
    ]
    assert report["image_count"] == 14318, report["image_count"]
    active_pids = {process["pid"] for process in report["processes"]}
    reference = {
        (row["pid"], row["image_load_address"], row["image_file_path"])
        for row in expected["rows"]
        if row["pid"] in active_pids
    }
    observed = set(rows)
    assert len(expected["rows"]) == len(reference) == 11634
    assert len(observed & reference) == 11625, len(observed & reference)
    assert len(reference - observed) == 9, len(reference - observed)
    assert len(observed - reference) == 2692, len(observed - reference)
    assert report["status"] == "incomplete" and report["partial_count"] == 4, report
    return report

cli = json.loads(call_cli("macos-dyld-maps", image, "--json").stdout)
verify(cli)

filtered = json.loads(call_cli("macos-dyld-maps", image, "--pid", "13", "--json").stdout)
process = filtered["processes"][0]
assert filtered["process_count"] == 1 and process["pid"] == 13
assert process["status"] == "complete" and process["declared_image_count"] == 76
actual = [(item["image_load_address"], item["image_file_path"]) for item in process["images"]]
reference = [
    (row["image_load_address"], row["image_file_path"])
    for row in expected["rows"]
    if row["pid"] == 13
]
assert len(reference) == 76 and actual == reference
assert actual[0] == (0x10fe42000, "/usr/libexec/taskgated")

analysis = json.loads(call_cli("analyze", image, "--json").stdout)
summary = next(item for item in analysis["artifact_summaries"] if item["extractor"] == "macos_dyld_maps")
assert summary["count"] == 14318 and summary["partial_count"] == 4 and summary["status"] == "incomplete", summary

request = {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name":"mae_macos_dyld_maps","arguments":{"path":image,"pid":13}
}}
mcp = subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True,env=env)
response = json.loads(mcp.stdout)
assert response["id"] == 1, response
mcp_result = response["result"]["structuredContent"]
assert mcp_result["process_count"] == 1 and mcp_result["image_count"] == 76, mcp_result
assert [(item["image_load_address"], item["image_file_path"]) for item in mcp_result["processes"][0]["images"]] == reference
print("macOS dyld smoke passed: all 76 PID 13 images match Volatility, 11,625 full-capture rows match, nine references are unavailable, and 2,692 additional images are retained")
PY
