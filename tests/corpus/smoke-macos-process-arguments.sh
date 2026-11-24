#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/macos/MacDump.dmp}"
symbol_pack="/home/rayserver/memory/mae-validation/macos/volatility3-mac-symbols.zip"
expected="$project_dir/tests/corpus/expected-macos-mavericks-psaux.json"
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
reference = {row["Pid"]: row for row in expected["rows"]}
temporary = tempfile.TemporaryDirectory(prefix="mae-macos-arguments-symbols-")
root = pathlib.Path(temporary.name)
symbol_directory = root / "symbols" / "macos"
home_directory = root / "home"
symbol_directory.mkdir(parents=True)
home_directory.mkdir()
os.symlink(symbol_pack, symbol_directory / "mac.zip")
env = dict(os.environ, MAE_SYMBOLS_DIR=str(root / "symbols"), HOME=str(home_directory))

def verify(result):
    assert result["extractor"] == "macos_process_arguments", result
    assert result["kernel_banner"].startswith("Darwin Kernel Version 13.2.0:"), result["kernel_banner"]
    actual = {process["pid"]: process for process in result["processes"]}
    assert len(actual) == 126, len(actual)
    assert result["process_count"] == 126
    assert result["status"] == "incomplete", result["limitations"]
    assert result["unavailable_count"] == 2, result["unavailable_count"]
    assert actual[11]["arguments"] == reference[11]["Arguments"] == "/usr/libexec/UserEventAgent (System)"
    assert actual[13]["arguments"] == reference[13]["Arguments"] == "/usr/libexec/taskgated -s"
    assert actual[1]["status"] == "unavailable" and actual[1]["arguments"] is None
    assert actual[720]["status"] == "unavailable" and actual[720]["arguments"] is None

    comparable = [row for pid, row in reference.items() if pid in actual and row["Arguments"]]
    assert len(comparable) == 99, len(comparable)
    assert all(actual[row["Pid"]]["arguments"] == row["Arguments"] for row in comparable)
    # MAE recovered additional readable argv buffers where Volatility 2 returned
    # an empty string; those are recorded as MAE evidence, not parity claims.
    additional = [
        process for pid, process in actual.items()
        if process["arguments"] and reference[pid]["Arguments"] == ""
    ]
    assert len(additional) == 24, len(additional)
    assert 718 in reference and 718 not in actual
    return actual

cli = subprocess.run(
    [binary, "macos-process-arguments", image, "--json"],
    text=True, capture_output=True, check=True, env=env,
)
actual = verify(json.loads(cli.stdout))

analysis = subprocess.run(
    [binary, "analyze", image, "--json"],
    text=True, capture_output=True, check=True, env=env,
)
report = json.loads(analysis.stdout)
summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "macos_process_arguments")
assert summary["status"] == "incomplete" and summary["count"] == 123 and summary["partial_count"] == 2, summary

request = {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name":"mae_macos_process_arguments","arguments":{"path":image,"pid":11}
}}
mcp = subprocess.run(
    [binary,"mcp"], input=json.dumps(request)+"\n", text=True,
    capture_output=True, check=True, env=env,
)
response = json.loads(mcp.stdout)
assert response["id"] == 1, response
filtered = response["result"]["structuredContent"]
assert filtered["status"] == "complete" and filtered["process_count"] == 1, filtered
assert filtered["processes"][0]["arguments"] == reference[11]["Arguments"]
print("macOS process-argument smoke passed: exact arguments for all 99 Volatility-nonempty active rows, plus 24 additional readable argv buffers; two unavailable page walks remain explicit")
PY
