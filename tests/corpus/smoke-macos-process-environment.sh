#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/macos/MacDump.dmp}"
symbol_pack="/home/rayserver/memory/mae-validation/macos/volatility3-mac-symbols.zip"
expected="$project_dir/tests/corpus/expected-macos-mavericks-psenv.json"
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
reference = {row["Pid"]: row["Arguments"] for row in expected["rows"]}
temporary = tempfile.TemporaryDirectory(prefix="mae-macos-environment-symbols-")
root = pathlib.Path(temporary.name)
symbol_directory = root / "symbols" / "macos"
home_directory = root / "home"
symbol_directory.mkdir(parents=True)
home_directory.mkdir()
os.symlink(symbol_pack, symbol_directory / "mac.zip")
env = dict(os.environ, MAE_SYMBOLS_DIR=str(root / "symbols"), HOME=str(home_directory))

def verify(result):
    assert result["extractor"] == "macos_process_environment", result
    assert result["source"] == "initial_process_stack", result["source"]
    assert result["kernel_banner"].startswith("Darwin Kernel Version 13.2.0:"), result["kernel_banner"]
    actual = {process["pid"]: process for process in result["processes"]}
    assert len(actual) == 126 and result["process_count"] == 126, len(actual)
    assert result["status"] == "incomplete" and result["unavailable_count"] == 2, result
    assert result["environment_variable_count"] == 773, result["environment_variable_count"]
    assert all(
        variable["user_virtual_address"] > 0
        for process in actual.values()
        for variable in process["environment_variables"]
    )
    assert actual[1]["status"] == "unavailable" and actual[1]["environment_variables"] == []
    assert actual[720]["status"] == "unavailable" and actual[720]["environment_variables"] == []

    def values(pid):
        return [f"{item['name']}={item['value']}" for item in actual[pid]["environment_variables"]]

    assert values(13) == reference[13].split()
    nonempty_reference = [pid for pid, text in reference.items() if text.strip() and pid in actual]
    exact = [pid for pid in nonempty_reference if values(pid) == reference[pid].split()]
    changed = [pid for pid in nonempty_reference if values(pid) != reference[pid].split()]
    additional = [pid for pid, process in actual.items() if values(pid) and not reference.get(pid, "").strip()]
    assert (len(nonempty_reference), len(exact), len(changed), len(additional)) == (99, 50, 49, 24), (
        len(nonempty_reference), len(exact), len(changed), len(additional)
    )
    assert 718 in reference and 718 not in actual
    return actual

cli = subprocess.run(
    [binary, "macos-process-environment", image, "--json"],
    text=True, capture_output=True, check=True, env=env,
)
verify(json.loads(cli.stdout))

analysis = subprocess.run(
    [binary, "analyze", image, "--json"],
    text=True, capture_output=True, check=True, env=env,
)
report = json.loads(analysis.stdout)
summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "macos_process_environment")
assert summary["status"] == "incomplete" and summary["count"] == 773 and summary["partial_count"] == 2, summary
assert any("user_va=0x" in example for example in summary["examples"]), summary["examples"]

request = {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{
    "name":"mae_macos_process_environment","arguments":{"path":image,"pid":13}
}}
mcp = subprocess.run(
    [binary,"mcp"], input=json.dumps(request)+"\n", text=True,
    capture_output=True, check=True, env=env,
)
response = json.loads(mcp.stdout)
assert response["id"] == 1, response
filtered = response["result"]["structuredContent"]
assert filtered["status"] == "complete" and filtered["process_count"] == 1, filtered
assert [f"{item['name']}={item['value']}" for item in filtered["processes"][0]["environment_variables"]] == reference[13].split()
print("macOS environment smoke passed: 50 exact initial-stack environment rows, 24 additional readable process environments, and 49 differences from Volatility's runtime environment values; unavailable pages remain explicit")
PY
