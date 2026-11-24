#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
win7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"

python3 - "$mae_binary" "$win7_image" "$xp_image" "$project_dir/tests/corpus/expected-windows-7-auditpol.json" "$project_dir/tests/corpus/expected-cridex-xp-auditpol.json" <<'PY'
import json, subprocess, sys

binary, win7, xp, expected_win7_path, expected_xp_path = sys.argv[1:]
expected = [json.load(open(expected_win7_path)), json.load(open(expected_xp_path))]

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(image, reference):
    report = call(["windows-auditpol", image, "--json"])
    assert report["status"] == "found", report
    assert report["selected_layout"] == reference["layout"]
    assert report["hives_considered"] == 1 and len(report["policies"]) == 1, report
    policy = report["policies"][0]
    assert policy["registry_key_path"] == "Policy\\PolAdtEv"
    assert policy["status"] == "decoded"
    assert policy["enabled"] == reference["enabled"]
    actual = {setting["name"]: setting["code"] for setting in policy["settings"]}
    assert actual == reference["settings"], (actual, reference["settings"])
    assert policy["trailing_data_hex"]
    key = call(["windows-registry", image, "--hive", "SECURITY", "--key", "Policy\\PolAdtEv", "--json"])
    assert len(key["keys"]) == 1
    default_value = next(value for value in key["keys"][0]["values"] if value["name"] == "(Default)")
    assert default_value["type_name"] == "REG_NONE"
    assert default_value["data_hex"] == policy["raw_data_hex"]
    return report

win7_report = compare(win7, expected[0])
xp_report = compare(xp, expected[1])
assert win7_report["registry_scan_status"] == "incomplete"
assert xp_report["registry_scan_status"] == "incomplete"

analysis = call(["analyze", win7, "--json"])
summary = next(item for item in analysis["artifact_summaries"] if item["extractor"] == "windows_auditpol")
assert summary["status"] == "found" and summary["count"] == 1 and summary["partial_count"] == 0

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_auditpol", "arguments":{"path":xp}}}
response = json.loads(subprocess.run([binary, "mcp"], input=json.dumps(request)+"\n", text=True, capture_output=True, check=True).stdout)
mcp_report = response["result"]["structuredContent"]
assert mcp_report["status"] == "found" and mcp_report["policies"][0]["settings"] == xp_report["policies"][0]["settings"]

print("Windows auditpol smoke passed: all Win7/XP categories match recorded Volatility 2.6.1 settings; raw registry value parity, analysis summary, and Codex MCP pass")
PY
