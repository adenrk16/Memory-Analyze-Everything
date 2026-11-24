#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected_win7="$project_dir/tests/corpus/expected-windows-7-registry-currentversion.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-registry-currentversion.json"

python3 - "$mae_binary" "$windows7_image" "$expected_win7" "$xp_image" "$expected_xp" <<'PY'
import json, subprocess, sys

binary, win7, expected_win7, xp, expected_xp = sys.argv[1:]
key_path = "Microsoft\\Windows NT\\CurrentVersion"

def call(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

def compare(image, fixture_path, layout, hive_filter):
    expected = json.load(open(fixture_path))
    actual = call(["windows-registry", image, "--hive", hive_filter, "--key", key_path, "--json"])
    assert actual["status"] in ("found", "incomplete") and not actual["truncated"], actual
    assert actual["selected_layout"] == layout
    if layout == "Windows XP SP3 x86":
        assert "validated XP paging mode: PAE" in actual["completed_checks"], actual["completed_checks"]
    assert actual["hives_considered"] == 1
    assert len(actual["keys"]) == 1, actual
    key = actual["keys"][0]
    assert key["path"] == key_path
    assert key["subkeys_status"] == "complete" and key["values_status"] == "complete", key
    assert not key["unreadable_subkey_cells"] and not key["diagnostics"], key
    assert set(key["subkeys"]) == set(expected["subkeys"])
    assert len(key["subkeys"]) == len(expected["subkeys"])

    values = {value["name"]: value for value in key["values"]}
    assert set(values) == {value["name"] for value in expected["values"]}
    for reference in expected["values"]:
        value = values[reference["name"]]
        assert value["type_name"] == reference["type"]
        assert value["data_status"] == "read", value
        if reference["type"] == "REG_BINARY":
            assert value["data_hex"] == reference["data_hex"], reference["name"]
            assert value["data_length"] == reference["data_length"]
        elif reference["type"] == "REG_DWORD":
            assert value["data_display"].split(" ")[0] == reference["data_display"]
        elif reference["type"] in ("REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ"):
            assert value["data_display"] == reference["data_display"], (reference["name"], reference["data_display"], value["data_display"])
    return actual, key

win7_result, win7_key = compare(win7, expected_win7, "Windows 6.1.7601 x64", "SOFTWARE")
xp_result, xp_key = compare(xp, expected_xp, "Windows XP SP3 x86", "software")
for image, key, layout, expected_count in ((win7, win7_key, "Windows 6.1.7601 x64", 73), (xp, xp_key, "Windows XP SP3 x86", 55)):
    recursive = call(["windows-registry", image, "--hive", "SOFTWARE", "--key", key_path, "--max-depth", "1", "--max-results", "100", "--json"])
    expected_paths = {key_path} | {key_path + "\\" + name for name in key["subkeys"]}
    assert recursive["selected_layout"] == layout and recursive["max_depth"] == 1
    assert recursive["depth_limited"] and recursive["status"] == "incomplete", recursive
    assert not recursive["truncated"] and len(recursive["keys"]) == expected_count + 1, recursive
    assert {row["path"] for row in recursive["keys"]} == expected_paths
    assert all(row["values_status"] == "complete" for row in recursive["keys"])
    recursive_two = call(["windows-registry", image, "--hive", "SOFTWARE", "--key", key_path, "--max-depth", "2", "--max-results", "1000", "--json"])
    paths_two = {row["path"] for row in recursive_two["keys"]}
    assert recursive_two["max_depth"] == 2 and not recursive_two["truncated"]
    assert len(paths_two) > len(expected_paths) and recursive_two["depth_limited"]
    assert all(path == key_path or path.rsplit("\\", 1)[0] in paths_two for path in paths_two)
    assert all(path == key_path or path[len(key_path):].count("\\") <= 2 for path in paths_two)
limited_depth = call(["windows-registry", win7, "--hive", "SOFTWARE", "--key", key_path, "--max-depth", "1", "--max-results", "10", "--json"])
assert limited_depth["truncated"] and len(limited_depth["keys"]) == 10, limited_depth
assert xp_result["page_frame_source"] == "flat VMware file-offset hypothesis; physical map unavailable"
assert next(value for value in win7_key["values"] if value["name"] == "RegisteredOwner")["data_display"] == "Jaffa"
assert next(value for value in xp_key["values"] if value["name"] == "RegisteredOwner")["data_display"] == "Accounting_12"
limited = call(["windows-registry", xp, "--max-results", "1", "--json"])
assert limited["truncated"] and len(limited["keys"]) == 1, limited

analysis = call(["analyze", win7, "--json"])
summary = next(row for row in analysis["artifact_summaries"] if row["extractor"] == "windows_registry")
assert summary["status"] in ("found", "incomplete") and summary["count"] > 0, summary

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_windows_registry", "arguments":{"path":xp, "hive_name":"software", "key_path":key_path, "max_depth":1}}}
response = json.loads(subprocess.run([binary, "mcp"], input=json.dumps(request)+"\n", text=True, capture_output=True, check=True).stdout)
mcp_result = response["result"]["structuredContent"]
assert mcp_result["status"] in ("found", "incomplete") and mcp_result["keys"][0]["path"] == key_path
assert mcp_result["keys"][0]["subkeys_status"] == "complete" and mcp_result["keys"][0]["values_status"] == "complete"
assert mcp_result["max_depth"] == 1 and mcp_result["depth_limited"] and len(mcp_result["keys"]) == 56
assert next(value for value in mcp_result["keys"][0]["values"] if value["name"] == "ProductName")["data_display"] == "Microsoft Windows XP"

print("Windows registry smoke passed: Win7/XP CurrentVersion subkeys and values match Volatility 2; recursive depth, result limits, binary data, analysis summary, XP disclosure, and Codex MCP pass")
PY
