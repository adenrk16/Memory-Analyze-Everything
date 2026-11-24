#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
win11_image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
win10_image="${2:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
win11_reference="$project_dir/tests/corpus/expected-windows-11-pid4-key-handles.json"
win10_reference="$project_dir/tests/corpus/expected-windows-10-19041-pid4-key-handles.json"

python3 - "$mae_binary" "$win11_image" "$win11_reference" "$win10_image" "$win10_reference" <<'PY'
import hashlib
import json
import subprocess
import sys

binary, win11_image, win11_reference_path, win10_image, win10_reference_path = sys.argv[1:]

def cli(image):
    return json.loads(subprocess.run(
        [binary, "windows-handles", image, "--pid", "4", "--max-results", "10000", "--json"],
        text=True, capture_output=True, check=True,
    ).stdout)

def mcp(image):
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "mae_windows_handles", "arguments": {
            "path": image, "pid": 4, "max_results": 10000,
        }},
    }
    response = json.loads(subprocess.run(
        [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
        capture_output=True, check=True,
    ).stdout)
    return response["result"]["structuredContent"]

def compare(result, reference, route, expected_unresolved, expected_unknown):
    assert result["status"] in ("found", "incomplete"), (route, result["status"])
    assert len(result["processes"]) == 1
    process = result["processes"][0]
    assert process["pid"] == reference["pid"]
    assert process["process_name"] == reference["process_name"]
    unknown_types = sum(row["object_type"] == "Unknown" for row in result["handles"])
    assert process["unresolved_objects"] == expected_unresolved, process
    assert unknown_types == expected_unknown, unknown_types
    partial = process["unresolved_objects"] > 0 or unknown_types > 0
    assert process["status"] == ("incomplete" if partial else "complete"), process
    assert result["status"] == ("incomplete" if partial else "found"), result["status"]
    assert bool(process["diagnostic"]) == partial, process
    actual = {
        row["handle_value"]: row
        for row in result["handles"]
        if row["object_type"] == "Key"
    }
    expected = {row["handle_value"]: row for row in reference["handles"]}
    assert set(actual) == set(expected), (
        route, set(expected) - set(actual), set(actual) - set(expected)
    )
    readable_paths = 0
    for handle, expected_row in expected.items():
        row = actual[handle]
        path = row["registry_key_path"]
        assert path is not None, (route, handle, row)
        readable_paths += bool(path)
        assert path.casefold() == expected_row["registry_key_path"].casefold(), (
            route, handle, path, expected_row["registry_key_path"]
        )
        assert row["granted_access"] == expected_row["granted_access"], (route, handle)
        assert row["object_body_virtual_address"] & ((1 << 48) - 1) == expected_row["object_address"], (
            route, handle, hex(row["object_body_virtual_address"]), hex(expected_row["object_address"])
        )
    assert len(actual) == reference["key_handle_count"]
    assert readable_paths == reference["readable_path_count"]

def verify_case(image, reference_path, version, expected_unresolved, expected_unknown):
    reference = json.load(open(reference_path, encoding="utf-8"))
    digest = hashlib.sha256()
    with open(image, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == reference["image_sha256"], digest.hexdigest()
    for route, result in (("CLI", cli(image)), ("Codex MCP", mcp(image))):
        compare(result, reference, f"{version} {route}", expected_unresolved, expected_unknown)
    print(
        f"Windows {version} PDB Key-handle smoke passed through CLI and Codex MCP: "
        f"all {reference['key_handle_count']} PID 4 Key handles match Volatility 3 "
        f"by body address, handle, access mask, and registry path; "
        f"{reference['readable_path_count']} paths are readable and the root key is empty; "
        f"status is {'incomplete' if expected_unresolved or expected_unknown else 'found'} "
        f"with {expected_unresolved} unresolved headers and {expected_unknown} unknown types"
    )

verify_case(win11_image, win11_reference_path, "11 24H2 build 26100", 45, 16)
verify_case(win10_image, win10_reference_path, "10 build 19041", 32, 0)
PY
