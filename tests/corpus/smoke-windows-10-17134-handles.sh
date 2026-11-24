#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"
reference="$project_dir/tests/corpus/expected-windows-10-17134-pid4-handles.json"
cache_dir="$(mktemp -d "${TMPDIR:-/tmp}/mae-17134-handles-cache.XXXXXX")"
trap 'rm -rf "$cache_dir"' EXIT

# Seed the exact image-matched PDB so the raw-image smoke needs no network.
pdb_id="1E158A6041094205BE17F93E54DD5E511"
pdb_dir="$cache_dir/mae/windows-symbols/$pdb_id"
mkdir -p "$pdb_dir"
cp "$pdb" "$pdb_dir/ntkrnlmp.pdb"

python3 - "$binary" "$image" "$pdb" "$reference" "$cache_dir" <<'PY'
import collections
import hashlib
import json
import os
import subprocess
import sys

binary, image, pdb, reference_path, cache_dir = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))
environment = os.environ.copy()
environment["XDG_CACHE_HOME"] = cache_dir

def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()

assert digest(image) == reference["image_sha256"]
assert digest(pdb) == reference["kernel_pdb_sha256"]

def cli():
    return json.loads(subprocess.run(
        [binary, "windows-handles", image, "--pid", "4", "--max-results", "10000", "--json"],
        text=True, capture_output=True, check=True, env=environment,
    ).stdout)

def mcp():
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "mae_windows_handles", "arguments": {
            "path": image, "pid": 4, "max_results": 10000,
        },
    }}
    response = json.loads(subprocess.run(
        [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
        capture_output=True, check=True, env=environment,
    ).stdout)
    return response["result"]["structuredContent"]

def compare(report, route):
    assert report["status"] == "incomplete", (route, report["status"])
    assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", route
    assert len(report["processes"]) == 1
    process = report["processes"][0]
    assert process["pid"] == reference["pid"]
    assert process["process_name"] == reference["process_name"]
    assert process["status"] == "incomplete", process
    assert process["handle_slots_scanned"] == 5120, process
    assert process["handles_found"] == 3186, process
    assert process["unresolved_objects"] == 30, process
    assert "30 object headers and 23 object types could not be resolved" in process["diagnostic"], process
    assert any("ObHeaderCookie=true ObTypeIndexTable=true" in item
               for item in report["completed_checks"]), report["completed_checks"]

    actual = {row["handle_value"]: row for row in report["handles"]}
    expected = {row[0]: row for row in reference["rows"]}
    assert len(expected) == reference["rows_total"] == 3163
    assert expected.keys() <= actual.keys(), (route, expected.keys() - actual.keys())
    extras = actual.keys() - expected.keys()
    assert len(extras) == 23, (route, len(extras))
    assert all(actual[handle]["object_type"] == "Unknown" for handle in extras)

    for handle, (_handle, body, object_type, access, name) in expected.items():
        row = actual[handle]
        assert row["object_body_virtual_address"] & ((1 << 48) - 1) == body, (route, handle)
        assert row["object_type"] == object_type, (route, handle, row["object_type"], object_type)
        assert row["granted_access"] == access, (route, handle)
        if object_type == "Key":
            path = row["registry_key_path"]
            expected_path = "" if name == "-" else name
            assert path is not None and path.casefold() == expected_path.casefold(), (
                route, handle, path, expected_path
            )

    type_counts = collections.Counter(row["object_type"] for row in actual.values())
    assert type_counts["Unknown"] == 23, (route, type_counts)

for route, report in (("CLI", cli()), ("Codex MCP", mcp())):
    compare(report, route)

print("Windows 10 build 17134 raw-image handle smoke passed through CLI and Codex MCP: "
      "all 3,163 Volatility 3 PID 4 handles match by body address, object type, and access mask; "
      "all 176 Key paths match, and 23 unknown types plus 30 unresolved headers keep status incomplete")
PY
