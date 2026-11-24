#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"
reference="$project_dir/tests/corpus/expected-windows-10-17134-threads.json"
cache_dir="$(mktemp -d "${TMPDIR:-/tmp}/mae-17134-threads-cache.XXXXXX")"
trap 'rm -rf "$cache_dir"' EXIT

pdb_id="1E158A6041094205BE17F93E54DD5E511"
pdb_dir="$cache_dir/mae/windows-symbols/$pdb_id"
mkdir -p "$pdb_dir"
cp "$pdb" "$pdb_dir/ntkrnlmp.pdb"

python3 - "$binary" "$image" "$pdb" "$reference" "$cache_dir" <<'PY'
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
        [binary, "windows-threads", image, "--max-results", "100000", "--json"],
        text=True, capture_output=True, check=True, env=environment,
    ).stdout)

def mcp():
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "mae_windows_threads", "arguments": {
            "path": image, "max_results": 100000,
        },
    }}
    response = json.loads(subprocess.run(
        [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
        capture_output=True, check=True, env=environment,
    ).stdout)
    return response["result"]["structuredContent"]

def compare(report, route):
    assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", route
    assert report["status"] == "incomplete" and report["list_status"] == "incomplete", route
    assert not report["truncated"], route
    assert len(report["process_lists"]) == 157, len(report["process_lists"])
    assert sum(row["status"] == "complete" for row in report["process_lists"]) == 112
    assert sum(row["status"] == "incomplete" for row in report["process_lists"]) == 45

    expected = {tuple(row[:3]): row for row in reference["rows"]}
    actual = {}
    cid_mismatch_rows = []
    for row in report["threads"]:
        assert row["thread_virtual_address"] is not None
        assert row["active_process_thread_list_member"] is True
        assert row["process_list_process_id"] is not None
        assert isinstance(row["cid_matches_process_list"], bool)
        assert isinstance(row["thread_list_links_valid"], bool)
        if not row["cid_matches_process_list"]:
            cid_mismatch_rows.append(row)
            continue
        key = (row["thread_virtual_address"] & ((1 << 48) - 1),
               row["process_id"], row["thread_id"])
        assert key not in actual, (route, key)
        actual[key] = row
    assert actual.keys() <= expected.keys(), (route, actual.keys() - expected.keys())
    assert len(expected) == reference["unique_rows"] == 1545
    assert reference["rows_total"] == 1707
    assert len(report["threads"]) == reference["mae_rows"]
    assert len(actual) == reference["mae_matches"]
    assert len(actual.keys() & expected.keys()) == reference["mae_matches"]
    assert len(expected.keys() - actual.keys()) == reference["volatility_rows_unrecovered"]
    assert len(cid_mismatch_rows) == reference["mae_cid_mismatch_rows"]
    assert sum(row["process_id"] == 0 or row["thread_id"] == 0 or row["thread_id"] > 1_000_000
               for row in cid_mismatch_rows) == reference["mae_cid_mismatch_invalid_values"]

    for key, row in actual.items():
        _offset, _pid, _tid, start_address, win32_start_address = expected[key]
        assert row["start_address"] & ((1 << 48) - 1) == start_address, (route, key)
        if win32_start_address is not None:
            assert row["win32_start_address"] is not None
            assert row["win32_start_address"] & ((1 << 48) - 1) == win32_start_address, (route, key)
        assert row["file_offset"] == row["physical_address"]

for route, report in (("CLI", cli()), ("Codex MCP", mcp())):
    compare(report, route)

print(f"Windows 10 build 17134 PDB thread smoke passed through CLI and Codex MCP: "
      f"{reference['mae_matches']} rows match Volatility 3 by ETHREAD address, PID/TID, StartAddress, "
      f"and Win32StartAddress; {reference['mae_cid_mismatch_rows']} CID/list anomalies are retained "
      f"with explicit incomplete evidence; {reference['volatility_rows_unrecovered']} reference rows "
      "remain unavailable")
PY
