#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"
vad_reference="$project_dir/tests/corpus/expected-windows-10-17134-vad-pid8560.json"
malfind_reference="$project_dir/tests/corpus/expected-windows-10-17134-malfind.json"

python3 - "$mae_binary" "$image" "$pdb" "$vad_reference" "$malfind_reference" <<'PY'
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary, image, pdb, vad_reference, malfind_reference = sys.argv[1:]
image_path = pathlib.Path(image)
pdb_path = pathlib.Path(pdb)
assert hashlib.sha256(image_path.read_bytes()).hexdigest() == (
    "a18fff858422bc3957a71d242bb1776fff6d177281ff4bc6f86be5fb798e411b"
), "unexpected Windows 10 build 17134 image"
assert hashlib.sha256(pdb_path.read_bytes()).hexdigest() == (
    "d21c5db2b980e5670413c22c6bb7d8c02d1fb3ad73fa30b50c817ae3797e93eb"
), "unexpected matching kernel PDB"

expected_vads = json.loads(pathlib.Path(vad_reference).read_text())
expected_malfind = json.loads(pathlib.Path(malfind_reference).read_text())

with tempfile.TemporaryDirectory(prefix="mae-win10-17134-vad-cache-") as cache:
    symbol_dir = pathlib.Path(cache) / (
        "mae/windows-symbols/1E158A6041094205BE17F93E54DD5E511"
    )
    symbol_dir.mkdir(parents=True)
    shutil.copy2(pdb_path, symbol_dir / "ntkrnlmp.pdb")
    env = dict(os.environ, XDG_CACHE_HOME=cache)

    symbols = json.loads(subprocess.run(
        [binary, "windows-symbols", image, "--pdb", pdb, "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)["verification"]
    vad_layout = symbols["vad_layout"]
    assert symbols["matches_image"] is True, symbols
    assert vad_layout["source"] == "verified Microsoft kernel PDB type information"
    assert vad_layout["mem_commit_flags"] == 52, vad_layout
    assert vad_layout["mem_commit_bit"] == 31, vad_layout
    assert vad_layout["commit_charge"] == 52, vad_layout
    assert vad_layout["commit_charge_mask"] == 0x7fffffff, vad_layout

    def check_vads(report):
        assert report["status"] == "incomplete", report["status"]
        assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
        assert report["truncated"] is False, report["truncated"]
        rows = report["regions"]
        assert len(rows) == 157, len(rows)
        actual = {row["vad_node_virtual_address"]: row for row in rows}
        expected = {row["vad_node_virtual_address"]: row
                    for row in expected_vads["regions"]}
        assert actual.keys() == expected.keys()
        for node, reference in expected.items():
            row = actual[node]
            for key in (
                "start_address", "end_address", "vad_tag", "protection_code",
                "vad_type", "private_memory",
            ):
                assert row[key] == reference[key], (hex(node), key, row[key], reference[key])
            expected_name = reference["mapped_file_name"]
            actual_name = row["mapped_file_name"]
            if expected_name is None:
                assert actual_name is None, (hex(node), actual_name)
            else:
                assert actual_name is not None, hex(node)
                assert expected_name.lower().endswith(actual_name.lower()), (
                    hex(node), actual_name, expected_name
                )
        assert sum(row["mapped_file_name"] is not None for row in rows) == 96
        process = next(item for item in report["processes"] if item["pid"] == 8560)
        assert process["status"] == "incomplete", process
        assert process["region_count"] == 157, process
        assert "unexpected balanced-tree parent" in process["detail"], process

    cli_vads = json.loads(subprocess.run(
        [binary, "windows-memory-regions", image, "--pid", "8560",
         "--max-results", "1000", "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)
    check_vads(cli_vads)

    def call_mcp(name, arguments):
        request = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        response = json.loads(subprocess.run(
            [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
            capture_output=True, check=True, env=env,
        ).stdout)
        return response["result"]["structuredContent"]

    mcp_vads = call_mcp("mae_windows_memory_regions", {
        "path": image, "pid": 8560, "max_results": 1000,
    })
    check_vads(mcp_vads)

    malfind = call_mcp("mae_windows_malfind", {"path": image, "max_results": 1000})
    assert malfind["status"] == "incomplete", malfind["status"]
    assert malfind["selected_layout"] == "PDB-derived AMD64 EPROCESS", malfind
    assert malfind["executable_write_vads"] == 5, malfind
    assert malfind["unreadable_or_bounded_vads"] == 3, malfind
    assert len(malfind["candidates"]) == 5, len(malfind["candidates"])
    expected_hits = {
        (row["pid"], row["start_address"]): row
        for row in expected_malfind["candidates"]
    }
    actual_hits = {
        (row["pid"], row["start_address"]): row
        for row in malfind["candidates"]
    }
    assert expected_hits.keys() <= actual_hits.keys()
    for key, reference in expected_hits.items():
        row = actual_hits[key]
        assert row["process_image_name"] == reference["process_image_name"]
        assert row["data_hex"].startswith(reference["sample_prefix_hex"]), key
    assert sum(row["content_status"] == "partially_unavailable"
               for row in malfind["candidates"]) == 3

print("Windows 10 build 17134 PDB VAD smoke passed through CLI and Codex MCP: all 157 VAD ranges, protections, types, and 96 readable mapped names match Volatility 2.6.1; the malformed backlink remains explicitly incomplete; PDB-derived malfind matches both Volatility executable-write candidates and retains three unreadable candidates as partial")
PY
