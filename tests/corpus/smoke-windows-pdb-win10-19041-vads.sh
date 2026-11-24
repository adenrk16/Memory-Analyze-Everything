#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-19041/ntkrnlmp.pdb}"
reference="$project_dir/tests/corpus/expected-windows-10-19041-vad-pid1000.json"
malfind_reference="$project_dir/tests/corpus/expected-windows-10-19041-malfind.json"

python3 - "$mae_binary" "$image" "$pdb" "$reference" "$malfind_reference" <<'PY'
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary, image, pdb, reference_path, malfind_reference_path = sys.argv[1:]
image_path = pathlib.Path(image)
pdb_path = pathlib.Path(pdb)
assert hashlib.sha256(image_path.read_bytes()).hexdigest() == (
    "ef92b50aa2ba2f830e3f816eb55ed8d15b0658fdfff0ab7af8adb68f2c8da460"
), "unexpected Windows 10 build 19041 image"
assert hashlib.sha256(pdb_path.read_bytes()).hexdigest() == (
    "13f0deaa9d58c4c58a4abe92ea27920115b9f6169def486194a0f742a0c3569e"
), "unexpected matching kernel PDB"

expected = json.loads(pathlib.Path(reference_path).read_text())
assert expected["pid"] == 1000 and len(expected["regions"]) == 89, expected
expected_malfind = json.loads(pathlib.Path(malfind_reference_path).read_text())
assert len(expected_malfind["candidates"]) == 6, expected_malfind

with tempfile.TemporaryDirectory(prefix="mae-win10-19041-symbol-cache-") as cache:
    symbol_dir = pathlib.Path(cache) / (
        "mae/windows-symbols/167FE94B5641C005AC3036212A01F8DC1"
    )
    symbol_dir.mkdir(parents=True)
    shutil.copy2(pdb_path, symbol_dir / "ntkrnlmp.pdb")
    env = dict(os.environ, XDG_CACHE_HOME=cache)

    symbols = json.loads(subprocess.run(
        [binary, "windows-symbols", image, "--pdb", pdb, "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)["verification"]
    assert symbols["matches_image"] is True, symbols
    assert symbols["pdb_guid"] == "167fe94b-5641-c005-ac30-36212a01f8dc", symbols
    assert symbols["pdb_original_age"] == 1, symbols
    assert symbols["eprocess_layout"]["pid"] == 1088, symbols
    assert symbols["vad_layout"]["source"] == (
        "verified Microsoft kernel PDB type information"
    ), symbols["vad_layout"]

    def check_vads(report):
        assert report["status"] == "found", report["status"]
        assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
        assert report["truncated"] is False, report
        assert len(report["regions"]) == len(expected["regions"]) == 89
        actual = {row["vad_node_virtual_address"]: row for row in report["regions"]}
        wanted = {row["vad_node_virtual_address"]: row for row in expected["regions"]}
        assert actual.keys() == wanted.keys()
        for node, reference in wanted.items():
            row = actual[node]
            for key in (
                "start_address", "end_address", "vad_tag", "protection",
                "private_memory", "mapped_file_name",
            ):
                assert row[key] == reference[key], (
                    hex(node), key, row[key], reference[key]
                )
        assert sum(row["mapped_file_name"] is not None for row in actual.values()) == 32
        process = next(row for row in report["processes"] if row["pid"] == expected["pid"])
        assert process["process_image_name"] == expected["process_image_name"], process
        assert process["status"] == "complete", process
        assert process["region_count"] == 89, process

    cli = json.loads(subprocess.run(
        [binary, "windows-memory-regions", image, "--pid", str(expected["pid"]),
         "--max-results", "1000", "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)
    check_vads(cli)

    def call_mcp(name, arguments, request_id):
        request = {
            "jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        response = json.loads(subprocess.run(
            [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
            capture_output=True, check=True, env=env,
        ).stdout)
        return response["result"]["structuredContent"]

    processes = call_mcp("mae_windows_processes", {"path": image}, 1)
    assert processes["status"] == "found", processes["status"]
    assert len(processes["processes"]) == 123, len(processes["processes"])
    assert processes["active_list_status"] == "complete", processes
    assert processes["active_list_count"] == 120, processes

    mcp_vads = call_mcp("mae_windows_memory_regions", {
        "path": image, "pid": expected["pid"], "max_results": 1000,
    }, 2)
    check_vads(mcp_vads)

    def check_malfind(report):
        assert report["status"] == "incomplete", report["status"]
        assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
        assert report["truncated"] is False, report
        assert report["executable_write_vads"] == 30, report
        assert report["unreadable_or_bounded_vads"] == 24, report
        actual = {
            (row["pid"], row["start_address"]): row
            for row in report["candidates"]
        }
        for reference in expected_malfind["candidates"]:
            key = (reference["pid"], reference["start_address"])
            assert key in actual, key
            row = actual[key]
            for field in (
                "process_image_name", "protection", "vad_tag", "private_memory",
            ):
                assert row[field] == reference[field], (
                    key, field, row[field], reference[field]
                )
            assert row["data_hex"].startswith(reference["sample_prefix_hex"]), key

    cli_malfind = json.loads(subprocess.run(
        [binary, "windows-malfind", image, "--max-results", "1000", "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)
    check_malfind(cli_malfind)
    mcp_malfind = call_mcp("mae_windows_malfind", {
        "path": image, "max_results": 1000,
    }, 3)
    check_malfind(mcp_malfind)

print(
    "Windows 10 build 19041 PDB VAD smoke passed through CLI and Codex MCP: "
    "all 89 msedge.exe PID 1000 VAD nodes, ranges, tags, protections, private flags, "
    "and 32 mapped filenames match Volatility 3 Framework 2.28.2; all six readable "
    "Volatility malfind rows match, with 24 unavailable candidates retained as partial; "
    "the active process list closes with 120 entries"
)
PY
