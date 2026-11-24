#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
win10_image="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
win10_fixture="$project_dir/tests/corpus/expected-windows-10-17134-registry-select.json"

python3 - "$mae_binary" "$image" "$win10_image" "$win10_fixture" <<'PY'
import hashlib, json, os, pathlib, subprocess, sys, tempfile

binary, image, win10_image, win10_fixture = sys.argv[1:]
with tempfile.TemporaryDirectory(prefix="mae-windows-symbols-") as cache:
    env = dict(os.environ, XDG_CACHE_HOME=cache)
    result = json.loads(subprocess.run(
        [binary, "processes", image, "--max-results", "1000", "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)
    assert result["status"] == "found", result
    assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert len(result["processes"]) == 164
    system = next(process for process in result["processes"] if process["pid"] == 4)
    assert system["directory_table_base"] & ~0xfff == 0x1ae000
    assert result["active_list_status"] == "complete" and result["active_list_count"] == 160
    pdb_path = pathlib.Path(result["symbol_source"])
    assert pdb_path.is_file() and cache in str(pdb_path)
    digest = hashlib.sha256(pdb_path.read_bytes()).hexdigest()
    assert digest == "96b607fbcb2151fdb5123215b8190dd0f398067c90eddca37e22d2d294e154ab"
    assert not list(pathlib.Path(cache).rglob("*.part"))

    request = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "mae_windows_processes", "arguments": {
            "path": image, "max_results": 1000,
        }},
    }
    mcp_response = json.loads(subprocess.run(
        [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
        capture_output=True, check=True, env=env,
    ).stdout)
    mcp_result = mcp_response["result"]["structuredContent"]
    assert mcp_result["status"] == "found"
    assert len(mcp_result["processes"]) == 164
    assert mcp_result["symbol_source"] == str(pdb_path)
    assert mcp_result["active_list_status"] == "complete"
    assert mcp_result["active_list_count"] == 160

fixture = json.load(open(win10_fixture, encoding="utf-8"))
with tempfile.TemporaryDirectory(prefix="mae-win10-17134-symbols-") as cache:
    env = dict(os.environ, XDG_CACHE_HOME=cache)
    result = json.loads(subprocess.run(
        [binary, "windows-registry", win10_image, "--hive", "SYSTEM", "--key", "Select", "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)
    key = next(row for row in result["keys"] if row["hive_name"] == fixture["hive_name"])
    values = {
        value["name"]: int.from_bytes(bytes.fromhex(value["data_hex"]), "little")
        for value in key["values"]
    }
    assert values == fixture["values"], values
    assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    assert result["status"] == "incomplete"
    downloaded_hashes = {
        hashlib.sha256(path.read_bytes()).hexdigest()
        for path in pathlib.Path(cache).rglob("*.pdb")
    }
    assert fixture["pdb_sha256"] in downloaded_hashes, downloaded_hashes
    assert not list(pathlib.Path(cache).rglob("*.part"))

print("Windows PDB auto-resolution smokes passed: Win11 process CLI/MCP and Windows 10 build 17134 registry CLI fetched and verified symbols in isolated caches")
PY
