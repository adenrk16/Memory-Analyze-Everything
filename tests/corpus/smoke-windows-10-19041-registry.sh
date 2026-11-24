#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
reference="${MAE_WIN10_REGISTRY_REFERENCE:-$project_dir/tests/corpus/expected-windows-10-19041-registry-select.json}"

python3 - "$binary" "$image" "$reference" <<'PY'
import hashlib
import json
import os
import pathlib
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))
with open(image, "rb") as stream:
    digest = hashlib.file_digest(stream, "sha256").hexdigest()
assert digest == reference["image_sha256"], (digest, reference["image_sha256"])
pdb_path = pathlib.Path(os.environ.get(
    "MAE_WIN10_REGISTRY_PDB",
    "/home/rayserver/memory/mae-validation/win10-build-19041/ntkrnlmp.pdb",
))
with pdb_path.open("rb") as stream:
    pdb_digest = hashlib.file_digest(stream, "sha256").hexdigest()
assert pdb_digest == reference["pdb_sha256"], (pdb_digest, reference["pdb_sha256"])

def call(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def compare(result):
    assert result["extractor"] == "windows_registry"
    assert result["status"] == "incomplete", result
    assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS"
    keys = [key for key in result["keys"] if key["hive_name"] == reference["hive_name"]]
    assert len(keys) == 1, result
    key = keys[0]
    assert key["path"] == reference["key_path"]
    assert key["values_status"] == "complete", key
    values = {
        value["name"]: int.from_bytes(bytes.fromhex(value["data_hex"]), "little")
        for value in key["values"]
        if value["type_name"] == "REG_DWORD" and value["data_status"] == "read"
    }
    assert values == reference["values"], values
    assert result["hives_considered"] == 6
    assert result["hive_diagnostics"]
    return key

args = [
    "windows-registry", image,
    "--hive", "SYSTEM", "--key", reference["key_path"], "--json",
]
cli_result = call(args)
key = compare(cli_result)
print(
    f"{reference['build']} registry smoke passed: PDB-derived SYSTEM\\Select "
    f"recovered {len(key['values'])} DWORDs; unavailable hive mappings remain incomplete"
)

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_registry", "arguments": {
        "path": image, "hive_name": "SYSTEM", "key_path": reference["key_path"],
    }},
}
mcp = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = mcp["result"]["structuredContent"]
mcp_key = compare(mcp_result)
assert mcp_key["values"] == key["values"]
print("Codex MCP returns the same Windows 10 registry values and incomplete hive diagnostics")
PY
