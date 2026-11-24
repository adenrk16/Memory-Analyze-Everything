#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/WinDump.mem}"
pdb="${2:-/home/rayserver/memory/WinDump_ntkrnlmp.pdb}"
cmdline_reference="$project_dir/tests/corpus/expected-windows-10-cmdline-pid716.json"
modules_reference="$project_dir/tests/corpus/expected-windows-10-dlllist-pid716.json"

python3 - "$mae_binary" "$image" "$pdb" "$cmdline_reference" "$modules_reference" <<'PY'
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary, image, pdb, cmdline_reference, modules_reference = sys.argv[1:]
expected_cmdline = json.loads(pathlib.Path(cmdline_reference).read_text())
expected_modules = json.loads(pathlib.Path(modules_reference).read_text())

# Isolate symbol resolution to the matching public PDB verified for this dump.
cache = tempfile.TemporaryDirectory(prefix="mae-win10-peb-symbol-cache-")
cache_root = pathlib.Path(cache.name) / "mae/windows-symbols/0C9CC659210046EC84231597DADFDB3B1"
cache_root.mkdir(parents=True)
shutil.copy2(pdb, cache_root / "ntkrnlmp.pdb")
env = os.environ.copy()
env["XDG_CACHE_HOME"] = cache.name

def mcp_call(tool, arguments):
    request = {
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    response = json.loads(subprocess.run(
        [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
        check=True, capture_output=True, env=env,
    ).stdout)
    return response["result"]["structuredContent"]

command_lines = mcp_call(
    "mae_windows_command_lines", {"path": image, "pid": expected_cmdline["pid"]}
)
assert command_lines["status"] == "found", command_lines["status"]
assert command_lines["selected_layout"] == "PDB-derived AMD64 EPROCESS", command_lines
assert command_lines["truncated"] is False, command_lines
cmdline_rows = command_lines["command_lines"]
assert len(cmdline_rows) == 1, len(cmdline_rows)
cmdline = cmdline_rows[0]
assert cmdline["pid"] == expected_cmdline["pid"], cmdline
assert cmdline["image_name"].casefold() == expected_cmdline["image_name"].casefold(), cmdline
assert cmdline["command_line"] == expected_cmdline["command_line"], cmdline
assert cmdline["status"] == "found", cmdline

modules = mcp_call(
    "mae_windows_modules", {"path": image, "pid": expected_modules["pid"], "max_results": 1000}
)
assert modules["status"] == "found", modules["status"]
assert modules["selected_layout"] == "PDB-derived AMD64 EPROCESS", modules
assert modules["truncated"] is False, modules
assert len(modules["processes"]) == 1, modules["processes"]
process = modules["processes"][0]
assert process["pid"] == expected_modules["pid"], process
assert process["status"] == "complete", process
assert process["module_count"] == len(expected_modules["modules"]) == 25, process

actual = {
    row["dll_base"]: (row["size_of_image"], row["full_name"].casefold())
    for row in modules["modules"]
}
reference = {
    row["dll_base"]: (row["size_of_image"], row["full_name"].casefold())
    for row in expected_modules["modules"]
}
assert actual == reference, {
    "missing_bases": sorted(hex(base) for base in reference.keys() - actual.keys()),
    "extra_bases": sorted(hex(base) for base in actual.keys() - reference.keys()),
    "metadata_mismatches": [hex(base) for base in reference.keys() & actual.keys()
                            if reference[base] != actual[base]],
}

print(
    "Windows 10 PDB PEB smoke passed through Codex MCP: PID 716 command line "
    "matches Volatility 2.6.1 cmdline; all 25 PEB modules match dlllist by "
    "base, image size, and case-insensitive full path"
)
PY
