#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/WinDump.mem}"
pdb="${2:-/home/rayserver/memory/WinDump_ntkrnlmp.pdb}"
expected="$project_dir/tests/corpus/expected-windows-10-vadinfo-pid716.json"

python3 - "$mae_binary" "$image" "$pdb" "$expected" <<'PY'
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary, image, pdb, expected_path = sys.argv[1:]
expected = json.loads(pathlib.Path(expected_path).read_text())

# Keep this smoke independent of the machine's shared symbol cache. The MCP
# request resolves the PDB by the image's verified CodeView identity.
cache = tempfile.TemporaryDirectory(prefix="mae-win10-vad-symbol-cache-")
cache_root = pathlib.Path(cache.name) / "mae/windows-symbols/0C9CC659210046EC84231597DADFDB3B1"
cache_root.mkdir(parents=True)
shutil.copy2(pdb, cache_root / "ntkrnlmp.pdb")
env = os.environ.copy()
env["XDG_CACHE_HOME"] = cache.name
request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {
        "name": "mae_windows_memory_regions",
        "arguments": {"path": image, "pid": expected["pid"], "max_results": 1000},
    },
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    check=True, capture_output=True, env=env,
).stdout)
report = response["result"]["structuredContent"]

actual = {
    row["start_address"]: (
        row["vad_node_virtual_address"], row["end_address"], row["vad_tag"],
        row["protection"], row["vad_type"],
    )
    for row in report["regions"]
}
reference = {
    int(row["start"], 16): (
        int(row["node"], 16), int(row["end"], 16), row["tag"],
        row["protection"], row["vad_type"],
    )
    for row in expected["regions"]
}
assert len(actual) == len(reference) == 52, (len(actual), len(reference))
assert actual == reference, {
    "missing": sorted(hex(start) for start in reference.keys() - actual.keys()),
    "extra": sorted(hex(start) for start in actual.keys() - reference.keys()),
    "mismatched": [hex(start) for start in reference.keys() & actual.keys()
                   if reference[start] != actual[start]],
}
assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
assert report["status"] == "incomplete", report["status"]
assert len(report["processes"]) == 1, report["processes"]
process = report["processes"][0]
assert process["pid"] == expected["pid"], process
assert process["status"] == "incomplete", process["status"]
assert "unexpected balanced-tree parent" in process["detail"], process["detail"]
assert any(
    "VAD layout source: verified Microsoft kernel PDB type information" in check
    for check in report["completed_checks"]
), report["completed_checks"]

print(
    "Windows 10 PDB VAD smoke passed through Codex MCP: all 52 PID 716 VADs "
    "match Volatility 2.6.1 node/range/tag/protection/type evidence; the "
    "inconsistent parent backlink remains explicitly incomplete"
)
PY
