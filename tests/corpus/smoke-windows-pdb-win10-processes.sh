#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/WinDump.mem}"
pdb="${2:-/home/rayserver/memory/WinDump_ntkrnlmp.pdb}"

python3 - "$mae_binary" "$image" "$pdb" <<'PY'
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary, image, pdb = sys.argv[1:]
symbols = json.loads(subprocess.run(
    [binary, "windows-symbols", image, "--pdb", pdb, "--json"],
    check=True, capture_output=True, text=True,
).stdout)
verification = symbols["verification"]
assert verification["matches_image"] is True, verification
assert verification["pdb_guid"] == "0c9cc659-2100-46ec-8423-1597dadfdb3b", verification
assert verification["pdb_original_age"] == 1, verification
assert verification["eprocess_layout"]["pid"] == 736, verification

cache = tempfile.TemporaryDirectory(prefix="mae-win10-symbol-cache-")
cache_root = pathlib.Path(cache.name) / "mae/windows-symbols/0C9CC659210046EC84231597DADFDB3B1"
cache_root.mkdir(parents=True)
shutil.copy2(pdb, cache_root / "ntkrnlmp.pdb")
os.environ["XDG_CACHE_HOME"] = cache.name

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_processes", "arguments": {"path": image}},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    check=True, capture_output=True,
).stdout)
report = response["result"]["structuredContent"]
assert report["status"] == "found", report["status"]
assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
assert report["symbol_source"].endswith("ntkrnlmp.pdb"), report["symbol_source"]
assert len(report["processes"]) == 192, len(report["processes"])
system = [row for row in report["processes"] if row["pid"] == 4 and row["image_name"] == "System"]
assert len(system) == 1, system
assert report["active_list_status"] == "incomplete", report["active_list_status"]
assert report["active_list_count"] == 138, report["active_list_count"]
assert sum(row["active_list_member"] is True for row in report["processes"]) == 138, report
assert sum(row["active_list_member"] is False for row in report["processes"]) == 0, report
assert system[0]["active_list_member"] is True, system[0]
assert report["active_list_diagnostic"], report

filtered_request = {
    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
    "params": {"name": "mae_windows_processes", "arguments": {
        "path": image, "pid": 4,
    }},
}
filtered_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(filtered_request) + "\n", text=True,
    check=True, capture_output=True,
).stdout)
filtered = filtered_response["result"]["structuredContent"]
assert filtered["status"] == "found", filtered
assert filtered["candidate_count"] == 192, filtered["candidate_count"]
assert filtered["process_filter"] == 4, filtered["process_filter"]
assert len(filtered["processes"]) == 1, filtered["processes"]
assert filtered["processes"][0]["pid"] == 4
assert filtered["processes"][0]["active_list_member"] is True
assert filtered["active_list_status"] == "incomplete", filtered["active_list_status"]

analysis = json.loads(subprocess.run(
    [binary, "analyze", image, "--json"], check=True, capture_output=True, text=True,
).stdout)
assert analysis["status"] == "incomplete", analysis["status"]
assert analysis["os_assessment"]["family"] == "windows", analysis["os_assessment"]
process_summary = next(
    item for item in analysis["artifact_summaries"] if item["extractor"] == "windows_processes"
)
assert process_summary["status"] == "found", process_summary
assert process_summary["count"] == 192, process_summary["count"]
assert process_summary["profile_source"].endswith("ntkrnlmp.pdb"), process_summary
assert any("active_list_member=unknown" in example for example in process_summary["examples"]), process_summary["examples"]

summaries = {item["extractor"]: item for item in analysis["artifact_summaries"]}
for extractor, count, partial_count in [
    ("windows_command_lines", 192, 59),
    ("windows_envars", 4010, 59),
    ("windows_modules", 4653, 86),
    ("windows_memory_regions", 18755, 44),
    ("windows_malfind", 32, 15),
    ("windows_handles", 48323, 155),
]:
    summary = summaries[extractor]
    assert summary["status"] == "incomplete", summary
    assert summary["count"] == count, summary
    assert summary["partial_count"] == partial_count, summary
    assert summary["truncated"] is False, summary
    assert summary["profile_source"] == "PDB-derived AMD64 EPROCESS", summary
file_summary = summaries["file_artifacts"]
assert file_summary["status"] == "found", file_summary
assert file_summary["count"] == 5485 and file_summary["truncated"] is False, file_summary

print("Windows 10 PDB smoke passed: Microsoft PDB identity verified; Codex MCP automatically resolved symbols and returned 192 EPROCESS candidates including PID 4; general analysis reports command lines, environments, modules, VADs, malfind, handles, and file-artifact summaries without result-limit truncation; unavailable rows and active-list status remain incomplete")
PY
