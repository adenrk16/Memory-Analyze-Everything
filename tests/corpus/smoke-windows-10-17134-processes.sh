#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
reference="$project_dir/tests/corpus/expected-windows-10-17134-processes.json"

python3 - "$binary" "$image" "$reference" <<'PY'
import hashlib
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))
digest = hashlib.sha256()
with open(image, "rb") as source:
    for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
        digest.update(chunk)
assert digest.hexdigest() == reference["image_sha256"], digest.hexdigest()

def compare(report):
    assert report["status"] == "found", report["status"]
    assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
    assert report["active_list_status"] in ("complete", "incomplete"), report
    assert report["active_list_count"] == len(reference["rows"]), report["active_list_count"]
    if report["active_list_status"] == "incomplete":
        assert report["active_list_diagnostic"], report
    active = [row for row in report["processes"] if row["active_list_member"] is True]
    actual = {row["pid"]: row for row in active}
    expected = {row["pid"]: row for row in reference["rows"]}
    assert len(active) == len(expected), (len(active), len(expected))
    assert actual.keys() == expected.keys(), (
        f"PID sets differ: missing={expected.keys() - actual.keys()}, "
        f"extra={actual.keys() - expected.keys()}"
    )
    for pid, reference_row in expected.items():
        row = actual[pid]
        assert row["image_name"] == reference_row["name"], (pid, row, reference_row)
        assert row["parent_pid"] == reference_row["ppid"], (pid, row, reference_row)
        assert row["kernel_virtual_address"] == reference_row["offset"], (
            pid, hex(row["kernel_virtual_address"] or 0), hex(reference_row["offset"])
        )
    assert actual[8560]["image_name"] == "svchost.exe"
    assert actual[8560]["parent_pid"] == 4824
    assert any("through PID 4 page tables" in item for item in report["context_evidence"])

cli = json.loads(subprocess.run(
    [binary, "processes", image, "--max-results", "10000", "--json"],
    text=True, capture_output=True, check=True,
).stdout)
compare(cli)

request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "mae_windows_processes", "arguments": {"path": image, "max_results": 10000}
}}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
compare(response["result"]["structuredContent"])

print(f"Windows 10 build 17134 process smoke passed: all {len(reference['rows'])} PsActiveProcessHead rows match Volatility 2.6.1 by virtual address, PID, name, and parent PID through CLI and Codex MCP")
PY
