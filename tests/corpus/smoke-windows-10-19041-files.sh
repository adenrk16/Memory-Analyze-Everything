#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
reference="$project_dir/tests/corpus/expected-windows-10-19041-files.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import hashlib
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))
assert hashlib.sha256(open(image, "rb").read()).hexdigest() == reference["image_sha256"]

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

result = cli(["windows-files", image, "--max-results", "20000", "--json"])
assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS", result
assert result["status"] == "incomplete" and not result["truncated"], result
assert len(result["files"]) == reference["mae_candidates"] == 6489
assert sum(row["metadata_status"] != "complete" for row in result["files"]) == reference["mae_partial_candidates"] == 1033
assert all(row["kernel_virtual_address"] is not None for row in result["files"])
actual = {
    int(row["kernel_virtual_address"]) & ((1 << 48) - 1): row
    for row in result["files"]
}
expected = {offset: name for offset, name in reference["rows"]}
assert len(expected) == reference["unique_offsets"] == 4866
assert len(reference["mae_unmatched_reference_offsets"]) == 16
missing = set(expected) - set(actual)
assert missing == set(reference["mae_unmatched_reference_offsets"]), missing
matches = set(expected) & set(actual)
assert len(matches) == reference["mae_validated_matches"] == 4850
named_matches = {offset for offset in matches if actual[offset]["file_name"] is not None}
assert len(named_matches) == reference["mae_exact_name_matches"] == 4850
assert all(actual[offset]["file_name"] == expected[offset] for offset in named_matches)
partial_reference = {offset for offset in matches if actual[offset]["file_name"] is None}
assert partial_reference == set(reference["mae_partial_reference_offsets"])
assert len(set(actual) - set(expected)) == reference["mae_extra_candidates"] == 1639
print("Windows 10 build 19041 FILE_OBJECT scan: all 4,850 shared Volatility 3 names match; 16 reference rows remain unmatched, and 1,639 additional candidates are preserved")

limited = cli(["windows-files", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert len(limited["files"]) == 10

report = cli(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"]
               if row["extractor"] == "windows_files")
assert summary["count"] == 6489 and summary["status"] == "incomplete", summary
print("General analysis reports Windows 10 PDB-derived file-object coverage")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_files", "arguments": {
        "path": image, "max_results": 20000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert len(mcp_result["files"]) == 6489 and mcp_result["status"] == "incomplete"
mcp_addresses = {
    int(row["kernel_virtual_address"]) & ((1 << 48) - 1)
    for row in mcp_result["files"]
}
assert mcp_addresses == set(actual)
print("Codex MCP returns the same Windows 10 FILE_OBJECT candidates")
PY
