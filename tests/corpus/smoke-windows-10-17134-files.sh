#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"
reference="$project_dir/tests/corpus/expected-windows-10-17134-files.json"
cache_dir="$(mktemp -d "${TMPDIR:-/tmp}/mae-17134-files-cache.XXXXXX")"
trap 'rm -rf "$cache_dir"' EXIT

# Seed the exact image-matched PDB so this corpus smoke works without network access.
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

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
        env=environment,
    ).stdout)

def compare(report):
    assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
    assert report["status"] == "incomplete" and not report["truncated"], report
    rows = report["files"]
    assert len(rows) == reference["mae_candidates"] == 15401
    assert sum(row["metadata_status"] != "complete" for row in rows) == 6147
    assert all(row["physical_address"] is not None for row in rows)
    assert all(row["file_offset"] == row["physical_address"] for row in rows)
    actual = {
        int(row["physical_address"]): row
        for row in rows
    }
    expected = {int(physical): name for _virtual, physical, name in reference["rows"]}
    assert len(reference["rows"]) == reference["rows_total"] == 5666
    assert len({int(virtual) for virtual, _physical, _name in reference["rows"]}) == 5665
    assert len(expected) == reference["unique_physical_offsets"] == 5588
    matches = set(actual) & set(expected)
    missing = set(expected) - set(actual)
    extras = set(actual) - set(expected)
    assert len(matches) == reference["mae_validated_physical_matches"] == 5564
    assert len(missing) == reference["mae_unmatched_physical_offsets"] == 24
    assert len(extras) == reference["mae_extra_physical_candidates"] == 9837
    name_mismatches = [
        (address, expected[address], actual[address]["file_name"])
        for address in matches
        if actual[address]["file_name"] != expected[address]
    ]
    assert not name_mismatches, name_mismatches[:10]
    return actual

result = cli(["windows-files", image, "--max-results", "20000", "--json"])
actual = compare(result)

limited = cli(["windows-files", image, "--max-results", "10", "--json"])
assert limited["status"] == "incomplete" and limited["truncated"]
assert len(limited["files"]) == 10

analysis = cli(["analyze", image, "--json"])
summary = next(
    row for row in analysis["artifact_summaries"]
    if row["extractor"] == "windows_files"
)
assert summary["status"] == "incomplete"
assert summary["count"] == 15401 and summary["partial_count"] == 6147
assert not summary["truncated"]

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_files", "arguments": {
        "path": image, "max_results": 20000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True, env=environment,
).stdout)
mcp = response["result"]["structuredContent"]
mcp_actual = compare(mcp)
assert set(mcp_actual) == set(actual)

print(
    "Windows 10 build 17134 PDB FILE_OBJECT smoke passed: "
    "5,564 of 5,588 Volatility 3 physical offsets and all shared names match; "
    "24 reference offsets remain unmatched and 9,837 additional candidates "
    "are retained. CLI limits, general analysis, and Codex MCP pass."
)
PY
