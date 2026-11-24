#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$binary" "$project_dir" <<'PY'
import hashlib
import json
import subprocess
import sys
from pathlib import Path

binary, project = sys.argv[1:]
corpus = Path(project) / "tests" / "corpus"
cases = [
    (Path("/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem"), corpus / "expected-windows-10-17134-sids-pid8560.json"),
    (Path("/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp"), corpus / "expected-windows-10-19041-sids-pid4.json"),
    (Path("/home/rayserver/memory/windows_challenge/memory/memory.dmp"), corpus / "expected-windows-11-sids-pid400.json"),
    (Path("/home/rayserver/memory/windows_challenge/memory/memory.dmp"), corpus / "expected-windows-11-sids-pid1036.json"),
]

def call(args):
    return json.loads(subprocess.check_output([binary, *args], text=True))

def compare(actual, reference):
    assert actual["status"] == reference.get("status", "found"), actual["status"]
    assert actual["process_count"] == 1 and actual["sid_count"] == len(reference["sids"]), actual
    row = actual["processes"][0]
    assert row["pid"] == reference["pid"], (row["pid"], reference["pid"], reference["build"])
    assert row["image_name"].casefold() == reference["process"].casefold(), (row["image_name"], reference["process"], reference["build"])
    assert row["active_list_member"] is reference.get("active_list_member", True) and row["status"] == "read", row
    assert row["token_kernel_address"] is not None
    assert row["token_reference_source"] == reference["token_reference_source"]
    assert row["token_reference_file_offset"] is not None
    if "profile_name_resolution_status" in reference:
        assert actual["profile_name_resolution_status"] == reference["profile_name_resolution_status"], actual["profile_name_resolution_status"]
    assert [sid["sid"] for sid in row["sids"]] == reference["sids"]
    expected_names = list(reference["names"])
    for sid_string, enriched_name in reference.get("mae_profile_name_enrichment", {}).items():
        expected_names[reference["sids"].index(sid_string)] = enriched_name
    assert [sid["name"] for sid in row["sids"]] == expected_names, (reference["build"], [sid["name"] for sid in row["sids"]], expected_names)
    assert all(sid["source_file_offset"] is not None for sid in row["sids"])
    assert [sid["attributes"] for sid in row["sids"]] == reference["attributes"]
    flag_bits = [
        (0x00000001, "Mandatory"),
        (0x00000002, "EnabledByDefault"),
        (0x00000004, "Enabled"),
        (0x00000008, "Owner"),
        (0x00000010, "UseForDenyOnly"),
        (0x00000020, "Integrity"),
        (0x00000040, "IntegrityEnabled"),
        (0x20000000, "Resource"),
        (0xC0000000, "LogonId"),
    ]
    expected_flags = [
        [name for mask, name in flag_bits if value & mask]
        for value in reference["attributes"]
    ]
    assert [sid["attribute_flags"] for sid in row["sids"]] == expected_flags
    return row

for image, reference_path in cases:
    reference = json.loads(reference_path.read_text())
    assert image.is_file(), image
    digest = hashlib.sha256()
    with image.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == reference["image_sha256"], digest.hexdigest()
    args = ["windows-sids", str(image), "--pid", str(reference["pid"]), "--json"]
    compare(call(args), reference)
    if reference["pid"] == 1036:
        human = subprocess.check_output(
            [binary, "windows-sids", str(image), "--pid", "1036"], text=True
        )
        assert "Robert Paulson" in human and "S-1-5-21-2126657629-3337008557-1579520640-1001" in human, human
        assert "Profile-name resolution: partial" in human, human
    if reference["pid"] == 8560:
        human = subprocess.check_output(
            [binary, "windows-sids", str(image), "--pid", "8560"], text=True
        )
        assert "CTF" in human and "Profile-name resolution: partial" in human, human

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "mae_windows_sids", "arguments": {"path": str(image), "pid": reference["pid"], "max_results": 1000}}},
    ]
    mcp = subprocess.run([binary, "mcp"], input="\n".join(map(json.dumps, requests)) + "\n", text=True, capture_output=True, check=True)
    responses = [json.loads(line) for line in mcp.stdout.splitlines()]
    assert [response["id"] for response in responses] == [1, 2]
    tool_result = responses[1]["result"]
    structured = tool_result.get("structuredContent", tool_result.get("structured_content", {}))
    compare(structured, reference)
    assert tool_result["content"] and tool_result["content"][0]["type"] == "text"

    if reference["pid"] == 4:
        analysis = call(["analyze", str(image), "--json"])
        summary = next(row for row in analysis["artifact_summaries"] if row["extractor"] == "windows_sids")
        assert summary["count"] > 0 and summary["status"] in {"found", "incomplete"}, summary
        assert any("pid=4 " in example and "S-1-5-18" in example for example in summary["examples"]), summary

print("Windows PDB SIDs smoke passed: token SIDs, names, and group attributes match Volatility 3 on Windows 10 builds 17134 and 19041 and Windows 11 build 26100 (PIDs 400 and 1036); CLI, Codex MCP, profile-name resolution, and build-19041 general analysis pass")
PY
