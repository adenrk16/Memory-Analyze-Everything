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
    (
        Path("/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp"),
        corpus / "expected-windows-10-19041-privileges-pid4.json",
    ),
    (
        Path("/home/rayserver/memory/windows_challenge/memory/memory.dmp"),
        corpus / "expected-windows-11-privileges-pid400.json",
    ),
]

def call(args):
    return json.loads(subprocess.check_output([binary, *args], text=True))

def compare(actual, reference):
    assert actual["status"] == "found", actual["status"]
    assert actual["process_count"] == 1, actual["process_count"]
    assert actual["complete_process_count"] == 1, actual["complete_process_count"]
    assert actual["privilege_row_count"] == len(reference["rows"])
    assert actual["present_privilege_count"] == sum(row["present"] for row in reference["rows"])
    process = actual["processes"][0]
    assert process["pid"] == reference["pid"]
    assert process["image_name"].casefold() == reference["process"].casefold()
    assert process["active_list_member"] is True
    assert process["status"] == "read", process
    assert process["token_kernel_address"] is not None
    assert process["privilege_source_file_offset"] is not None
    fields = ("value", "name", "present", "enabled", "enabled_by_default")
    actual_rows = [{key: row[key] for key in fields} for row in process["privileges"]]
    expected_rows = [{key: row[key] for key in fields} for row in reference["rows"]]
    assert actual_rows == expected_rows, (actual_rows, expected_rows)
    return process

for image, reference_path in cases:
    reference = json.loads(reference_path.read_text())
    assert image.is_file(), image
    digest = hashlib.sha256()
    with image.open("rb") as source:
        for chunk in iter(lambda: source.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    assert digest.hexdigest() == reference["image_sha256"], digest.hexdigest()
    args = [
        "windows-privileges", str(image), "--pid", str(reference["pid"]), "--json"
    ]
    cli = call(args)
    compare(cli, reference)

    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "mae_windows_privileges", "arguments": {
                "path": str(image), "pid": reference["pid"], "max_results": 1000
            }
        }},
    ]
    mcp = subprocess.run(
        [binary, "mcp"], input="\n".join(map(json.dumps, requests)) + "\n",
        text=True, capture_output=True, check=True,
    )
    responses = [json.loads(line) for line in mcp.stdout.splitlines()]
    assert [row["id"] for row in responses] == [1, 2]
    tool_result = responses[1]["result"]
    structured = tool_result.get("structuredContent", tool_result.get("structured_content", {}))
    compare(structured, reference)
    assert tool_result["content"] and tool_result["content"][0]["type"] == "text"

    if reference["pid"] == 4:
        limited = call(args[:-1] + ["--max-results", "10", "--json"])
        assert limited["status"] == "incomplete" and limited["truncated"]
        assert limited["privilege_row_count"] == 10
        assert len(limited["processes"][0]["privileges"]) == 10
        assert limited["processes"][0]["status"] == "partial"

        analysis = call(["analyze", str(image), "--json"])
        summary = next(
            row for row in analysis["artifact_summaries"]
            if row["extractor"] == "windows_privileges"
        )
        assert summary["count"] == 123, summary
        assert summary["status"] == ("incomplete" if summary["partial_count"] else "found"), summary
        assert 0 <= summary["partial_count"] < summary["count"], summary
        assert summary["profile_source"], summary

print("Windows PDB privileges smoke passed: all 35 privilege rows match Volatility 3 on Windows 10 build 19041 and Windows 11 build 26100; CLI, result limits, general analysis, and Codex MCP pass")
PY
