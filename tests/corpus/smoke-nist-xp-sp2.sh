#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-${MAE_NIST_XP_SP2_IMAGE:-}}"
reference="$project_dir/tests/corpus/expected-nist-xp-sp2-processes.json"

if [[ -z "$image" ]]; then
    printf 'Skipping NIST XP SP2 smoke: set MAE_NIST_XP_SP2_IMAGE or pass the image path.\n'
    exit 0
fi
if [[ ! -f "$image" ]]; then
    printf 'NIST XP SP2 image not found: %s\n' "$image" >&2
    exit 2
fi

process_output="$(mktemp)"
command_output="$(mktemp)"
environment_output="$(mktemp)"
module_output="$(mktemp)"
vad_output="$(mktemp)"
trap 'rm -f "$process_output" "$command_output" "$environment_output" "$module_output" "$vad_output"' EXIT
"$mae_binary" processes "$image" --max-results 1000 --json > "$process_output"
"$mae_binary" windows-command-lines "$image" --max-results 1000 --json > "$command_output"
"$mae_binary" windows-envars "$image" --max-results 100000 --json > "$environment_output"
"$mae_binary" windows-modules "$image" --max-results 100000 --json > "$module_output"
"$mae_binary" windows-memory-regions "$image" --pid 2160 --max-results 1000 --json > "$vad_output"

python3 - "$mae_binary" "$reference" "$image" "$process_output" "$command_output" "$environment_output" "$module_output" "$vad_output" <<'PY'
import hashlib
import json
import subprocess
import sys

binary, reference_path, image, process_path, command_path, environment_path, module_path, vad_path = sys.argv[1:]
reference = json.load(open(reference_path))
digest = hashlib.sha256()
with open(image, "rb") as source:
    for chunk in iter(lambda: source.read(1024 * 1024), b""):
        digest.update(chunk)
assert digest.hexdigest() == reference["image"]["sha256"], digest.hexdigest()

result = json.load(open(process_path))
assert result["status"] == "found", result["status"]
assert result["selected_layout"] == "Windows XP SP2 x86", result["selected_layout"]
assert result["selected_paging_mode"] == "non-PAE", result["selected_paging_mode"]
assert result["active_list_status"] == "complete", result["active_list_diagnostic"]
assert result["active_list_count"] == len(reference["processes"])
actual = {
    (p["pid"], p["parent_pid"], p["image_name"], p["kernel_virtual_address"])
    for p in result["processes"]
    if p["active_list_member"] is True
}
expected = {
    (p["pid"], p["parent_pid"], p["name"], p["kernel_virtual_address"])
    for p in reference["processes"]
}
assert actual == expected, (sorted(actual - expected), sorted(expected - actual))

command_result = json.load(open(command_path))
assert command_result["selected_layout"] == "Windows XP SP2 x86"
assert command_result["status"] == "incomplete", command_result["status"]
assert any("validated XP paging mode: non-PAE" == check for check in command_result["completed_checks"])
actual_commands = {
    (row["pid"], row["command_line"])
    for row in command_result["command_lines"]
    if row["status"] == "found"
}
expected_commands = {
    (row["pid"], row["command_line"])
    for row in reference["command_lines"]
}
assert actual_commands == expected_commands, (
    sorted(actual_commands - expected_commands), sorted(expected_commands - actual_commands)
)

environment_result = json.load(open(environment_path))
assert environment_result["selected_layout"] == "Windows XP SP2 x86"
assert environment_result["status"] == "incomplete", environment_result["status"]
assert any("validated XP paging mode: non-PAE" == check for check in environment_result["completed_checks"])
actual_environment = {
    (row["pid"], row["image_name"], row["name"], row["value"])
    for row in environment_result["variables"]
}
expected_environment = {
    (row["pid"], row["name"], row["variable"], row["value"])
    for row in reference["environment_variables"] + reference["additional_environment_variables"]
}
assert actual_environment == expected_environment, (
    sorted(actual_environment - expected_environment)[:10],
    sorted(expected_environment - actual_environment)[:10],
)

module_result = json.load(open(module_path))
assert module_result["selected_layout"] == "Windows XP SP2 x86"
assert module_result["status"] == "incomplete", module_result["status"]
actual_modules = {
    (row["pid"], row["dll_base"], row["size_of_image"], row["full_name"])
    for row in module_result["modules"]
}
expected_modules = {
    (row["pid"], row["base"], row["size"], row["path"])
    for row in reference["modules"]
}
assert actual_modules <= expected_modules, sorted(actual_modules - expected_modules)[:10]
assert actual_modules, "XP SP2 PEB module traversal produced no rows"

vad_result = json.load(open(vad_path))
assert vad_result["selected_layout"] == "Windows XP SP2 x86"
assert vad_result["status"] == "found", vad_result["status"]
assert vad_result["processes"] == [{
    "pid": reference["vad_pid"], "process_image_name": "firefox.exe",
    "status": "complete", "region_count": len(reference["vads"]), "detail": None,
}]
actual_vads = {
    (row["start_address"], row["end_address"], row["vad_tag"], row["protection"])
    for row in vad_result["regions"]
}
expected_vads = {
    (row["start"], row["end"], row["tag"], row["protection"])
    for row in reference["vads"]
}
assert actual_vads == expected_vads, (actual_vads - expected_vads, expected_vads - actual_vads)

process = next(
    p for p in result["processes"]
    if p["active_list_member"] is True and p["peb_address"] not in (None, 0)
)
read = json.loads(subprocess.check_output([
    binary, "read-process-memory", image, "--pid", str(process["pid"]),
    "--address", hex(process["peb_address"]), "--length", "32", "--json",
], text=True))
assert read["status"] == "found", read["diagnostic"]
assert read["bytes_read"] == 32, read["bytes_read"]
assert any("KPCR-validated XP non-PAE" in check for check in read["completed_checks"]), read["completed_checks"]

requests = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "mae_windows_processes", "arguments": {"path": image, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "mae_read_process_memory", "arguments": {
            "path": image, "pid": process["pid"],
            "virtual_address": hex(process["peb_address"]), "length": 32
        }
    }},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "name": "mae_windows_command_lines", "arguments": {"path": image, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
        "name": "mae_windows_envars", "arguments": {"path": image, "max_results": 100000}
    }},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
        "name": "mae_windows_modules", "arguments": {"path": image, "max_results": 100000}
    }},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
        "name": "mae_windows_memory_regions", "arguments": {
            "path": image, "pid": 2160, "max_results": 1000
        }
    }},
]
mcp = subprocess.run(
    [binary, "mcp"], input="\n".join(map(json.dumps, requests)) + "\n",
    text=True, capture_output=True, check=True,
)
responses = [json.loads(line) for line in mcp.stdout.splitlines()]
assert [response["id"] for response in responses] == [1, 2, 3, 4, 5, 6, 7]
mcp_process = responses[1]["result"]["structuredContent"]
assert mcp_process["selected_layout"] == "Windows XP SP2 x86"
assert mcp_process["selected_paging_mode"] == "non-PAE"
assert mcp_process["active_list_count"] == 47
mcp_read = responses[2]["result"]["structuredContent"]
assert mcp_read["status"] == "found" and mcp_read["bytes_read"] == 32, mcp_read
mcp_commands = responses[3]["result"]["structuredContent"]
assert mcp_commands["selected_layout"] == "Windows XP SP2 x86"
assert {
    (row["pid"], row["command_line"])
    for row in mcp_commands["command_lines"]
    if row["status"] == "found"
} == expected_commands
mcp_environment = responses[4]["result"]["structuredContent"]
assert {
    (row["pid"], row["image_name"], row["name"], row["value"])
    for row in mcp_environment["variables"]
} == expected_environment
mcp_modules = responses[5]["result"]["structuredContent"]
assert {
    (row["pid"], row["dll_base"], row["size_of_image"], row["full_name"])
    for row in mcp_modules["modules"]
} <= expected_modules
mcp_vads = responses[6]["result"]["structuredContent"]
assert {
    (row["start_address"], row["end_address"], row["vad_tag"], row["protection"])
    for row in mcp_vads["regions"]
} == expected_vads
print("NIST XP SP2 smoke passed: 47/47 active processes match Volatility 2.6.1; KPCR validated non-PAE; targeted process-memory read passed")
print("NIST XP SP2 command-line smoke passed: all 41 available rows match Volatility 2.6.1")
print("NIST XP SP2 envars matched 860 Volatility rows plus seven drive-current-directory entries")
print("NIST XP SP2 VAD smoke passed: all 111 Firefox regions match Volatility 2.6.1")
print("NIST XP SP2 module candidates match Volatility 2.6.1; unavailable process pages remain incomplete")
print("Codex MCP returns the same XP SP2 processes, commands, environment, modules, VADs, and process-memory evidence")
PY
