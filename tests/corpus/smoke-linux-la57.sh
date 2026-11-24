#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/la57-test/la57-module.elf}"

python3 - "$mae_binary" "$image" <<'PY'
import json
import re
import subprocess
import sys

binary, image = sys.argv[1:]

def cli(*args):
    return json.loads(subprocess.run(
        [binary, *args, image, "--json"],
        check=True, capture_output=True, text=True,
    ).stdout)

processes = cli("linux-processes")
assert processes["kernel_release"] == "6.5.0-41-generic", processes["kernel_release"]
assert processes["status"] == "found", processes["status"]
assert processes["active_list_status"] == "complete", processes["active_list_diagnostic"]
assert processes["active_list_count"] >= 50, processes["active_list_count"]
direct_map_match = re.search(r"inferred direct-map base (0x[0-9a-f]+)", processes["active_list_diagnostic"])
assert direct_map_match, processes["active_list_diagnostic"]
direct_map_base = int(direct_map_match.group(1), 16)
assert 0xff00000000000000 <= direct_map_base < 0xff80000000000000, hex(direct_map_base)
probe = next(task for task in processes["tasks"] if task["comm"] == "la57probe")
assert probe["comm"] == "la57probe", probe
assert probe["active_list_member"] is True, probe
assert 0xff00000000000000 <= probe["kernel_virtual_address"] < 0xff80000000000000, probe["kernel_virtual_address"]

process_memory = cli("linux-process-memory", "--pid", str(probe["pid"]))
assert process_memory["status"] == "found", process_memory
probe_memory = next(row for row in process_memory["processes"] if row["pid"] == probe["pid"])
assert probe_memory["status"] == "found", probe_memory
assert probe_memory["command_line"] == "/bin/la57probe", probe_memory
assert "PATH=/sbin:/usr/sbin:/bin:/usr/bin" in probe_memory["environment"], probe_memory

high_address = 0x800000000000
assert high_address > 0x7fffffffffff
read = cli(
    "read-process-memory", "--pid", str(probe["pid"]), "--address", hex(high_address),
    "--length", "32",
)
assert read["status"] == "found", read
assert read["virtual_address"] == high_address, read
assert read["printable_ascii"] == "MAE_LA57_HIGH_USER_MAPPING_OK...", read
assert bytes.fromhex(read["data_hex"]).startswith(b"MAE_LA57_HIGH_USER_MAPPING_OK\0"), read

modules = cli("linux-modules")
assert modules["active_list_status"] == "complete", modules["active_list_diagnostic"]
assert modules["active_list_count"] == 1, modules["active_list_count"]
fixture_module = next(module for module in modules["modules"] if module["name"] == "mae_la57_module")
assert fixture_module["active_list_member"] is True, fixture_module
assert fixture_module["validation"] == "structure_validated", fixture_module

mcp = subprocess.run(
    [binary, "mcp"],
    input="\n".join(map(json.dumps, [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
            "name": "mae_linux_modules", "arguments": {"path": image, "max_results": 10000}
        }},
    ])) + "\n",
    text=True, capture_output=True, check=True,
)
responses = [json.loads(line) for line in mcp.stdout.splitlines()]
assert [response["id"] for response in responses] == [1, 2], responses
mcp_modules = responses[1]["result"].get("structuredContent", responses[1]["result"].get("structured_content", {}))
mcp_fixture = next(module for module in mcp_modules["modules"] if module["name"] == "mae_la57_module")
assert mcp_modules["active_list_status"] == "complete", mcp_modules
assert mcp_fixture["active_list_member"] is True, mcp_fixture

print(
    "Linux LA57 end-to-end smoke passed: exact profile, closed active list, "
    "low-address arguments/environment, a marker read at 0x800000000000, "
    "and a loaded module confirmed through CLI and Codex MCP"
)
PY
