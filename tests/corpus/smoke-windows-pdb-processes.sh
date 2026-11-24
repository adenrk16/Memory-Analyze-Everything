#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
pdb="${2:-/home/rayserver/memory/windows_challenge/symbols/ntkrnlmp.pdb}"

python3 - "$mae_binary" "$image" "$pdb" <<'PY'
import collections, json, subprocess, sys

binary, image, pdb = sys.argv[1:]

def cli(args):
    return json.loads(subprocess.run([binary, *args], text=True, capture_output=True, check=True).stdout)

symbols = cli(["windows-symbols", image, "--pdb", pdb, "--json"])
assert symbols["status"] == "verified", symbols
verification = symbols["verification"]
assert verification["matches_image"]
assert verification["pdb_guid"] == "ee7f3589-470b-e2a4-4ae3-8d55f7abc10e"
assert verification["pdb_information_age"] == 6 and verification["pdb_original_age"] == 1
assert verification["machine_type"] == "Amd64"
kernel_layout = verification["kernel_module_layout"]
assert kernel_layout == {
    "structure_size": 0xa0,
    "load_order_links": 0,
    "dll_base": 0x30,
    "entry_point": 0x38,
    "size_of_image": 0x40,
    "full_name": 0x48,
    "base_name": 0x58,
}, kernel_layout
assert verification["ps_loaded_module_list_rva"] == 0xef4770
assert verification["thread_layout"] == {
    "eprocess_thread_list_head": 0x370,
    "structure_size": 0x788,
    "thread_list_entry": 0x578,
    "cid": 0x508,
    "cid_process": 0,
    "cid_thread": 8,
    "start_address": 0x4e0,
    "win32_start_address": 0x560,
    "create_time": 0x4c0,
    "exit_time": 0x4c8,
}
assert verification["handle_layout"] == {
    "eprocess_object_table": 0x300,
    "handle_table_size": 0x80,
    "table_code": 8,
    "next_handle_needing_pool": 0,
    "object_header_size": 0x38,
    "pointer_count": 0,
    "object_type_index": 0x18,
    "info_mask": 0x1a,
    "body": 0x30,
    "object_type_name": 0x10,
    "file_object_size": 0xd8,
    "file_name": 0x58,
    "ob_header_cookie_rva": 0xfc4e54,
    "ob_type_index_table_rva": 0xfc57e0,
    "handle_entry_size": 0x10,
    "object_pointer_bit": 20,
    "granted_access_mask": 0x01ffffff,
}
peb_layout = verification["peb_layout"]
assert peb_layout == {
    "peb_size": 2000,
    "process_parameters": 0x20,
    "process_parameters_size": 1096,
    "command_line": 0x70,
    "environment": 0x80,
    "environment_size": 0x3f0,
    "ldr": 0x18,
    "ldr_data_size": 0x58,
    "ldr_length": 0,
    "ldr_initialized": 4,
    "load_order_module_list": 0x10,
    "ldr_entry_size": 0x138,
    "load_order_links": 0,
    "dll_base": 0x30,
    "entry_point": 0x38,
    "size_of_image": 0x40,
    "full_dll_name": 0x48,
    "base_dll_name": 0x58,
}, peb_layout
vad_layout = verification["vad_layout"]
expected_vad_layout = {
    "eprocess_vad_root": 0x558,
    "rtl_avl_tree_root": 0,
    "vad_short_size": 0x40,
    "node_left": 0,
    "node_right": 8,
    "node_parent_value": 16,
    "starting_vpn": 0x18,
    "ending_vpn": 0x1c,
    "starting_vpn_high": 0x20,
    "ending_vpn_high": 0x21,
    "commit_charge_high": 0x22,
    "flags": 0x30,
    "protection_bit": 7,
    "protection_width": 5,
    "vad_type_bit": 4,
    "vad_type_width": 3,
    "private_memory_bit": 21,
    "mem_commit_bit": 25,
    "commit_charge": 0x34,
    "full_vad_size": 0x88,
    "subsection": 0x48,
    "subsection_control_area": 0,
    "control_area_file_pointer": 0x40,
    "file_object": 0x80,
    "file_object_type": 0,
    "file_object_name": 0x58,
    "pool_header_size": 0x10,
    "pool_tag_offset": 4,
}
assert {key: vad_layout[key] for key in expected_vad_layout} == expected_vad_layout, vad_layout
assert vad_layout["source"] == "verified Microsoft kernel PDB type information", vad_layout
assert vad_layout["mem_commit_flags"] == 0x30, vad_layout
assert vad_layout["commit_charge_mask"] is None, vad_layout
assert vad_layout["allow_parent_mismatch"] is False, vad_layout
assert symbols["records_total"] >= 1 and not symbols["truncated"]
assert len(symbols["records"]) == symbols["records_total"]
assert any(row["pdb_path"].lower() == "tcpip.pdb" for row in symbols["records"])
layout = verification["eprocess_layout"]
assert layout["structure_size"] == 0x840
assert layout["pid"] == 0x1d0 and layout["active_links"] == 0x1d8
assert layout["directory_table_base"] == 0x28 and layout["image_name"] == 0x338
assert verification["ps_active_process_head_rva"] == 0xf04e60

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_processes", "arguments": {
        "path": image, "pdb_path": pdb, "max_results": 1000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
processes = response["result"]["structuredContent"]
assert processes["status"] == "found", processes
assert processes["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert len(processes["processes"]) == 164
system = next(process for process in processes["processes"] if process["pid"] == 4)
assert system["image_name"] == "System"
assert system["directory_table_base"] & ~0xfff == 0x1ae000
assert system["active_list_member"] is True and system["kernel_virtual_address"]
assert processes["active_list_status"] == "complete"
assert processes["active_list_count"] == 160
assert sum(process["active_list_member"] is True for process in processes["processes"]) == 160
assert sum(process["active_list_member"] is False for process in processes["processes"]) == 4

kernel_modules = cli(["windows-kernel-modules", image, "--json"])
assert kernel_modules["status"] == "found", kernel_modules
assert kernel_modules["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert kernel_modules["list_status"] == "complete"
assert len(kernel_modules["modules"]) == 190
assert {row["base_name"] for row in kernel_modules["modules"]} >= {"ntoskrnl.exe", "tcpip.sys"}

threads = cli(["windows-threads", image, "--json"])
assert threads["status"] == "incomplete" and threads["list_status"] == "incomplete"
assert len(threads["threads"]) == 2046, len(threads["threads"])
assert len(threads["process_lists"]) == 160
assert sum(row["status"] == "complete" for row in threads["process_lists"]) == 139
assert sum(row["status"] == "incomplete" for row in threads["process_lists"]) == 21
assert all(row["active_process_thread_list_member"] is True for row in threads["threads"])
assert sum(row["thread_list_links_valid"] is False for row in threads["threads"]) == 14
assert sum(row["cid_matches_process_list"] is False for row in threads["threads"]) == 4
system_threads = [row for row in threads["threads"] if row["process_id"] == 4]
smss_threads = [row for row in threads["threads"] if row["process_id"] == 400]
assert len(system_threads) == 167 and len(smss_threads) == 2
assert all(row["thread_virtual_address"] and row["file_offset"] for row in smss_threads)

handles = cli(["windows-handles", image, "--pid", "400", "--max-results", "1000", "--json"])
assert handles["status"] == "found", handles
assert len(handles["handles"]) == 58
assert handles["processes"] == [{
    "pid": 400,
    "process_name": "smss.exe",
    "status": "complete",
    "handle_slots_scanned": 256,
    "handles_found": 58,
    "unresolved_objects": 0,
    "diagnostic": None,
}], handles["processes"]
assert {row["object_type"] for row in handles["handles"]} >= {"Event", "File", "Key", "Process", "IoCompletion"}
assert all(row["physical_address"] and row["file_offset"] for row in handles["handles"])

kernel_request = {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "mae_windows_kernel_modules", "arguments": {
        "path": image, "max_results": 5000,
    }},
}
kernel_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(kernel_request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_kernel_modules = kernel_response["result"]["structuredContent"]
assert mcp_kernel_modules["status"] == "found", mcp_kernel_modules
assert mcp_kernel_modules["list_status"] == "complete"
assert len(mcp_kernel_modules["modules"]) == 190

thread_request = {
    "jsonrpc": "2.0", "id": 4, "method": "tools/call",
    "params": {"name": "mae_windows_threads", "arguments": {
        "path": image, "max_results": 5000,
    }},
}
thread_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(thread_request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_threads = thread_response["result"]["structuredContent"]
assert mcp_threads["list_status"] == "incomplete"
assert len(mcp_threads["threads"]) == 2046
assert sum(row["cid_matches_process_list"] is False for row in mcp_threads["threads"]) == 4

handle_request = {
    "jsonrpc": "2.0", "id": 5, "method": "tools/call",
    "params": {"name": "mae_windows_handles", "arguments": {
        "path": image, "pid": 400, "max_results": 1000,
    }},
}
handle_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(handle_request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_handles = handle_response["result"]["structuredContent"]
assert mcp_handles["status"] == "found" and len(mcp_handles["handles"]) == 58

command_lines = cli(["windows-command-lines", image, "--json"])
assert command_lines["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert command_lines["status"] == "incomplete"
assert len(command_lines["command_lines"]) == 164
assert sum(row["status"] == "found" for row in command_lines["command_lines"]) == 146
smss = next(row for row in command_lines["command_lines"] if row["pid"] == 400)
assert smss["command_line"] == r"\SystemRoot\System32\smss.exe"

read = cli([
    "read-process-memory", image, "--pid", "400", "--address",
    hex(smss["command_line_buffer_address"]), "--length", "64", "--json",
])
assert read["status"] == "found", read
assert read["profile_source"] and read["profile_source"].endswith("ntkrnlmp.pdb")
decoded = bytes.fromhex(read["data_hex"]).decode("utf-16le", errors="replace")
assert r"\SystemRoot\System32\smss.exe" in decoded, decoded

environment = cli(["windows-envars", image, "--json"])
assert environment["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert environment["status"] == "incomplete"
assert len(environment["processes"]) == 164
assert len(environment["variables"]) == 4629
assert sum(row["status"] == "found" for row in environment["processes"]) == 145
assert any(
    row["pid"] == 400 and row["name"] == "SystemRoot" and row["value"] == r"C:\WINDOWS"
    for row in environment["variables"]
)

modules = cli(["windows-modules", image, "--pid", "400", "--json"])
assert modules["status"] == "found", modules
assert modules["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert len(modules["modules"]) == 2, modules["modules"]
assert {row["base_name"] for row in modules["modules"]} == {"smss.exe", "ntdll.dll"}
assert modules["processes"] == [{
    "pid": 400,
    "process_image_name": "smss.exe",
    "status": "complete",
    "module_count": 2,
    "detail": None,
}], modules["processes"]

module_request = {
    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
    "params": {"name": "mae_windows_modules", "arguments": {
        "path": image, "pid": 400, "max_results": 1000,
    }},
}
module_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(module_request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_modules = module_response["result"]["structuredContent"]
assert mcp_modules["status"] == "found", mcp_modules
assert {row["base_name"] for row in mcp_modules["modules"]} == {"smss.exe", "ntdll.dll"}

memory_regions = cli(["windows-memory-regions", image, "--pid", "400", "--json"])
assert memory_regions["status"] == "found", memory_regions
assert memory_regions["selected_layout"] == "PDB-derived AMD64 EPROCESS"
assert len(memory_regions["regions"]) == 21
assert memory_regions["processes"] == [{
    "pid": 400,
    "process_image_name": "smss.exe",
    "status": "complete",
    "region_count": 21,
    "detail": None,
}], memory_regions["processes"]
mapped_names = {row["mapped_file_name"] for row in memory_regions["regions"] if row["mapped_file_name"]}
assert mapped_names == {
    r"\Windows\System32\C_1252.NLS",
    r"\Windows\System32\C_437.NLS",
    r"\Windows\System32\l_intl.nls",
    r"\Windows\System32\smss.exe",
    r"\Windows\System32\ntdll.dll",
}, mapped_names

vad_request = {
    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
    "params": {"name": "mae_windows_memory_regions", "arguments": {
        "path": image, "pid": 400, "max_results": 1000,
    }},
}
vad_response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(vad_request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_regions = vad_response["result"]["structuredContent"]
assert mcp_regions["status"] == "found", mcp_regions
assert len(mcp_regions["regions"]) == 21

analysis = cli(["analyze", image, "--json"])
summaries = {row["extractor"]: row for row in analysis["artifact_summaries"]}
assert analysis["status"] == "incomplete"
assert summaries["windows_processes"]["status"] == "found"
assert summaries["windows_processes"]["count"] == 164
assert summaries["windows_command_lines"]["count"] == 164
assert summaries["windows_command_lines"]["partial_count"] == 18
assert summaries["windows_envars"]["count"] == 4629
assert summaries["windows_modules"]["count"] == 5850
assert summaries["windows_modules"]["partial_count"] == 45
assert summaries["windows_modules"]["profile_source"] == "PDB-derived AMD64 EPROCESS"
assert summaries["windows_memory_regions"]["count"] == 21205
assert summaries["windows_memory_regions"]["partial_count"] == 21
assert not summaries["windows_memory_regions"]["truncated"]
assert summaries["windows_memory_regions"]["profile_source"] == "PDB-derived AMD64 EPROCESS"
assert summaries["windows_malfind"]["count"] == 21
assert summaries["windows_malfind"]["partial_count"] == 5
assert not summaries["windows_malfind"]["truncated"]
assert summaries["windows_malfind"]["profile_source"] == "PDB-derived AMD64 EPROCESS"
assert summaries["windows_threads"]["status"] == "incomplete"
assert summaries["windows_threads"]["count"] == 2046
assert summaries["windows_threads"]["partial_count"] > 0
assert summaries["windows_handles"]["count"] == 61140
assert summaries["windows_handles"]["partial_count"] == 110
assert not summaries["windows_handles"]["truncated"]
assert summaries["windows_handles"]["profile_source"] == "PDB-derived AMD64 EPROCESS"
assert summaries["windows_mutants"]["count"] == 709
assert summaries["windows_mutants"]["partial_count"] == 699
assert not summaries["windows_mutants"]["truncated"]
assert summaries["windows_services"]["count"] == 688
assert summaries["windows_services"]["partial_count"] == 103
assert not summaries["windows_services"]["truncated"]
assert summaries["windows_registry"]["count"] == 42665
assert summaries["windows_registry"]["partial_count"] == 3279
assert not summaries["windows_registry"]["truncated"]
assert summaries["file_artifacts"]["count"] == 2736
assert not summaries["file_artifacts"]["truncated"]
file_scan = cli(["files", image, "--max-results", "10000", "--json"])
file_formats = collections.Counter(row["format"] for row in file_scan["artifacts"])
assert len(file_scan["artifacts"]) == 2736, file_formats
assert file_formats["SQLite3 database"] == 136, file_formats
assert file_formats["GZIP member"] == 382, file_formats

print("Windows PDB smoke passed: verified kernel identity; process, driver, thread, and PID 400 handle lists; command lines, environment, user modules, VAD maps, targeted reads, general analysis, and Codex MCP")
PY
