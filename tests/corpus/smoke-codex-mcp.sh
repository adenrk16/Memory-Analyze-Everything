#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" "$project_dir/.codex/config.toml" "$project_dir/.agents/skills/mae-memory-analysis/SKILL.md" <<'PY'
import json
import pathlib
import subprocess
import sys
import tomllib

binary, image, config_path, skill_path = sys.argv[1:]
config = tomllib.loads(pathlib.Path(config_path).read_text())
server = config["mcp_servers"]["mae"]
assert server["command"] == binary, "Codex MCP config points at another binary"
assert server["args"] == ["mcp"] and server["enabled"]
assert "Codex" in pathlib.Path(skill_path).read_text()
codex = subprocess.run(
    ["codex", "mcp", "get", "mae", "--json"],
    text=True, capture_output=True, check=True,
)
codex_server = json.loads(codex.stdout)
assert codex_server["enabled"] is True
assert codex_server["transport"]["type"] == "stdio"
assert codex_server["transport"]["command"] == binary
assert codex_server["transport"]["args"] == ["mcp"]
assert codex_server["transport"]["cwd"] == str(pathlib.Path(config_path).resolve().parent.parent)
process_memory = subprocess.run(
    [binary, "linux-process-memory", image, "--pid", "1687", "--json"],
    text=True, capture_output=True, check=True,
)
argument_range = json.loads(process_memory.stdout)["processes"][0]["argument_range"]
assert argument_range and argument_range[0] is not None

requests = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
        "name": "mae_analyze_image", "arguments": {"path": image}
    }},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
        "name": "mae_linux_modules", "arguments": {"path": image, "max_results": 10000}
    }},
    {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {
        "name": "mae_linux_process_memory", "arguments": {"path": image, "pid": 1687, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {
        "name": "mae_linux_memory_regions", "arguments": {"path": image, "pid": 2065, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {
        "name": "mae_linux_file_descriptors", "arguments": {"path": image, "pid": 2065, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {
        "name": "mae_list_extractors", "arguments": {}
    }},
    {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {
        "name": "mae_linux_processes", "arguments": {"path": image, "max_results": 10000}
    }},
    {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {
        "name": "mae_linux_process_memory", "arguments": {"path": image, "pid": 999999, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {
        "name": "mae_linux_file_descriptors", "arguments": {"path": image, "pid": 999999, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {
        "name": "mae_read_process_memory", "arguments": {"path": image, "pid": 1687, "virtual_address": hex(argument_range[0]), "length": 32}
    }},
    {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {
        "name": "mae_linux_unix_sockets", "arguments": {"path": image, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {
        "name": "mae_linux_tcp", "arguments": {"path": image, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {
        "name": "mae_linux_udp", "arguments": {"path": image, "max_results": 1000}
    }},
    {"jsonrpc": "2.0", "id": 16, "method": "tools/call", "params": {
        "name": "mae_linux_page_cache", "arguments": {"path": image, "inode_address": "0xdeadbeef", "max_results": 10}
    }},
    {"jsonrpc": "2.0", "id": 17, "method": "tools/call", "params": {
        "name": "mae_linux_dmesg", "arguments": {"path": image}
    }},
]
result = subprocess.run(
    [binary, "mcp"], input="\n".join(map(json.dumps, requests)) + "\n",
    text=True, capture_output=True,
)
assert result.returncode == 0, f"MCP process exited {result.returncode}: {result.stderr}"
responses = [json.loads(line) for line in result.stdout.splitlines()]
assert [response["id"] for response in responses] == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17]
initialize = responses[0]["result"]
assert initialize["serverInfo"]["name"] == "mae-codex"
tools = responses[1]["result"]["tools"]
names = {tool["name"] for tool in tools}
assert len(names) == 57 and "mae_analyze_image" in names and "mae_read_process_memory" in names and "mae_windows_userassist" in names and "mae_windows_shimcache" in names and "mae_windows_shellbags" in names and "mae_windows_iehistory" in names and "mae_windows_auditpol" in names and "mae_windows_privileges" in names and "mae_windows_sids" in names and "mae_windows_shutdown_time" in names and "mae_windows_atoms" in names and "mae_linux_bash_history" in names and "mae_linux_bash_hash" in names and "mae_linux_dmesg" in names and "mae_macos_processes" in names and "mae_macos_process_arguments" in names and "mae_macos_process_environment" in names and "mae_macos_memory_regions" in names and "mae_macos_dyld_maps" in names and "mae_macos_network" in names
dmesg_tool = next(tool for tool in tools if tool["name"] == "mae_linux_dmesg")
assert "Ubuntu 6.5 x86_64" in dmesg_tool["description"]
assert "Only finalized records" in dmesg_tool["description"]
assert "reported unsupported until" not in dmesg_tool["description"]
module_tool = next(tool for tool in tools if tool["name"] == "mae_linux_modules")
assert "section names/virtual addresses" in module_tool["description"]
files_tool = next(tool for tool in tools if tool["name"] == "mae_windows_files")
assert "Windows 10 builds 17134 and 19041" in files_tool["description"]
assert "Windows 11 build 26100" in files_tool["description"]
registry_tool = next(tool for tool in tools if tool["name"] == "mae_windows_registry")
assert "Windows 10 builds 17134 and 19041" in registry_tool["description"]
assert "Windows 11 build 26100" in registry_tool["description"]
assert "mae_windows_malfind" in names
assert "mae_windows_kernel_modules" in names
assert "mae_windows_driver_objects" in names
assert "mae_windows_files" in names
assert "mae_windows_threads" in names
threads_tool = next(tool for tool in tools if tool["name"] == "mae_windows_threads")
assert "process-list PID" in threads_tool["description"] and "CID/list agreement" in threads_tool["description"]
assert "preserve forward-reachable entries" in threads_tool["description"]
assert "mae_windows_mutants" in names
assert "mae_windows_registry_hives" in names
assert "mae_windows_registry" in names
assert "mae_windows_services" in names
assert "mae_windows_cmdscan" in names
assert "mae_windows_consoles" in names
assert "mae_windows_handles" in names
assert "mae_linux_processes" in names and "mae_linux_process_memory" in names and "mae_linux_memory_regions" in names and "mae_linux_file_descriptors" in names and "mae_linux_find_file" in names and "mae_linux_page_cache" in names and "mae_export_linux_cached_file" in names and "mae_windows_processes" in names
assert "mae_linux_unix_sockets" in names
assert "mae_linux_page_cache" in names
page_cache = responses[15]["result"]["structuredContent"]
assert page_cache["extractor"] == "linux_page_cache" and page_cache["status"] == "blocked"
dmesg = responses[16]["result"]["structuredContent"]
assert dmesg["extractor"] == "linux_dmesg" and dmesg["status"] == "complete"
assert dmesg["message_count"] == 278 and "Linux version 2.6.26-2-686" in dmesg["text"]
export_tool = next(tool for tool in tools if tool["name"] == "mae_export_file_artifact")
assert export_tool["annotations"]["readOnlyHint"] is False
report = responses[2]["result"]["structuredContent"]
analysis_text = responses[2]["result"]["content"][0]["text"]
assert len(analysis_text) < 400 and "structuredContent" in analysis_text, analysis_text
assert report["schema_version"] == 1
assert report["os_assessment"]["family"] == "linux"
summary_status = {item["extractor"]: item["status"] for item in report["artifact_summaries"]}
assert summary_status["linux_dmesg"] == "complete"
assert summary_status["linux_processes"] == "found"
assert summary_status["linux_process_groups"] == "found"
process_summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "linux_processes")
assert any("Recovered process groups=" in item for item in process_summary["limitations"])
group_summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "linux_process_groups")
assert group_summary["count"] > 0
assert group_summary["examples"] and group_summary["examples"][0].startswith("tgid=")
assert summary_status["linux_process_memory"] == "found"
assert summary_status["linux_memory_regions"] == "found"
assert summary_status["linux_file_descriptors"] == "found"
assert summary_status["linux_find_file"] == "incomplete"
find_file_summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "linux_find_file")
assert find_file_summary["count"] >= 1
assert find_file_summary["examples"] and all(not example.startswith("path=/ inode=") for example in find_file_summary["examples"]), find_file_summary
assert summary_status["linux_modules"] == "incomplete"
assert summary_status["linux_tcp"] == "found"
assert summary_status["linux_udp"] == "found"
assert summary_status["linux_unix_sockets"] == "incomplete"
unix_summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "linux_unix_sockets")
assert any("active_list_member=true" in example for example in unix_summary["examples"]), unix_summary
assert any("all 6 entries passed hlist backlink" in item for item in report["completed_checks"])
tcp_summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "linux_tcp")
assert any("owners=2065:0" in example and "owner_status=matched" in example for example in tcp_summary["examples"]), tcp_summary
assert any("active_list_member=true" in example for example in tcp_summary["examples"]), tcp_summary
module_summary = next(item for item in report["artifact_summaries"] if item["extractor"] == "linux_modules")
assert any("Active module list status=complete count=38" in item for item in module_summary["limitations"])
assert module_summary["examples"][0].startswith("name=ac ")
assert "active_list_member=true" in module_summary["examples"][0]
modules = responses[3]["result"]["structuredContent"]
assert modules["active_list_status"] == "complete" and modules["active_list_count"] == 38
active_names = {module["name"] for module in modules["modules"] if module["active_list_member"] is True}
assert "e1000" in active_names and "ext3" in active_names and "ipv6" in active_names
process_memory = responses[4]["result"]["structuredContent"]
assert process_memory["active_list_status"] == "complete" and process_memory["active_list_count"] == 41
assert process_memory["pid_filter"] == 1687
assert len(process_memory["processes"]) == 1
assert any(p["pid"] == 1687 and p["command_line"] == "/usr/sbin/sshd" for p in process_memory["processes"])
memory_regions = responses[5]["result"]["structuredContent"]
assert memory_regions["status"] == "found" and memory_regions["total_regions"] == 27
assert memory_regions["processes"][0]["pid"] == 2065
assert memory_regions["processes"][0]["status"] == "complete"
file_descriptors = responses[6]["result"]["structuredContent"]
assert file_descriptors["status"] == "found"
assert any("Paths follow dentry and mount chains" in item for item in file_descriptors["limitations"])
assert file_descriptors["processes"][0]["pid"] == 2065
assert {d["fd"] for d in file_descriptors["processes"][0]["descriptors"]} == {0, 1, 2, 5, 6}
assert any(d["path"] == "socket:[5156]" for d in file_descriptors["processes"][0]["descriptors"])
process_memory_read = responses[11]["result"]["structuredContent"]
assert process_memory_read["status"] == "found"
assert process_memory_read["pid"] == 1687
assert process_memory_read["virtual_address"] == argument_range[0]
assert process_memory_read["bytes_read"] == 32
assert process_memory_read["printable_ascii"].startswith("/usr/sbin/sshd")
unix_sockets = responses[12]["result"]["structuredContent"]
assert unix_sockets["profile_source"] and unix_sockets["sockets"]
assert unix_sockets["active_list_status"] == "complete" and unix_sockets["active_list_count"] == 6
acpid_socket = next(socket for socket in unix_sockets["sockets"] if socket["path"] == "/var/run/acpid.socket")
assert acpid_socket["active_list_member"] is True
assert any(owner["comm"] == "acpid" for owner in acpid_socket["owners"]), acpid_socket
syslog_socket = next(socket for socket in unix_sockets["sockets"] if socket["path"] == "/dev/log")
assert syslog_socket["active_list_member"] is True
assert any(owner["comm"] == "rsyslogd" for owner in syslog_socket["owners"]), syslog_socket
tcp_scan = responses[13]["result"]["structuredContent"]
assert tcp_scan["active_list_status"] == "complete" and tcp_scan["active_list_count"] == 8
established = next(socket for socket in tcp_scan["sockets"] if socket["local_port"] == 43327)
assert established["owner_status"] == "matched"
assert established["active_list_member"] is True
assert {(owner["comm"], owner["pid"], owner["fd"]) for owner in established["owners"]} == {("sh", 2065, 0), ("sh", 2065, 1), ("sh", 2065, 2)}
closed = next(socket for socket in tcp_scan["sockets"] if socket["state"] == "CLOSE")
assert closed["active_list_member"] is False
udp_scan = responses[14]["result"]["structuredContent"]
assert udp_scan["active_list_status"] == "complete" and udp_scan["active_list_count"] == 4
assert len(udp_scan["sockets"]) == 4 and all(socket["active_list_member"] is True for socket in udp_scan["sockets"])
extractors = responses[7]["result"]["structuredContent"]["extractors"]
dmesg_info = next(item for item in extractors if item["id"] == "linux_dmesg")
assert "Ubuntu 6.5 x86_64" in dmesg_info["limitations"]
assert "Only finalized records" in dmesg_info["limitations"]
registry_hive_info = next(item for item in extractors if item["id"] == "windows_registry_hives")
assert "Windows 10 builds 17134 and 19041" in registry_hive_info["limitations"]
service_info = next(item for item in extractors if item["id"] == "windows_services")
assert "Windows 10 build 19041" in service_info["limitations"]
region_info = next(item for item in extractors if item["id"] == "linux_memory_regions")
assert "x86_64 maple trees" in region_info["description"]
assert "paths may be dentry-only or unavailable" in region_info["limitations"]
fd_info = next(item for item in extractors if item["id"] == "linux_file_descriptors")
assert "Paths follow dentry and mount chains" in fd_info["limitations"]
unix_info = next(item for item in extractors if item["id"] == "linux_unix_sockets")
assert "AF_UNIX" in unix_info["description"] and "exact table symbol" in unix_info["limitations"]
image_info = next(item for item in extractors if item["id"] == "image_inspect")
assert "VMware .vmem images with sibling .vmsn/.vmss metadata" in image_info["limitations"]
process_info = next(item for item in extractors if item["id"] == "processes")
assert "PDB active-list membership requires a validated kernel base" in process_info["limitations"]
assert "in-memory PE CodeView identity" in process_info["limitations"]
for extractor_id in (
    "processes", "process_memory_read", "windows_command_lines", "windows_envars",
    "windows_modules", "windows_kernel_modules", "windows_driver_objects",
    "windows_handles", "windows_files", "windows_threads", "windows_registry",
    "windows_services", "windows_memory_regions", "windows_malfind",
):
    descriptor = next(item for item in extractors if item["id"] == extractor_id)
    assert "PDB" in descriptor["limitations"], (extractor_id, descriptor["limitations"])
for extractor_id in ("windows_userassist", "windows_shellbags", "windows_shutdown_time"):
    descriptor = next(item for item in extractors if item["id"] == extractor_id)
    assert "Windows 11" in descriptor["limitations"], (extractor_id, descriptor["limitations"])
process_tool = next(tool for tool in tools if tool["name"] == "mae_linux_processes")
assert process_tool["inputSchema"]["properties"]["max_results"]["default"] == 10000
network_info = next(item for item in extractors if item["id"] == "windows_network")
assert "Windows 11 24H2 build 26100" in network_info["limitations"] and "PDB-informed" in network_info["limitations"]
memory_tool = next(tool for tool in tools if tool["name"] == "mae_linux_process_memory")
assert "pid" in memory_tool["inputSchema"]["properties"]
process_scan = responses[8]["result"]["structuredContent"]
process_text = responses[8]["result"]["content"][0]["text"]
assert len(process_text) < 300 and "tasks=" in process_text, process_text
groups = process_scan["process_groups"]
assert sum(group["task_count"] for group in groups) == len(process_scan["tasks"])
assert any(group["leader_pid"] == 1687 and group["leader_comm"] == "sshd" for group in groups)
sshd = next(task for task in process_scan["tasks"] if task["pid"] == 1687)
assert sshd["credentials_status"] == "found" and sshd["credentials"]["uid"] == 0 and sshd["credentials"]["gid"] == 0
unmatched = responses[9]["result"]["structuredContent"]
assert unmatched["status"] == "incomplete"
assert unmatched["pid_filter"] == 999999
assert unmatched["processes"] == []
assert any("does not establish that the process was absent" in item for item in unmatched["completed_checks"])
unmatched_files = responses[10]["result"]["structuredContent"]
assert unmatched_files["status"] == "incomplete"
assert unmatched_files["pid_filter"] == 999999
assert unmatched_files["processes"] == []
assert any("open-file absence is not established" in item for item in unmatched_files["completed_checks"])
print(f"Codex MCP smoke passed: {len(names)} tools; Linux analysis, exact TCP/UDP table membership and FD ownership, process memory, memory regions, file descriptors, Unix sockets, and 38 active modules returned from {image}")
PY
