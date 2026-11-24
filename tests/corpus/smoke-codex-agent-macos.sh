#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/macos/MacDump.dmp}"

python3 - "$project_dir" "$image" <<'PY'
import json
import subprocess
import sys

project, image = sys.argv[1:]
prompt = (
    "Use only the configured MAE MCP tools as evidence. Inspect and analyze "
    f"{image}, then call mae_macos_processes, mae_macos_process_arguments, "
    "mae_macos_process_environment, mae_macos_memory_regions, and mae_macos_dyld_maps for PID 13, plus mae_macos_network for global PCB records. Report the Darwin kernel "
    "version, active process count, PID 1's name, PID 13's command line exactly, "
    "and its PATH value exactly. Say the environment is from the initial "
    "process stack. Distinguish focused extractor statuses from overall "
    "analysis status, report PID 13's first mapped range and the memory-map "
    "walk status, the dyld image count and first image path, TCP/UDP/RAW counts, and that PCB rows are global and cannot be attributed to a process. State that the result reflects captured memory, not "
    "the current system. Do not use Volatility or shell commands. Keep it concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex macOS process smoke failed ({run.returncode}): {run.stderr[-4000:]}")

events = []
for line in run.stdout.splitlines():
    try:
        events.append(json.loads(line))
    except json.JSONDecodeError:
        continue
calls = [
    event["item"] for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "mcp_tool_call"
]
by_tool = {call.get("tool"): call for call in calls if call.get("server") == "mae"}
required = {"mae_inspect_image", "mae_analyze_image", "mae_macos_processes", "mae_macos_process_arguments", "mae_macos_process_environment", "mae_macos_memory_regions", "mae_macos_dyld_maps", "mae_macos_network"}
missing = required - set(by_tool)
if missing:
    raise SystemExit(f"Codex omitted MAE tools {sorted(missing)}; called {sorted(by_tool)}")

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

analysis = structured("mae_analyze_image")
assert analysis.get("os_assessment", {}).get("family") == "macos", analysis.get("os_assessment")
processes = structured("mae_macos_processes")
assert processes.get("status") == "complete", processes.get("limitations")
assert processes.get("kernel_banner", "").startswith("Darwin Kernel Version 13.2.0:"), processes.get("kernel_banner")
assert len(processes.get("processes", [])) == 126, len(processes.get("processes", []))
pid1 = next(row for row in processes["processes"] if row["pid"] == 1)
assert pid1["name"] == "launchd", pid1
arguments = structured("mae_macos_process_arguments")
assert arguments.get("status") == "complete" and arguments.get("process_count") == 1, arguments
assert arguments["processes"][0]["pid"] == 13, arguments["processes"]
expected_arguments = "/usr/libexec/taskgated -s"
assert arguments["processes"][0]["arguments"] == expected_arguments, arguments["processes"]
environment = structured("mae_macos_process_environment")
assert environment.get("status") == "complete" and environment.get("process_count") == 1, environment
assert environment.get("source") == "initial_process_stack", environment
expected_path = "/usr/bin:/bin:/usr/sbin:/sbin"
variables = {item["name"]: item["value"] for item in environment["processes"][0]["environment_variables"]}
assert variables.get("PATH") == expected_path, variables
regions = structured("mae_macos_memory_regions")
assert regions.get("status") == "incomplete" and regions.get("process_count") == 1, regions
assert regions["processes"][0]["pid"] == 13 and len(regions["processes"][0]["regions"]) == 18, regions
first_region = regions["processes"][0]["regions"][0]
assert (first_region["start"], first_region["end"], first_region["protection_text"]) == (0x10fe42000, 0x10fe4e000, "r-x"), first_region
dyld = structured("mae_macos_dyld_maps")
assert dyld.get("status") == "complete" and dyld.get("process_count") == 1, dyld
assert dyld["processes"][0]["declared_image_count"] == 76 and len(dyld["processes"][0]["images"]) == 76, dyld
first_image = dyld["processes"][0]["images"][0]
assert first_image["image_file_path"] == "/usr/libexec/taskgated", first_image
network = structured("mae_macos_network")
assert network.get("status") == "complete" and (network.get("tcp_count"), network.get("udp_count"), network.get("raw_count")) == (4, 23, 0), network

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
for value in ("13.2.0", "126", "launchd", expected_arguments, expected_path, "initial process stack", "incomplete", "76", "/usr/libexec/taskgated", "4", "23"):
    assert value.lower() in final.lower(), (value, final)
assert "0x10fe42000" in final.lower() or str(0x10fe42000) in final, final
assert any(word in final.lower() for word in ("incomplete", "partial")), final
assert any(phrase in final.lower() for phrase in ("capture", "captured", "at the time")), final
print(json.dumps({
    "tools_called": sorted(required),
    "analysis_status": analysis.get("status"),
    "process_status": processes["status"],
    "kernel_banner": processes["kernel_banner"],
    "process_count": len(processes["processes"]),
    "pid_1": pid1,
    "pid_13_arguments": arguments["processes"][0]["arguments"],
    "pid_13_environment": variables,
    "pid_13_first_region": first_region,
    "pid_13_memory_map_status": regions["processes"][0]["status"],
    "pid_13_dyld_image_count": len(dyld["processes"][0]["images"]),
    "pid_13_first_dyld_image": first_image,
    "macos_network_counts": {"tcp": network["tcp_count"], "udp": network["udp_count"], "raw": network["raw_count"]},
    "final_answer": final,
}, indent=2))
PY
