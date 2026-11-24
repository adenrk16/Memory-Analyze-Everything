#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"

python3 - "$project_dir" "$image" <<'PY'
import json
import subprocess
import sys

project, image = sys.argv[1:]
prompt = (
    "Use only the configured MAE MCP tools for evidence. Inspect and analyze "
    f"{image}, then call mae_linux_dmesg. Report the kernel release, recovered "
    "message count, and quote the complete Linux version record and final "
    "network-related record exactly as returned by MAE. Explain what these "
    "kernel log records support and do not infer activity after the capture. "
    "Do not use Volatility or shell commands. Keep the answer concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex Linux dmesg smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
required = {"mae_inspect_image", "mae_analyze_image", "mae_linux_dmesg"}
missing = required - set(by_tool)
if missing:
    raise SystemExit(f"Codex omitted MAE tools {sorted(missing)}; called {sorted(by_tool)}")

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

analysis = structured("mae_analyze_image")
assert analysis.get("os_assessment", {}).get("family") == "linux", analysis.get("os_assessment")
dmesg = structured("mae_linux_dmesg")
assert dmesg.get("status") == "complete" and dmesg.get("kernel_release") == "2.6.26-2-686", dmesg
assert dmesg.get("message_count") == 278, dmesg.get("message_count")
version_record = next(line for line in dmesg["text"].splitlines() if "Linux version 2.6.26-2-686" in line)
network_record = "<7>[   43.518801] eth0: no IPv6 routers present"
assert dmesg["text"].splitlines()[-1] == network_record, dmesg["text"].splitlines()[-1]

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
assert "2.6.26-2-686" in final and "278" in final, final
assert version_record in final, final
assert network_record in final, final
assert any(
    phrase in final.lower()
    for phrase in ("captured", "at capture", "after the memory capture", "kernel log")
), final
print(json.dumps({
    "tools_called": sorted(required),
    "analysis_status": analysis.get("status"),
    "dmesg_status": dmesg["status"],
    "kernel_release": dmesg["kernel_release"],
    "message_count": dmesg["message_count"],
    "version_record": version_record,
    "network_record": network_record,
    "final_answer": final,
}, indent=2))
PY
