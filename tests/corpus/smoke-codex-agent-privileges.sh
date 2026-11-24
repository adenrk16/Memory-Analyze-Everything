#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"

python3 - "$project_dir" "$image" <<'PY'
import json
import subprocess
import sys

project, image = sys.argv[1:]
prompt = (
    "Use MAE MCP tools only for memory evidence. Inspect and analyze "
    f"{image}, then call mae_windows_privileges for PID 4. Report the OS, "
    "plugin status, process name and active-list membership, and list enabled "
    "privileges. State that the data describes the captured primary token, "
    "not proof a privilege was exercised. Preserve incomplete overall-analysis "
    "status if present. Keep the answer concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex privileges smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
required = {"mae_inspect_image", "mae_analyze_image", "mae_windows_privileges"}
missing = required - set(by_tool)
if missing:
    raise SystemExit(f"Codex omitted MAE tools {sorted(missing)}; called {sorted(by_tool)}")

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

analysis = structured("mae_analyze_image")
assert analysis.get("os_assessment", {}).get("family") == "windows", analysis.get("os_assessment")
privileges = structured("mae_windows_privileges")
assert privileges.get("status") == "found", privileges.get("status")
system = next(row for row in privileges["processes"] if row.get("pid") == 4)
assert system["image_name"] == "System" and system["active_list_member"] is True, system
debug = next(row for row in system["privileges"] if row["name"] == "SeDebugPrivilege")
assert debug["present"] and debug["enabled"] and debug["enabled_by_default"], debug

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
assert "System" in final and "SeDebugPrivilege" in final, final
assert any(word in final.lower() for word in ("primary token", "token privilege", "token's")), final
usage = next(
    (event.get("usage") for event in reversed(events) if event.get("type") == "turn.completed"),
    None,
)
print(json.dumps({
    "tools_called": sorted(required),
    "analysis_status": analysis.get("status"),
    "process": system["image_name"],
    "active_list_member": system["active_list_member"],
    "enabled_debug_privilege": debug["enabled"],
    "final_answer": final,
    "usage": usage,
}, indent=2))
PY
