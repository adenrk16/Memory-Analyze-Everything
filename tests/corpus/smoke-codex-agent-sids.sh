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
    f"{image}, then call mae_windows_sids for PID 4. Report the OS, plugin "
    "status, process name and active-list membership, and list each recovered "
    "SID with its recognized name, if present, and raw group attributes. Preserve incomplete analysis status "
    "if present. Explain these are primary-token groups and report the "
    "profile-name resolution status. Keep the answer concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex SIDs smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
required = {"mae_inspect_image", "mae_analyze_image", "mae_windows_sids"}
missing = required - set(by_tool)
if missing:
    raise SystemExit(f"Codex omitted MAE tools {sorted(missing)}; called {sorted(by_tool)}")

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

analysis = structured("mae_analyze_image")
assert analysis.get("os_assessment", {}).get("family") == "windows", analysis.get("os_assessment")
sid_summary = next((row for row in analysis.get("artifact_summaries", []) if row.get("extractor") == "windows_sids"), None)
assert sid_summary and any("S-1-5-18" in example for example in sid_summary.get("examples", [])), sid_summary
sids = structured("mae_windows_sids")
assert sids.get("status") == "found", sids.get("status")
assert sids.get("profile_name_resolution_status") == "not_needed", sids.get("profile_name_resolution_status")
system = next(row for row in sids["processes"] if row.get("pid") == 4)
assert system["image_name"] == "System" and system["active_list_member"] is True, system
expected = ["S-1-5-18", "S-1-5-32-544", "S-1-1-0", "S-1-5-11", "S-1-16-16384"]
assert [row["sid"] for row in system["sids"]] == expected, system["sids"]
assert [row["attributes"] for row in system["sids"]] == [0, 14, 7, 7, 96], system["sids"]

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
assert "System" in final and "S-1-5-18" in final and "S-1-5-32-544" in final, final
assert "Local System" in final and "Administrators" in final, final
assert any(word in final.lower() for word in ("primary token", "primary-token")), final
usage = next(
    (event.get("usage") for event in reversed(events) if event.get("type") == "turn.completed"),
    None,
)
print(json.dumps({
    "tools_called": sorted(required),
    "analysis_status": analysis.get("status"),
    "sid_summary_count": sid_summary.get("count"),
    "process": system["image_name"],
    "active_list_member": system["active_list_member"],
    "sids": expected,
    "final_answer": final,
    "usage": usage,
}, indent=2))
PY
