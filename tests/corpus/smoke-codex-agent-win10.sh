#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/WinDump.mem}"

python3 - "$project_dir" "$image" <<'PY'
import json
import subprocess
import sys

project, image = sys.argv[1:]
prompt = (
    "Use only MAE MCP tools for memory evidence. Inspect and analyze "
    f"{image}, then call mae_windows_processes for PID 4 on the same image "
    "without supplying a PDB path. Report the OS family, overall analysis status, "
    "process candidate count, number of validated active-list members, and PID 4's "
    "image name and active-list status. Explain why active-list membership is "
    "incomplete and clearly distinguish "
    "process candidates from confirmed active processes. Do not claim all "
    "candidates are active. Keep the response concise."
)
run = subprocess.run(
    [
        "codex", "exec", "--ephemeral", "--cd", project,
        "--sandbox", "read-only", "--json", prompt,
    ],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex Windows 10 smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
required = {"mae_inspect_image", "mae_analyze_image", "mae_windows_processes"}
missing = required - set(by_tool)
if missing:
    raise SystemExit(f"Codex omitted MAE tools {sorted(missing)}; called {sorted(by_tool)}")

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

def tool_text(name):
    result = by_tool[name].get("result") or {}
    return " ".join(
        item.get("text", "") for item in result.get("content", [])
        if item.get("type") == "text"
    )

def tool_status(name, output):
    status = output.get("status")
    if status:
        return status
    # Codex may preserve the complete structured evidence except for the
    # top-level status field. The MCP text summary carries the same status.
    result = by_tool[name].get("result") or {}
    for item in result.get("content", []):
        text = item.get("text", "")
        for field in text.split():
            if field.startswith("status="):
                return field.partition("=")[2]
    return None

analysis = structured("mae_analyze_image")
analysis_status = tool_status("mae_analyze_image", analysis)
if analysis_status is not None:
    assert analysis_status == "incomplete", (analysis_status, analysis)
if analysis:
    assert analysis.get("os_assessment", {}).get("family") == "windows", analysis.get("os_assessment")
    process_summary = next(
        item for item in analysis.get("artifact_summaries", [])
        if item.get("extractor") == "windows_processes"
    )
    assert process_summary.get("count") == 192, process_summary

process_text = tool_text("mae_windows_processes")
if process_text:
    for evidence in (
        "status=found",
        "candidate_count=192",
        "process_filter=4",
        "layout=PDB-derived AMD64 EPROCESS",
        "active_list_status=incomplete",
        "active_list_count=138",
        "invalid pointer",
        "pid=4:name=System:active_list_member=true",
    ):
        assert evidence in process_text, (evidence, process_text)

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
lower = final.lower()
assert "windows" in lower, final
assert "192" in final and "system" in lower and "incomplete" in lower, final
assert "pid 4" in lower and any(word in lower for word in ("member", "belongs to", "in the active list")), final
assert any(word in lower for word in ("candidate", "unclassified", "unknown")), final
assert "138" in final and any(word in lower for word in ("unknown", "unclassified")), final
assert any(word in lower for word in ("invalid pointer", "corrupt link", "bad link")), final

usage = next(
    (event.get("usage") for event in reversed(events) if event.get("type") == "turn.completed"),
    None,
)
print(json.dumps({
    "tools_called": sorted(required),
    "analysis_status": analysis_status or "confirmed_in_final_response",
    "process_summary": process_text,
    "final_answer": final,
    "usage": usage,
}, indent=2))
PY
