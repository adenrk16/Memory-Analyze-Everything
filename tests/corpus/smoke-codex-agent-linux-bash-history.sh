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
    "Use only MAE MCP tools for memory evidence. Inspect and analyze "
    f"{image}, then call mae_linux_bash_history and mae_linux_bash_hash "
    "for PID 2042. Report the "
    "overall status, recovered entry count, and these exact commands if "
    "present: `sudo dd if=/dev/sda | nc 192.168.56.1 4444`, "
    "`dd if=/dev/sda1 | nc 192.168.56.1 8888`, and "
    "`memdump | nc 192.168.56.1 8888`. Include their recovered timestamps "
    "and state that history does not prove a command completed successfully. "
    "For the hash table, report the command and executable path for each row "
    "and explain that lookup state does not prove execution. "
    "Keep the response concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex Bash-history smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
required = {"mae_inspect_image", "mae_analyze_image", "mae_linux_bash_history", "mae_linux_bash_hash"}
missing = required - set(by_tool)
if missing:
    raise SystemExit(f"Codex omitted MAE tools {sorted(missing)}; called {sorted(by_tool)}")

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

analysis = structured("mae_analyze_image")
assert analysis.get("os_assessment", {}).get("family") == "linux", analysis.get("os_assessment")
history = structured("mae_linux_bash_history")
assert history.get("status") == "found" and history.get("total_entry_count") == 60, history
process = next(row for row in history["processes"] if row.get("pid") == 2042)
assert process.get("status") == "complete" and process.get("active_list_member") is True, process
commands = {row["command"]: row["timestamp_unix_seconds"] for row in process["entries"]}
expected = {
    "sudo dd if=/dev/sda | nc 192.168.56.1 4444": 1297001079,
    "dd if=/dev/sda1 | nc 192.168.56.1 8888": 1297002283,
    "memdump | nc 192.168.56.1 8888": 1297003349,
}
assert all(commands.get(command) == timestamp for command, timestamp in expected.items()), commands
hash_report = structured("mae_linux_bash_hash")
assert hash_report.get("status") == "found" and hash_report.get("total_entry_count") == 2, hash_report
hash_rows = {
    (entry["command"], entry["path"], entry["times_found"])
    for process in hash_report["processes"] for entry in process["entries"]
}
assert hash_rows == {("ifconfig", "/sbin/ifconfig", 1), ("mesg", "/usr/bin/mesg", 1)}, hash_rows

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
for command in expected:
    assert command in final, final
for command, path in (("ifconfig", "/sbin/ifconfig"), ("mesg", "/usr/bin/mesg")):
    assert command in final and path in final, final
assert "history" in final.lower() and any(
    phrase in final.lower()
    for phrase in ("does not prove", "not prove", "doesn't prove", "cannot prove")
), final
print(json.dumps({
    "tools_called": sorted(required),
    "analysis_status": analysis.get("status"),
    "history_status": history["status"],
    "entry_count": history["total_entry_count"],
    "hash_status": hash_report["status"],
    "hash_entries": sorted(hash_rows),
    "commands": expected,
    "final_answer": final,
}, indent=2))
PY
