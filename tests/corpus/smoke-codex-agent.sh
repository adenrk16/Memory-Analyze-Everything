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
    "Use the MAE MCP tools only for memory evidence. Inspect and analyze "
    f"{image}, then call mae_linux_processes for that image. Report the OS "
    "family, overall analysis status, validated active-list count, PID 1's "
    "effective capability names, and two "
    "example process names and PIDs. Then answer this follow-up about the "
    "process list: call mae_linux_process_memory for PID 2169 and report its "
    "command line. Then call mae_linux_find_file without a path_filter and "
    "with max_results 200. Use the first pathless inode address in that tool's "
    "text summary to call mae_linux_page_cache. Report that the path is "
    "unavailable and state the completed page-cache result, including zero "
    "pages if none are resident. Do not stop before calling page cache. Keep "
    "the response concise and preserve incomplete status."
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
    raise SystemExit(f"Codex agent smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
required = {
    "mae_inspect_image",
    "mae_analyze_image",
    "mae_linux_processes",
    "mae_linux_process_memory",
    "mae_linux_find_file",
    "mae_linux_page_cache",
}
missing = required - set(by_tool)
if missing:
    final_text = "\n".join(
        event.get("item", {}).get("text", "") for event in events
        if event.get("type") == "item.completed"
        and event.get("item", {}).get("type") == "agent_message"
    )
    raise SystemExit(
        f"Codex omitted tools {sorted(missing)}; called {sorted(by_tool)}; "
        f"final response: {final_text[-2000:]}"
    )

content_sizes = {}
for name in required:
    result = by_tool[name].get("result") or {}
    content = result.get("content") or []
    assert content and content[0].get("type") == "text", name
    content_sizes[name] = len(content[0].get("text", ""))
    assert content_sizes[name] < 400, (name, content_sizes[name])

analysis_result = by_tool["mae_analyze_image"].get("result") or {}
analysis = analysis_result.get("structured_content", analysis_result.get("structuredContent", {}))
assert analysis.get("status") == "incomplete", analysis.get("status")
assert analysis.get("os_assessment", {}).get("family") == "linux"
process_result = by_tool["mae_linux_processes"].get("result") or {}
processes = process_result.get("structured_content", process_result.get("structuredContent", {}))
assert processes.get("active_list_status") == "complete"
assert processes.get("active_list_count", 0) > 0
init = next(process for process in processes["tasks"] if process.get("pid") == 1)
effective_capabilities = init.get("credentials", {}).get("cap_effective")
assert effective_capabilities and "CAP_CHOWN" in effective_capabilities["names"], init
memory_result = by_tool["mae_linux_process_memory"].get("result") or {}
process_memory = memory_result.get("structured_content", memory_result.get("structuredContent", {}))
rows = process_memory.get("processes") or []
assert any(
    row.get("pid") == 2169
    and row.get("status") == "found"
    and row.get("command_line") == "nc 192.168.56.1 8888"
    for row in rows
), process_memory
find_file_result = by_tool["mae_linux_find_file"].get("result") or {}
find_files = find_file_result.get(
    "structured_content", find_file_result.get("structuredContent", {})
)
first_pathless = next(
    file for file in find_files["files"] if file.get("path") is None
)
pathless = first_pathless
page_cache_result = by_tool["mae_linux_page_cache"].get("result") or {}
page_cache = page_cache_result.get(
    "structured_content", page_cache_result.get("structuredContent", {})
)
assert page_cache.get("status") == "not_found", page_cache
assert page_cache.get("inode_kernel_address") == pathless["inode_kernel_address"], page_cache
assert page_cache.get("cached_page_count") == 0, page_cache

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
assert "incomplete" in final.lower(), final
assert str(processes["active_list_count"]) in final, final
assert "CAP_CHOWN" in final, final
assert "nc 192.168.56.1 8888" in final, final
assert str(pathless["inode_number"]) in final, final
final_lower = final.lower()
assert any(
    phrase in final_lower
    for phrase in (
        "unavailable", "no path", "no available path", "path=null", "pathless"
    )
), final
assert any(
    phrase in final_lower
    for phrase in ("0 resident pages", "0 cached pages", "no resident pages")
), final
usage = next(
    (event.get("usage") for event in reversed(events) if event.get("type") == "turn.completed"),
    None,
)
print(json.dumps({
    "tools_called": sorted(required),
    "content_text_characters": content_sizes,
    "analysis_status": analysis["status"],
    "active_list_count": processes["active_list_count"],
    "pathless_inode": pathless["inode_number"],
    "pathless_page_cache_status": page_cache["status"],
    "pathless_cached_pages": page_cache["cached_page_count"],
    "final_answer": final,
    "usage": usage,
}, indent=2))
PY
