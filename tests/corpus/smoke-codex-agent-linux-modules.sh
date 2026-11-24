#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/memory.vmem}"
expected_path="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ubuntu-6.5-linux-lsmod.txt"

python3 - "$project_dir" "$image" "$expected_path" <<'PY'
import hashlib
import json
import subprocess
import sys

project, image, expected_path = sys.argv[1:]
hasher = hashlib.sha256()
with open(image, "rb") as image_file:
    for block in iter(lambda: image_file.read(1024 * 1024), b""):
        hasher.update(block)
digest = hasher.hexdigest()
assert digest == "d718483152a85e82a96c7c260131572556f5aeaf8951f8f73af281fd1840035e"

prompt = (
    "Use only the configured MAE MCP tools for memory evidence. First call "
    "mae_inspect_image and mae_analyze_image for " + image + ", then call "
    "mae_linux_modules for that same image with max_results 10000. Report the "
    "kernel release, active module count, total recovered section rows among "
    "active modules, and one exact section name/address pair from aesni_intel. "
    "State the number of active modules with complete, incomplete, and "
    "unavailable section metadata. Preserve the overall result status and "
    "explain what partial metadata means. Do not use shell commands or "
    "Volatility. Be concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
)
if run.returncode:
    raise SystemExit(f"Codex Linux module smoke failed ({run.returncode}): {run.stderr[-4000:]}")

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
    and event["item"].get("server") == "mae"
]
tool_order = [call.get("tool") for call in calls]
required = ["mae_inspect_image", "mae_analyze_image", "mae_linux_modules"]
assert tool_order[:3] == required, tool_order
by_tool = {call.get("tool"): call for call in calls}

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

analysis = structured("mae_analyze_image")
assert analysis.get("os_assessment", {}).get("family") == "linux", analysis.get("os_assessment")
modules = structured("mae_linux_modules")
assert modules.get("kernel_release") == "6.5.0-41-generic", modules
assert modules.get("active_list_status") == "complete", modules.get("active_list_diagnostic")
assert modules.get("active_list_count") == 51, modules.get("active_list_count")
assert modules.get("status") == "incomplete" and not modules.get("truncated"), modules

active = [module for module in modules["modules"] if module.get("active_list_member") is True]
with open(expected_path, encoding="utf-8") as expected_file:
    expected = set(expected_file.read().split())
assert {module["name"] for module in active} == expected
assert len(active) == 51
section_statuses = {}
for module in active:
    status = module["section_status"]
    section_statuses[status] = section_statuses.get(status, 0) + 1
assert section_statuses == {"complete": 47, "incomplete": 2, "not_available": 2}, section_statuses
assert sum(len(module["sections"]) for module in active) == 1179
aesni = next(module for module in active if module["name"] == "aesni_intel")
text_address = next(
    section["virtual_address"] for section in aesni["sections"]
    if section["name"] == ".text"
)
assert text_address == 0xFFFFFFFFC064A000, hex(text_address)

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
for expected_text in (
    "6.5.0-41-generic", "51", "1,179", "47", "2", "incomplete"
):
    assert expected_text.lower() in final.lower(), (expected_text, final)
assert any(address in final.lower() for address in (hex(text_address), str(text_address))), final
assert "aesni_intel" in final and "partial" in final.lower(), final

print(json.dumps({
    "tools_called": tool_order,
    "analysis_status": analysis.get("status"),
    "module_status": modules["status"],
    "active_module_count": len(active),
    "active_section_statuses": section_statuses,
    "section_rows": 1179,
    "aesni_intel_text": hex(text_address),
    "final_answer": final,
}, indent=2))
PY
