#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"
reference="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/expected-windows-10-17134-files.json"
cache_dir="$(mktemp -d "${TMPDIR:-/tmp}/mae-codex-17134-files-cache.XXXXXX")"
trap 'rm -rf "$cache_dir"' EXIT

pdb_id="1E158A6041094205BE17F93E54DD5E511"
pdb_dir="$cache_dir/mae/windows-symbols/$pdb_id"
mkdir -p "$pdb_dir"
cp "$pdb" "$pdb_dir/ntkrnlmp.pdb"

XDG_CACHE_HOME="$cache_dir" python3 - "$project_dir" "$image" "$pdb" "$reference" <<'PY'
import hashlib
import json
import os
import subprocess
import sys

project, image, pdb, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))

def digest(path):
    value = hashlib.sha256()
    with open(path, "rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()

assert digest(image) == reference["image_sha256"]
assert digest(pdb) == reference["kernel_pdb_sha256"]

prompt = (
    "Use only MAE MCP tools for memory evidence. First call mae_inspect_image "
    "for " + image + ", then call mae_windows_files for that same image "
    "with max_results 10. Report how many rows the focused query returned, "
    "and whether the result is truncated or incomplete. Explain briefly "
    "that pool candidates may be stale or freed and do not prove a file "
    "is currently open. Do not use shell commands or Volatility. Be concise."
)
run = subprocess.run(
    ["codex", "exec", "--ephemeral", "--cd", project, "--sandbox", "read-only", "--json", prompt],
    text=True,
    capture_output=True,
    env=os.environ.copy(),
)
if run.returncode:
    raise SystemExit(
        f"Codex Windows 10 build 17134 file smoke failed ({run.returncode}): "
        f"{run.stderr[-4000:]}"
    )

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
order = [call.get("tool") for call in calls]
required = ["mae_inspect_image", "mae_windows_files"]
assert order[:2] == required, order
by_tool = {}
for call in calls:
    name = call.get("tool")
    result = call.get("result") or {}
    structured_result = result.get(
        "structured_content", result.get("structuredContent")
    )
    if name in required and isinstance(structured_result, dict):
        by_tool.setdefault(name, call)
assert set(by_tool) >= set(required), (order, sorted(by_tool))

def structured(name):
    result = by_tool[name].get("result") or {}
    return result.get("structured_content", result.get("structuredContent", {}))

files = structured("mae_windows_files")
assert files.get("selected_layout") == "PDB-derived AMD64 EPROCESS"
assert files.get("status") == "incomplete" and files.get("truncated")
assert files.get("result_limit") == 10
assert len(files.get("files", [])) == 10
rows_by_address = {
    int(row["physical_address"]): row
    for row in files["files"]
    if row.get("physical_address") is not None
}
addresses = set(rows_by_address)
expected = {int(physical): name for _virtual, physical, name in reference["rows"]}
assert len(expected) == reference["unique_physical_offsets"] == 5588
sample_matches = addresses & set(expected)
assert all(
    rows_by_address[address].get("file_name") == expected[address]
    for address in sample_matches
)

messages = [
    event.get("item", {}).get("text", "") for event in events
    if event.get("type") == "item.completed"
    and event.get("item", {}).get("type") == "agent_message"
]
assert messages, "Codex did not produce a final response"
final = messages[-1]
for text in ("10", "incomplete"):
    assert text.lower() in final.lower(), (text, final)
assert "truncated" in final.lower() or "limit" in final.lower(), final
assert "stale" in final.lower() or "freed" in final.lower(), final

print(json.dumps({
    "tools_called": order,
    "file_status": files["status"],
    "candidate_count": len(files["files"]),
    "bounded_result_rows": len(files["files"]),
    "sample_reference_matches": len(sample_matches),
    "final_answer": final,
}, indent=2))
PY
