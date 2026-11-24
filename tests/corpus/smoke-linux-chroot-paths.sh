#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/la57-chroot-test/chroot.elf}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image" <<'PY'
import json
import subprocess
import sys

binary, image = sys.argv[1:]

def call(args, input=None):
    return subprocess.run(args, input=input, check=True, capture_output=True, text=True)

processes = json.loads(call([binary, "linux-processes", image, "--json"]).stdout)
assert processes["kernel_release"] == "6.5.0-41-generic", processes
assert processes["active_list_status"] == "complete", processes
chroot_task = next(
    task for task in processes["tasks"]
    if task["pid"] == 80 and task["comm"] == "busybox" and task["active_list_member"] is True
)
memory = json.loads(call([
    binary, "linux-process-memory", image, "--pid", str(chroot_task["pid"]), "--json",
]).stdout)
chroot_memory = next(row for row in memory["processes"] if row["pid"] == chroot_task["pid"])
assert chroot_memory["command_line"] == "/bin/busybox sleep 600", chroot_memory
assert "PWD=/" in chroot_memory["environment"], chroot_memory

files = json.loads(call([
    binary, "linux-find-files", image, "--path", "/chroot/etc/passwd",
    "--max-results", "10", "--json",
]).stdout)
assert files["status"] == "found" and files["mount_count"] == 5, files
assert any("selected alternate hlist mount-hash layout" in item for item in files["diagnostics"]), files
passwd = next(row for row in files["files"] if row["path"] == "/chroot/etc/passwd")
assert passwd["inode_number"] == 17 and passwd["size_bytes"] == 90, passwd
view = next(
    view for view in passwd["process_path_views"]
    if chroot_task["pid"] in view["process_ids"]
)
assert view["process_root_path"] == "/chroot", view
assert view["path_from_process_root"] == "/etc/passwd", view
assert view["process_root_mount_address"] > 0, view

marker = json.loads(call([
    binary, "linux-find-files", image, "--path", "/chroot/etc/mae-marker",
    "--max-results", "10", "--json",
]).stdout)
marker_row = next(row for row in marker["files"] if row["path"] == "/chroot/etc/mae-marker")
marker_view = next(view for view in marker_row["process_path_views"] if chroot_task["pid"] in view["process_ids"])
assert marker_view["path_from_process_root"] == "/etc/mae-marker", marker_view

mcp = call(
    [binary, "mcp"],
    input=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "mae_linux_find_file", "arguments": {
            "path": image, "path_filter": "/chroot/etc/passwd", "max_results": 10,
        }},
    }) + "\n",
)
mcp_result = json.loads(mcp.stdout.splitlines()[0])["result"]["structuredContent"]
mcp_passwd = next(row for row in mcp_result["files"] if row["path"] == "/chroot/etc/passwd")
mcp_view = next(view for view in mcp_passwd["process_path_views"] if chroot_task["pid"] in view["process_ids"])
assert mcp_view["path_from_process_root"] == "/etc/passwd", mcp_view

print(
    "Linux chroot corpus smoke passed: recovered real /chroot/etc/passwd, "
    "translated it to /etc/passwd for PID 80, and validated the result through CLI and Codex MCP"
)
PY
