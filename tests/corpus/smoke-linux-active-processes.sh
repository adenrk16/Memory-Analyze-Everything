#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" <<'PY'
import json
import subprocess
import sys

binary, image = sys.argv[1:]
process = subprocess.run(
    [binary, "linux-processes", image, "--max-results", "10000", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
report = json.loads(process.stdout)
assert report["kernel_release"] == "2.6.26-2-686"
assert report["active_list_status"] == "complete", report["active_list_diagnostic"]
assert report["active_list_count"] == 41
active = [task for task in report["tasks"] if task["active_list_member"] is True]
inactive = [task for task in report["tasks"] if task["active_list_member"] is False]
unknown = [task for task in report["tasks"] if task["active_list_member"] is None]
assert len(active) == 41
assert len(inactive) == 15
assert not unknown
assert all(task["pid"] != 0 for task in active)
by_pid = {task["pid"]: task for task in active}
assert by_pid[1]["parent_pid"] == 0
assert by_pid[1]["kernel_virtual_address"] is not None
assert by_pid[1]["credentials_status"] == "found", by_pid[1]
assert by_pid[1]["credentials"]["uid"] == 0 and by_pid[1]["credentials"]["gid"] == 0
for pid, comm in {1687: "sshd", 1942: "exim4", 2065: "sh"}.items():
    assert by_pid[pid]["comm"] == comm
    assert by_pid[pid]["parent_pid"] == 1

task = by_pid[1687]
virtual_read = json.loads(subprocess.run(
    [binary, "read-process-memory", image, "--pid", "1687", "--address",
     hex(task["kernel_virtual_address"]), "--length", "32", "--json"],
    check=True, capture_output=True, text=True,
).stdout)
assert virtual_read["status"] == "found", virtual_read
with open(image, "rb") as source:
    source.seek(task["file_offset"])
    expected_bytes = source.read(32)
assert bytes.fromhex(virtual_read["data_hex"]) == expected_bytes, virtual_read
print("Linux shared-kernel mapping read passed: PID 1687 virtual bytes match the recovered task file offset")

analysis = json.loads(
    subprocess.run(
        [binary, "analyze", image, "--json"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
)
summary = next(
    item for item in analysis["artifact_summaries"]
    if item["extractor"] == "linux_processes"
)
assert any("active_list_member=true" in item for item in summary["examples"])
assert any("uid=0" in item for item in summary["examples"])
assert any("Active task list status=complete count=41" in item for item in summary["limitations"])
print("Linux active-process validation passed: 41 linked tasks and 15 inactive scan candidates")
PY
