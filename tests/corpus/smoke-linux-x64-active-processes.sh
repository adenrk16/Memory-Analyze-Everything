#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/memory.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" "$project_dir/tests/corpus/expected-ubuntu-6.5-linux-pslist.json" <<'PY'
import json
import hashlib
from pathlib import Path
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference_path = Path(reference_path)
reference = json.loads(reference_path.read_text())
image_digest = hashlib.sha256()
with open(image, "rb") as image_file:
    for block in iter(lambda: image_file.read(8 * 1024 * 1024), b""):
        image_digest.update(block)
assert image_digest.hexdigest() == reference["image"]["sha256"]
report = json.loads(
    subprocess.run(
        [binary, "linux-processes", image, "--max-results", "10000", "--json"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
)
assert report["kernel_release"] == "6.5.0-41-generic"
assert report["active_list_status"] == "complete", report["active_list_diagnostic"]
assert report["active_list_count"] == 346
active = [task for task in report["tasks"] if task["active_list_member"] is True]
inactive = [task for task in report["tasks"] if task["active_list_member"] is False]
unknown = [task for task in report["tasks"] if task["active_list_member"] is None]
assert len(active) == 346
assert len(inactive) == 1149
assert not unknown
assert all(task["kernel_virtual_address"] is not None for task in active)
by_pid = {task["pid"]: task for task in active}
assert by_pid[1]["comm"] == "systemd"
assert by_pid[1]["parent_pid"] == 0
assert "forward/back links closed consistently" in report["active_list_diagnostic"]
assert report["truncated"] is False
expected = {row["pid"]: row for row in reference["rows"]}
assert len(expected) == 346
assert set(expected) == set(by_pid)
for pid, row in expected.items():
    task = by_pid[pid]
    assert task["comm"] == row["comm"], (pid, task["comm"], row["comm"])
    assert task["kernel_virtual_address"] == row["kernel_virtual_address"], pid
    expected_parent = row["parent_pid"]
    if expected_parent != 0 and expected_parent not in expected:
        expected_parent = None
    assert task["parent_pid"] == expected_parent, (pid, task["parent_pid"], expected_parent)
print("Linux x86_64 active-process validation passed: all 346 MAE entries match Volatility 2 linux_pslist")
PY
