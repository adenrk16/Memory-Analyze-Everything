#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/memory.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" <<'PY'
import json
import subprocess
import sys

binary, image = sys.argv[1:]
output = subprocess.run(
    [binary, "linux-dmesg", image, "--json"],
    capture_output=True,
    text=True,
    check=True,
)
report = json.loads(output.stdout)
assert report["extractor"] == "linux_dmesg"
assert report["status"] == "complete"
assert report["kernel_release"] == "6.5.0-41-generic"
assert report["format"] == "modern_printk_ringbuffer"
assert report["message_count"] and report["message_count"] > 100
assert report["buffer_length"] and report["buffer_length"] > 0
assert any(
    "init_mm.pgd and init_task physical mapping" in check
    for check in report["completed_checks"]
), report["completed_checks"]
assert "Linux version 6.5.0-41-generic" in report["text"]
assert "Command line: BOOT_IMAGE=/boot/vmlinuz-6.5.0-41-generic" in report["text"]
assert "Only finalized records" in " ".join(report["limitations"])
print(
    "Modern Linux dmesg smoke passed: recovered "
    f"{report['message_count']} finalized records from the Ubuntu 6.5 printk ring"
)
PY
