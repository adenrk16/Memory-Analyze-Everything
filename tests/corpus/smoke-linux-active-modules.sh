#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
corpus_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image_path="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" "$corpus_dir/ulysses-linux-lsmod.txt" <<'PY'
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
result = subprocess.run(
    [binary, "linux-modules", image, "--max-results", "10000", "--json"],
    check=True, capture_output=True, text=True,
)
report = json.loads(result.stdout)
assert report["status"] == "incomplete"
assert report["kernel_release"] == "2.6.26-2-686"
assert report["active_list_status"] == "complete", report.get("active_list_diagnostic")
assert report["active_list_count"] == 38
active_names = {
    module["name"] for module in report["modules"]
    if module["active_list_member"] is True
}
with open(expected_path, encoding="utf-8") as expected_file:
    expected_names = set(expected_file.read().split())
assert active_names == expected_names, {
    "missing": sorted(expected_names - active_names),
    "extra": sorted(active_names - expected_names),
}
assert {"e1000", "ext3", "ipv6"}.issubset(active_names)
print(f"Linux active-module validation passed: {len(active_names)} names match Volatility 2 linux_lsmod")
PY
