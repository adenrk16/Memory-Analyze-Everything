#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
corpus_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
image_path="${1:-/home/rayserver/memory/memory.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" "$corpus_dir/ubuntu-6.5-linux-lsmod.txt" <<'PY'
import hashlib
import json
import subprocess
import sys

binary, image, expected_path = sys.argv[1:]
digest = hashlib.sha256()
with open(image, "rb") as image_file:
    for block in iter(lambda: image_file.read(8 * 1024 * 1024), b""):
        digest.update(block)
assert digest.hexdigest() == "d718483152a85e82a96c7c260131572556f5aeaf8951f8f73af281fd1840035e"

result = subprocess.run(
    [binary, "linux-modules", image, "--max-results", "10000", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
report = json.loads(result.stdout)
assert report["kernel_release"] == "6.5.0-41-generic"
assert report["active_list_status"] == "complete", report["active_list_diagnostic"]
assert report["active_list_count"] == 51
assert report["truncated"] is False
active = {module["name"] for module in report["modules"] if module["active_list_member"] is True}
active_modules = [module for module in report["modules"] if module["active_list_member"] is True]
inactive = [module for module in report["modules"] if module["active_list_member"] is False]
unknown = [module for module in report["modules"] if module["active_list_member"] is None]
with open(expected_path, encoding="utf-8") as expected_file:
    expected = set(expected_file.read().split())
assert active == expected, {"missing": sorted(expected - active), "extra": sorted(active - expected)}
assert len(active) == 51
assert len(inactive) == 442
assert not unknown
section_statuses = {}
for module in active_modules:
    section_statuses[module["section_status"]] = section_statuses.get(module["section_status"], 0) + 1
assert section_statuses == {"complete": 47, "incomplete": 2, "not_available": 2}, section_statuses
assert sum(len(module["sections"]) for module in active_modules) == 1179
aesni = next(module for module in active_modules if module["name"] == "aesni_intel")
aesni_sections = {section["name"]: section["virtual_address"] for section in aesni["sections"]}
assert len(aesni_sections) == 34
assert aesni_sections[".text"] == aesni["core_base"]
assert {".text", ".data", ".bss"}.issubset(aesni_sections)
print(
    "Linux x86_64 active-module validation passed: all 51 names match Volatility 2; "
    "1,179 profile-described section records recovered across 47 complete modules"
)
PY
