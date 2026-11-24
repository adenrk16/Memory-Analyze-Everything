#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
reference="$project_dir/tests/corpus/expected-ulysses-linux-dmesg.txt"

python3 - "$mae_binary" "$image_path" "$reference" <<'PY'
import json
import pathlib
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
output = subprocess.run(
    [binary, "linux-dmesg", image, "--json"],
    capture_output=True,
    text=True,
    check=True,
)
reference = pathlib.Path(reference_path).read_text()
report = json.loads(output.stdout)
assert report["status"] == "complete"
assert report["extractor"] == "linux_dmesg"
assert report["kernel_release"] == "2.6.26-2-686"
assert report["profile_source"].endswith("Debian5_26-mae-generated.zip")
assert report["format"] == "legacy_char_buffer"
assert report["buffer_length"] == 131072
assert report["message_count"] == 278
assert report["text"].rstrip("\n") == reference.rstrip("\n")
print("Linux dmesg smoke passed: all 278 Ulysses records exactly match the Volatility 2.6.1 linux_dmesg reference")
PY
