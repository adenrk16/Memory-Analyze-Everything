#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
temp_dir="$(mktemp -d)"
trap 'rm -rf "$temp_dir"' EXIT

image="$temp_dir/raw.bin"
session="$temp_dir/session.json"
stdout="$temp_dir/stdout.json"
printf 'small raw image' > "$image"

"$mae_binary" analyze "$image" --json --save "$session" > "$stdout"
python3 - "$session" "$stdout" <<'PY'
import json, pathlib, sys

session = json.loads(pathlib.Path(sys.argv[1]).read_text())
stdout = json.loads(pathlib.Path(sys.argv[2]).read_text())
assert session["schema_version"] == 1
assert session == stdout
assert session["image"]["size_bytes"] == 15
assert session["status"] == "incomplete"
PY

cp "$session" "$temp_dir/original.json"
if "$mae_binary" analyze "$image" --json --save "$session" > /dev/null 2>&1; then
  echo "expected --save to reject an existing file" >&2
  exit 1
fi
cmp "$session" "$temp_dir/original.json"
printf 'Analysis-snapshot smoke passed: versioned JSON saved and existing snapshots were preserved\n'
