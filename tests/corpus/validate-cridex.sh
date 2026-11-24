#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/cridex.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_sha256="02a63be2fcf3a63446c3c8ca9151aff963f888204d141e46c6be60ddde7c3e8d"

actual_sha256="$(sha256sum "$image_path" | awk '{print $1}')"
if [[ "$actual_sha256" != "$expected_sha256" ]]; then
    printf 'Unexpected Cridex image SHA-256: %s\n' "$actual_sha256" >&2
    exit 1
fi

"$mae_binary" processes "$image_path" --max-results 1000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["status"]=="found", r["status"]
assert r["selected_layout"]=="Windows XP SP3 x86", r["selected_layout"]
assert r["active_list_status"]=="complete", r["active_list_diagnostic"]
assert r["active_list_count"]==17, r["active_list_count"]
assert len(r["processes"])==17, len(r["processes"])
by_pid={p["pid"]:p for p in r["processes"]}
assert by_pid[1640]["image_name"]=="reader_sl.exe"
assert by_pid[1640]["parent_pid"]==1484
assert all(p["active_list_member"] is True for p in r["processes"])
print("Cridex validation passed: all 17 active processes; PID 1640 reader_sl.exe parent 1484")
'
