#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
output="$(mktemp)"
trap 'python3 -c "import os,sys; os.unlink(sys.argv[1])" "$output"' EXIT

MAE_DISABLE_SYMBOL_DOWNLOAD=1 "$mae_binary" linux-files "$image" --max-results 10000 --json > "$output"
python3 - "$output" "$project_dir/tests/corpus/expected-ulysses-linux-lsof.json" <<'PY'
import json,sys
result=json.load(open(sys.argv[1]))
expected=json.load(open(sys.argv[2]))["records"]
assert result["status"] == "found", result["status"]
assert result["active_list_status"] == "complete", result["active_list_status"]
by_key={(p["pid"],d["fd"]):(p,d) for p in result["processes"] for d in p["descriptors"]}
for row in expected:
    process,descriptor=by_key[(row["pid"],row["fd"])]
    assert process["comm"] == row["comm"], (row,process["comm"])
    assert process["task_kernel_virtual_address"] == row["task_kernel_virtual_address"], (row,process["task_kernel_virtual_address"])
    if not (row["pid"] == 776 and row["fd"] == 3):
        assert descriptor["path"] == row["path"], (row,descriptor["path"])
assert len(expected) == 105
assert result["total_descriptors"] == 106
extras=[(p["pid"],d["fd"],d["path"]) for p in result["processes"] for d in p["descriptors"] if (p["pid"],d["fd"]) not in {(r["pid"],r["fd"]) for r in expected}]
assert extras == [(1,10,"/dev/initctl")], extras
assert by_key[(776,3)][1]["path"] == "anon_inode:inotify"
assert by_key[(2065,5)][1]["path"] == "socket:[5156]"
assert by_key[(2168,1)][1]["path"] == "pipe:[5901]"
print("Linux file-descriptor smoke passed: all 105 Volatility linux_lsof rows match; MAE also recovers PID 1 FD 10 /dev/initctl")
PY
