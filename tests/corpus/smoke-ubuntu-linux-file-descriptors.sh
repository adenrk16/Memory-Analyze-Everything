#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/memory.vmem}"
output="$(mktemp)"
trap 'python3 -c "import os,sys; os.unlink(sys.argv[1])" "$output"' EXIT

MAE_DISABLE_SYMBOL_DOWNLOAD=1 "$mae_binary" linux-files "$image" --max-results 10000 --json > "$output"
python3 - "$output" "$project_dir/tests/corpus/expected-ubuntu-6.5-linux-lsof.json" <<'PY'
import json,sys
from collections import Counter
result=json.load(open(sys.argv[1]))
expected=json.load(open(sys.argv[2]))["records"]
assert result["status"] == "found", result["status"]
assert any("Paths follow dentry and mount chains" in item for item in result["limitations"]), result["limitations"]
assert not any("do not traverse mount roots" in item for item in result["limitations"]), result["limitations"]
assert result["active_list_status"] == "complete", result["active_list_status"]
assert result["active_list_count"] == 346, result["active_list_count"]
actual={(p["pid"],d["fd"]):(p,d) for p in result["processes"] for d in p["descriptors"]}
assert len(actual) == 4897, len(actual)
path_status=Counter(d["path_status"] for _,d in actual.values())
assert path_status == {"special_dentry_name":2281,"dentry_chain_partial":1513,"dentry_and_mount_chain":1103}, path_status
path_matches=0
anon_inode_differences=0
memfd_reference_differences=0
other_differences=[]
for row in expected:
    process,descriptor=actual[(row["pid"],row["fd"])]
    assert process["comm"] == row["comm"], (row,process["comm"])
    assert process["task_kernel_virtual_address"] == row["task_kernel_virtual_address"], (row,process["task_kernel_virtual_address"])
    if descriptor["path"] == row["path"]:
        path_matches += 1
    elif row["path"] == "anon_inode:[13349]":
        anon_inode_differences += 1
    elif row["path"].startswith("/:["):
        memfd_reference_differences += 1
    else:
        other_differences.append((row,descriptor["path"]))
assert result["total_descriptors"] == len(expected)
assert path_matches == 3314, path_matches
assert anon_inode_differences == 666, anon_inode_differences
assert memfd_reference_differences == 915, memfd_reference_differences
assert len(other_differences) == 2, other_differences[:5]
assert all(row["path"].startswith("<BAD>:") and path == "/" for row,path in other_differences), other_differences[:5]
print("Ubuntu 6.5 Linux file-descriptor smoke passed: all 4,897 Volatility rows match by process, descriptor, and task address; 3,314 paths match exactly, with the remaining 1,583 differences limited to anonymous-inode/memfd naming and two Volatility <BAD> paths")
PY
