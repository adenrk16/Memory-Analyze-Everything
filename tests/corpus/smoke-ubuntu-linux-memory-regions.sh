#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/memory.vmem}"
output="$(mktemp)"
trap 'python3 -c "import os,sys; os.unlink(sys.argv[1])" "$output"' EXIT

MAE_DISABLE_SYMBOL_DOWNLOAD=1 "$mae_binary" linux-memory-regions "$image" --max-results 100000 --json > "$output"
python3 - "$output" <<'PY'
import json,sys
result=json.load(open(sys.argv[1]))
assert result["status"] == "found", result["status"]
assert result["active_list_status"] == "complete", result["active_list_status"]
assert result["active_list_count"] == 346, result["active_list_count"]
assert result["kernel_release"] == "6.5.0-41-generic", result["kernel_release"]
leaders=[p for p in result["processes"] if p["status"] != "not_applicable"]
threads=[p for p in result["processes"] if p["status"] == "not_applicable"]
assert len(leaders) == 179, len(leaders)
assert len(threads) == 168, len(threads)
assert all(p["status"] == "complete" for p in leaders)
assert all(p["expected_region_count"] == len(p["regions"]) for p in leaders)
assert result["total_regions"] == 79399, result["total_regions"]
path_status_counts = {}
for process in leaders:
    for region in process["regions"]:
        status = region["path_status"]
        path_status_counts[status] = path_status_counts.get(status, 0) + 1
assert path_status_counts == {
    "dentry_and_mount_chain": 61004,
    "dentry_chain": 918,
    "anonymous_mapping": 17477,
}, path_status_counts
assert not result["truncated"]
print("Ubuntu 6.5 maple-tree memory-region smoke passed: all 179 process leaders completed; all 79,399 VMAs match mm_struct.map_count; 61,004 paths include dentry and mount chains")
PY

"$mae_binary" analyze "$image" --json | python3 -c '
import json,sys
report=json.load(sys.stdin)
summary=next(item for item in report["artifact_summaries"] if item["extractor"]=="linux_memory_regions")
assert summary["status"]=="found" and summary["count"]==79399 and not summary["truncated"], summary
print("General analysis reports all 79,399 Ubuntu VMAs without truncation")
'
