#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
output="$(mktemp)"
trap 'python3 -c "import os,sys; os.unlink(sys.argv[1])" "$output"' EXIT

MAE_DISABLE_SYMBOL_DOWNLOAD=1 "$mae_binary" linux-memory-regions "$image" --max-results 10000 --json > "$output"
python3 - "$output" "$project_dir/tests/corpus/expected-ulysses-linux-proc-maps.json" <<'PY'
import json,sys
result=json.load(open(sys.argv[1]))
expected=json.load(open(sys.argv[2]))["records"]
assert result["status"] == "found", result["status"]
assert result["active_list_status"] == "complete", result["active_list_status"]
found=[]
for process in result["processes"]:
    if process["status"] == "not_applicable":
        continue
    assert process["status"] == "complete", (process["pid"],process["diagnostic"])
    found.extend({"pid":process["pid"],"comm":process["comm"],"start":region["start"],"end":region["end"],"permissions":region["permissions"],"file_offset":region["file_offset"],"file_path":region["file_path"]} for region in process["regions"])
reference=[{k:row[k] for k in ("pid","comm","start","end","permissions","file_offset")} for row in expected]
sort_key=lambda row: (row["pid"],row["start"],row["end"],row["permissions"],row["file_offset"])
found_records=[{k:row[k] for k in ("pid","comm","start","end","permissions","file_offset")} for row in found]
assert sorted(found_records,key=sort_key) == sorted(reference,key=sort_key), (len(found),len(reference))
found_by_key={(row["pid"],row["start"]):row for row in found}
path_reference=[row for row in expected if row["path"] not in (None,"[vdso]")]
assert len(path_reference) == 393, len(path_reference)
for row in path_reference:
    actual=found_by_key[(row["pid"],row["start"])]
    assert actual["file_path"] == row["path"], (row,actual["file_path"])
assert result["total_regions"] == len(reference) == 525
print("Linux memory-region smoke passed: all 525 PID/name/range/permission/file-offset records and all 393 comparable file-backed paths match Volatility 2.6.1 linux_proc_maps")
PY
