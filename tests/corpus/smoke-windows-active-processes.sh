#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows_image="${1:-/home/rayserver/memory/Challenge.raw}"
reference="$project_dir/tests/corpus/expected-windows-7-pslist.json"

"$mae_binary" processes "$windows_image" --max-results 1000 --json | python3 -c '
import hashlib,json,sys
r=json.load(sys.stdin)
expected=json.load(open(sys.argv[1]))
digest=hashlib.sha256()
with open(sys.argv[2],"rb") as image:
    for chunk in iter(lambda:image.read(1024*1024),b""):
        digest.update(chunk)
assert digest.hexdigest()==expected["image"]["sha256"], digest.hexdigest()
assert r["selected_layout"]==expected["layout"], r["selected_layout"]
assert r["status"]=="found", r["status"]
assert r["active_list_status"]=="incomplete", r["active_list_status"]
assert r["active_list_count"]==len(expected["processes"]), r["active_list_count"]
assert "backward tail link is inconsistent" in r["active_list_diagnostic"], r["active_list_diagnostic"]
actual={p["pid"]:{"pid":p["pid"],"parent_pid":p["parent_pid"],"name":p["image_name"],"kernel_virtual_address":p["kernel_virtual_address"],"active_list_member":p["active_list_member"]} for p in r["processes"]}
reference={p["pid"]:p for p in expected["processes"]}
assert actual.keys()==reference.keys(), (actual.keys()-reference.keys(),reference.keys()-actual.keys())
for pid,process in reference.items():
    for key in ("parent_pid","name","kernel_virtual_address"):
        assert actual[pid][key]==process[key], (pid,key,actual[pid][key],process[key])
    assert actual[pid]["active_list_member"] is True, (pid,actual[pid])
print("Windows 7 process smoke passed: all {} process, parent, and kernel-VA rows match Volatility 2 pslist; list tail inconsistency remains explicit".format(len(actual)))
' "$reference" "$windows_image"

"$mae_binary" analyze "$windows_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"]=="windows_processes")
assert s["count"]==53, s["count"]
assert any("active_list_member=true" in example and "kernel_virtual_address=0x" in example for example in s["examples"]), s["examples"]
assert any("tail link is inconsistent" in limitation for limitation in s["limitations"]), s["limitations"]
print("General Windows analysis preserves process-list state, kernel addresses, and the list-head diagnostic")
'
