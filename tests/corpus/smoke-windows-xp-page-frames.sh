#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/cridex.vmem}"
reference="$project_dir/tests/corpus/expected-cridex-windows.json"
process_output="$(mktemp)"
command_output="$(mktemp)"
trap 'rm -f "$process_output" "$command_output"' EXIT

"$mae_binary" processes "$image" --max-results 1000 --json > "$process_output"
"$mae_binary" windows-command-lines "$image" --max-results 1000 --json > "$command_output"
python3 - "$reference" "$image" "$process_output" "$command_output" <<'PY'
import hashlib,json,sys
reference=json.load(open(sys.argv[1]))
digest=hashlib.sha256()
with open(sys.argv[2],"rb") as image:
    for chunk in iter(lambda:image.read(1024*1024),b""):
        digest.update(chunk)
assert digest.hexdigest()==reference["image"]["sha256"], digest.hexdigest()
process_result=json.load(open(sys.argv[3]))
assert process_result["selected_layout"]=="Windows XP SP3 x86"
assert process_result["selected_paging_mode"]=="PAE", process_result["selected_paging_mode"]
assert process_result["active_list_status"]=="complete", process_result["active_list_diagnostic"]
assert process_result["active_list_count"]==len(reference["processes"])
assert process_result["page_frame_source"]=="flat VMware file-offset hypothesis; physical map unavailable"
actual={p["pid"]:p for p in process_result["processes"]}
expected={p["pid"]:p for p in reference["processes"]}
assert actual.keys()==expected.keys(), (actual.keys()-expected.keys(),expected.keys()-actual.keys())
for pid,row in expected.items():
    process=actual[pid]
    for key,actual_key in (("parent_pid","parent_pid"),("name","image_name"),("kernel_virtual_address","kernel_virtual_address")):
        assert process[actual_key]==row[key], (pid,key,process[actual_key],row[key])
    assert process["active_list_member"] is True, (pid,process["active_list_member"])
command_result=json.load(open(sys.argv[4]))
assert command_result["status"]=="found", command_result["status"]
assert command_result["page_frame_source"]==process_result["page_frame_source"]
actual_commands={p["pid"]:p for p in command_result["command_lines"]}
expected_commands={p["pid"]:p for p in reference["command_lines"]}
assert len(actual_commands)==17 and len(expected_commands)==16
assert actual_commands[4]["status"]=="not_applicable"
for pid,row in expected_commands.items():
    assert actual_commands[pid]["status"]=="found", (pid,actual_commands[pid])
    assert actual_commands[pid]["image_name"]==row["name"]
    assert actual_commands[pid]["command_line"]==row["command_line"], (pid,actual_commands[pid]["command_line"],row["command_line"])
print("Cridex smoke passed: all 17 active processes and all 16 nonempty command lines match Volatility 2; flat-vmem addressing is disclosed")
PY
