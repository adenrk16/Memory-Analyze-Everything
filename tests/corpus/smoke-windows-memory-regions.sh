#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"

"$mae_binary" windows-memory-regions "$windows7_image" --max-results 10000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["selected_layout"] == "Windows 6.1.7601 x64", r["selected_layout"]
assert r["status"] == "incomplete", r["status"]
assert len(r["processes"]) == 53, len(r["processes"])
assert sum(p["status"] == "complete" for p in r["processes"]) == 46
assert sum(p["status"] == "not_applicable" for p in r["processes"]) == 1
assert len(r["regions"]) >= 7000, len(r["regions"])
assert sum(x["pid"] == 400 for x in r["regions"]) == 121
assert any(x["pid"] == 400 and x["protection"] == "PAGE_EXECUTE_WRITECOPY" for x in r["regions"])
pid400=[x for x in r["regions"] if x["pid"] == 400]
named=[x for x in pid400 if x["mapped_file_name"]]
assert len(pid400) == 121, len(pid400)
assert len(named) == 63, len(named)
assert any(x["start_address"] == 0x77630000 and x["mapped_file_name"] == "\\Windows\\System32\\ntdll.dll" for x in named)
print("Windows 7 VAD smoke passed: {} regions; {} PID 400 mapped filenames; 46 VAD trees complete, System not applicable".format(len(r["regions"]),len(named)))
'

"$mae_binary" windows-memory-regions "$xp_image" --max-results 5000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["selected_layout"] == "Windows XP SP3 x86", r["selected_layout"]
assert "validated XP paging mode: PAE" in r["completed_checks"], r
assert r["status"] == "found", r["status"]
assert len(r["processes"]) == 17, len(r["processes"])
assert sum(p["status"] == "complete" for p in r["processes"]) == 16
assert sum(p["status"] == "not_applicable" for p in r["processes"]) == 1
assert len(r["regions"]) == 2019, len(r["regions"])
assert sum(x["pid"] == 1640 for x in r["regions"]) == 56
reader_regions=[x for x in r["regions"] if x["pid"] == 1640 and x["mapped_file_name"]]
assert len(reader_regions) == 23, len(reader_regions)
assert any(x["start_address"] == 0x400000 and x["mapped_file_name"] == "\\Program Files\\Adobe\\Reader 9.0\\Reader\\reader_sl.exe" for x in reader_regions)
print("Windows XP PAE VAD smoke passed: {} regions; 16 trees complete, System not applicable".format(len(r["regions"])))
'

"$mae_binary" analyze "$xp_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
summary=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_memory_regions")
assert summary["status"] == "found", summary
assert summary["count"] == 2019, summary["count"]
assert summary["partial_count"] == 0, summary["partial_count"]
print("General Windows analysis includes the complete XP VAD summary")
'
