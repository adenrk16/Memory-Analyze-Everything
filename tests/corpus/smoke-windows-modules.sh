#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"

"$mae_binary" windows-modules "$windows7_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["selected_layout"] == "Windows 6.1.7601 x64", r["selected_layout"]
assert r["status"] == "incomplete", r["status"]
assert len(r["processes"]) == 53, len(r["processes"])
assert sum(p["status"] == "complete" for p in r["processes"]) == 47
assert len(r["modules"]) >= 1800, len(r["modules"])
assert any(m["pid"] == 400 and m["base_name"].lower() == "ntdll.dll" for m in r["modules"])
print("Windows 7 module smoke passed: {} modules; 47/53 process lists complete".format(len(r["modules"])))
'

"$mae_binary" analyze "$xp_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
summary=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_modules")
assert summary["status"] == "found", summary
assert summary["count"] == 738, summary["count"]
assert summary["partial_count"] == 0, summary["partial_count"]
print("General Windows analysis includes the complete XP module summary")
'

"$mae_binary" windows-modules "$xp_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["selected_layout"] == "Windows XP SP3 x86", r["selected_layout"]
assert "validated XP paging mode: PAE" in r["completed_checks"], r
assert r["status"] == "found", r["status"]
assert len(r["processes"]) == 17, len(r["processes"])
assert sum(p["status"] == "complete" for p in r["processes"]) == 16
assert sum(p["status"] == "not_applicable" for p in r["processes"]) == 1
assert len(r["modules"]) == 738, len(r["modules"])
assert any(m["pid"] == 1640 and m["base_name"].lower() == "ntdll.dll" for m in r["modules"])
print("Windows XP PAE module smoke passed: {} modules; 16 loader lists complete, System not applicable".format(len(r["modules"])))
'
