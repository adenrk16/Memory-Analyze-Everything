#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected="$project_dir/tests/corpus/expected-windows-7-kernel-modules.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-xp-kernel-modules.json"

"$mae_binary" windows-kernel-modules "$windows7_image" --max-results 5000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
expected=json.load(open(sys.argv[1]))
assert r["selected_layout"] == "Windows 6.1.7601 x64", r["selected_layout"]
assert r["status"] == "found", r["completed_checks"]
assert r["list_status"] == "complete", r["list_status"]
assert not r["kdbg_scan_truncated"]
assert r["kdbg_kernel_virtual_address"] and r["kdbg_physical_address"] is not None
assert r["loaded_module_list"] and not r["truncated"]
actual={tuple(m[k] for k in ("list_entry_virtual_address","base_name","dll_base","size_of_image","full_name")) for m in r["modules"]}
reference={tuple(m[k] for k in ("list_entry_virtual_address","base_name","dll_base","size_of_image","full_name")) for m in expected}
assert len(actual) == len(expected) == 138, (len(actual),len(expected))
assert actual == reference, (len(actual-reference),len(reference-actual))
assert all(m["active_list_member"] is True and m["file_offset"] is not None for m in r["modules"])
assert {"ntoskrnl.exe","hal.dll","tcpip.sys"} <= {m["base_name"] for m in r["modules"]}
print("Windows 7 kernel-module smoke passed: all 138 loaded modules match Volatility by list VA, base, size, and names")
' "$expected"

"$mae_binary" windows-kernel-modules "$windows7_image" --max-results 10 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["status"] == "incomplete" and r["truncated"] and r["list_status"] == "incomplete", (r["status"],r["truncated"],r["list_status"])
assert len(r["modules"]) == 10
print("Kernel-module result-limit behavior passed")
'

"$mae_binary" analyze "$windows7_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_kernel_modules")
assert s["status"] == "found" and s["count"] == 138 and s["partial_count"] == 0 and not s["truncated"], s
assert any("ntoskrnl.exe" in item for item in s["examples"])
print("General Windows analysis includes all 138 linked kernel modules")
'

"$mae_binary" windows-kernel-modules "$xp_image" --max-results 5000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
expected=json.load(open(sys.argv[1]))
assert r["selected_layout"] == "Windows XP SP3 x86" and r["status"] == "found", (r["selected_layout"],r["status"])
assert r["list_status"] == "complete" and not r["truncated"]
assert r["kdbg_kernel_virtual_address"] and r["loaded_module_list"]
assert "flat VMware file-offset hypothesis" in r["page_frame_source"]
assert r["kdbg_physical_address"] is None
fields=("list_entry_virtual_address","base_name","dll_base","size_of_image","full_name")
actual={tuple(m[k] for k in fields) for m in r["modules"]}
reference={tuple(m[k] for k in fields) for m in expected}
assert len(actual) == len(reference) == 109 and actual == reference, (len(actual),len(reference),len(actual-reference),len(reference-actual))
assert all(m["active_list_member"] is True and m["file_offset"] is not None and m["physical_address"] is None for m in r["modules"])
assert {"ntoskrnl.exe","hal.dll","tcpip.sys"} <= {m["base_name"] for m in r["modules"]}
print("XP kernel-module smoke passed: all 109 linked modules match Volatility and preserve the flat VMware page-frame source")
' "$expected_xp"

"$mae_binary" analyze "$xp_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_kernel_modules")
assert s["status"] == "found" and s["count"] == 109 and s["partial_count"] == 0, s
assert any("ntoskrnl.exe" in item for item in s["examples"])
print("General XP analysis includes all 109 linked kernel modules")
'

python3 - "$mae_binary" "$windows7_image" "$expected" "$xp_image" "$expected_xp" <<'PY'
import json,subprocess,sys
binary,image,expected_path,xp_image,xp_expected_path=sys.argv[1:]
request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mae_windows_kernel_modules","arguments":{"path":image,"max_results":5000}}}
result=subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True)
response=json.loads(result.stdout)
assert response["id"] == 1 and "error" not in response, response
actual=response["result"]["structuredContent"]
expected=json.load(open(expected_path))
assert actual["status"] == "found" and actual["list_status"] == "complete"
assert len(actual["modules"]) == len(expected) == 138
print("Codex MCP kernel-module tool passed: 138 linked modules")
request["params"]["arguments"]={"path":xp_image,"max_results":5000}
result=subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True)
response=json.loads(result.stdout)
assert response["id"] == 1 and "error" not in response, response
actual=response["result"]["structuredContent"]
expected=json.load(open(xp_expected_path))
assert actual["status"] == "found" and actual["list_status"] == "complete"
assert len(actual["modules"]) == len(expected) == 109
assert "flat VMware file-offset hypothesis" in actual["page_frame_source"]
print("Codex MCP XP kernel-module tool passed: all 109 linked modules")
PY
