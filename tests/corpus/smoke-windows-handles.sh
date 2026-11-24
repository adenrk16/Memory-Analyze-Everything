#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"
expected="$project_dir/tests/corpus/expected-windows-7-handles.json"
expected_xp="$project_dir/tests/corpus/expected-cridex-windows-handles.json"
expected_key_paths="$project_dir/tests/corpus/expected-windows-7-key-handles.json"
expected_key_paths_xp="$project_dir/tests/corpus/expected-cridex-xp-key-handles.json"

"$mae_binary" windows-handles "$windows7_image" --max-results 100000 --json | python3 -c '
import json,subprocess,sys
r=json.load(sys.stdin)
expected=json.load(open(sys.argv[1]))
assert r["selected_layout"] == "Windows 6.1.7601 x64"
assert r["status"] == "incomplete" and len(r["processes"]) == 53, (r["status"],len(r["processes"]))
actual={(h["object_body_virtual_address"],h["process_id"],h["handle_value"],h["granted_access"],h["object_type"]) for h in r["handles"]}
reference={tuple(row) for row in expected}
assert len(actual) == len(reference) == 13342, (len(actual),len(reference))
assert actual == reference, (len(actual-reference),len(reference-actual))
incomplete=[p for p in r["processes"] if p["status"] != "complete"]
assert len(incomplete) == 20 and all(p["diagnostic"] for p in incomplete), incomplete
assert all(h["physical_address"] is not None for h in r["handles"])
files=json.loads(subprocess.run([sys.argv[2],"windows-files",sys.argv[3],"--max-results","5000","--json"],text=True,capture_output=True,check=True).stdout)["files"]
file_names={f["file_offset"]:f["file_name"] for f in files}
named=[h for h in r["handles"] if h["object_type"] == "File" and h["file_name"]]
assert len(named) == 882, len(named)
assert all(h["file_name"] == file_names.get(h["file_offset"]) for h in named)
key_paths=json.load(open(sys.argv[4]))["rows"]
actual_keys={(h["object_body_virtual_address"],h["process_id"],h["handle_value"]):h["registry_key_path"] for h in r["handles"] if h["object_type"] == "Key"}
reference_keys={(row[0],row[1],row[2]):row[3] for row in key_paths}
assert len(actual_keys) == len(reference_keys) == 899, (len(actual_keys),len(reference_keys))
assert actual_keys.keys() == reference_keys.keys()
unavailable=[]
for key,path in reference_keys.items():
    actual_path=actual_keys[key]
    if any(ord(char) < 32 for char in path):
        assert actual_path is None, (key,path,actual_path)
        unavailable.append(key)
    elif path:
        assert actual_path == path, (key,path,actual_path)
    else:
        assert actual_path in (None,""), (key,path,actual_path)
assert len(unavailable) == 1, unavailable
print("Windows 7 handles match all 13,342 Volatility rows; all 882 readable FILE_OBJECT paths match filescan and 898 of 899 registry paths match (one malformed KCB name is unavailable)")
' "$expected" "$mae_binary" "$windows7_image" "$expected_key_paths"

"$mae_binary" windows-handles "$windows7_image" --pid 2256 --max-results 1000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["pid_filter"] == 2256 and r["status"] == "incomplete" and len(r["handles"]) == 108, (r["status"],len(r["handles"]))
assert r["processes"][0]["unresolved_objects"] == 8 and r["processes"][0]["diagnostic"], r["processes"][0]
assert all(h["process_id"] == 2256 for h in r["handles"])
keys=[h for h in r["handles"] if h["object_type"] == "Key"]
assert len(keys) == 8 and all(h["registry_key_path"] is not None for h in keys), keys
print("Focused PID 2256 handle scan passed: 108 rows")
'

"$mae_binary" windows-handles "$windows7_image" --pid 2256 --max-results 10 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["truncated"] and r["status"] == "incomplete" and len(r["handles"]) == 10, r
print("Windows handle result-limit reporting passed")
'

"$mae_binary" windows-handles "$xp_image" --max-results 100000 --json | python3 -c '
import json,subprocess,sys
r=json.load(sys.stdin)
expected=json.load(open(sys.argv[1]))
assert r["selected_layout"] == "Windows XP SP3 x86" and r["status"] == "found", (r["selected_layout"],r["status"])
assert "flat VMware file-offset hypothesis" in r["page_frame_source"], r["page_frame_source"]
actual={(h["object_body_virtual_address"],h["process_id"],h["handle_value"],h["granted_access"],h["object_type"]) for h in r["handles"]}
reference={tuple(row) for row in expected}
assert len(actual) == len(reference) == 4448 and actual == reference, (len(actual),len(reference),len(actual-reference),len(reference-actual))
assert len(r["processes"]) == 17 and all(p["status"] == "complete" for p in r["processes"]), r["processes"]
assert all(h["physical_address"] is None for h in r["handles"])
files=json.loads(subprocess.run([sys.argv[2],"windows-files",sys.argv[3],"--max-results","5000","--json"],text=True,capture_output=True,check=True).stdout)["files"]
file_names={f["file_offset"]:f["file_name"] for f in files}
named=[h for h in r["handles"] if h["object_type"] == "File" and h["file_name"]]
assert len(named) == 428, len(named)
matched=[h for h in named if h["file_offset"] in file_names]
assert len(matched) == 427 and all(h["file_name"] == file_names[h["file_offset"]] for h in matched)
key_paths=json.load(open(sys.argv[4]))["rows"]
actual_keys={(h["object_body_virtual_address"],h["process_id"],h["handle_value"]):h["registry_key_path"] for h in r["handles"] if h["object_type"] == "Key"}
reference_keys={(row[0],row[1],row[2]):row[3] for row in key_paths}
assert len(actual_keys) == len(reference_keys) == 555, (len(actual_keys),len(reference_keys))
assert actual_keys.keys() == reference_keys.keys()
for key,path in reference_keys.items():
    actual_path=actual_keys[key]
    assert actual_path == (path or None), (key,path,actual_path)
print("XP PAE handles match all 4,448 Volatility rows; 427 of 428 resolved FILE_OBJECT paths match filescan and all 555 registry paths match")
' "$expected_xp" "$mae_binary" "$xp_image" "$expected_key_paths_xp"

"$mae_binary" windows-handles "$xp_image" --pid 1484 --max-results 1000 --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
assert r["pid_filter"] == 1484 and r["status"] == "found" and len(r["handles"]) == 415, (r["status"],len(r["handles"]))
assert all(h["process_id"] == 1484 for h in r["handles"])
keys=[h for h in r["handles"] if h["object_type"] == "Key"]
assert len(keys) == 110 and all(h["registry_key_path"] is not None for h in keys), len(keys)
print("Focused XP PID 1484 handle scan passed: 415 rows")
'

"$mae_binary" analyze "$xp_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_handles")
assert s["status"] == "found" and s["count"] == 4448 and s["partial_count"] == 0, s
print("General XP analysis includes all 4,448 complete handle rows")
'

"$mae_binary" analyze "$windows7_image" --json | python3 -c '
import json,sys
r=json.load(sys.stdin)
s=next(x for x in r["artifact_summaries"] if x["extractor"] == "windows_handles")
assert s["status"] == "incomplete" and s["count"] == 13342 and s["partial_count"] == 20 and not s["truncated"], s
print("General Windows analysis includes all 13,342 handle rows without result-limit truncation; 20 process tables remain incomplete")
'

python3 - "$mae_binary" "$windows7_image" "$xp_image" <<'PY'
import json,subprocess,sys
binary,image,xp_image=sys.argv[1:]
request={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mae_windows_handles","arguments":{"path":image,"pid":2256,"max_results":1000}}}
result=subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True)
response=json.loads(result.stdout)
assert response["id"] == 1 and "error" not in response, response
actual=response["result"]["structuredContent"]
assert actual["status"] == "incomplete" and len(actual["handles"]) == 108, (actual["status"],len(actual["handles"]))
print("Codex MCP focused handle tool passed: PID 2256 returned 108 rows")
request["params"]["arguments"]={"path":xp_image,"pid":1484,"max_results":1000}
result=subprocess.run([binary,"mcp"],input=json.dumps(request)+"\n",text=True,capture_output=True,check=True)
response=json.loads(result.stdout)
assert response["id"] == 1 and "error" not in response, response
actual=response["result"]["structuredContent"]
assert actual["status"] == "found" and len(actual["handles"]) == 415, (actual["status"],len(actual["handles"]))
assert "flat VMware file-offset hypothesis" in actual["page_frame_source"]
print("Codex MCP XP handle tool passed: PID 1484 returned 415 rows with disclosed page-frame source")
PY
