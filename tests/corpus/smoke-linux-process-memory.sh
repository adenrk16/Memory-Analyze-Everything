#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
ubuntu_image="${1:-/home/rayserver/memory/memory.vmem}"
ulysses_image="${2:-/home/rayserver/memory/victoria-v8.memdump.img}"

check_image() {
    local image="$1"
    local expected="$2"
    local label="$3"
    local output
    output="$(mktemp)"
    trap 'python3 -c "import os,sys; os.unlink(sys.argv[1])" "$output"' RETURN
    "$mae_binary" linux-process-memory "$image" --max-results 1000 --json > "$output"
    python3 - "$output" "$expected" "$label" <<'PY'
import json,sys
result=json.load(open(sys.argv[1]))
expected=json.load(open(sys.argv[2]))
label=sys.argv[3]
reference={row["pid"]:row["command_line"] for row in expected["records"]}
assert result["status"] == "found", (label,result["status"])
assert result["active_list_status"] == "complete", (label,result["active_list_status"])
assert result["active_list_count"] == len(expected["records"]), (label,result["active_list_count"],len(expected["records"]))
found={p["pid"]:p for p in result["processes"] if p["active_list_member"] is True and p["status"] == "found"}
unavailable={p["pid"]:p for p in result["processes"] if p["active_list_member"] is True and p["status"] == "incomplete"}
reference_users={pid:cmd for pid,cmd in reference.items() if not cmd.startswith("[")}
assert set(found).isdisjoint(unavailable)
assert set(found)|set(unavailable) == set(reference_users), (label, sorted(set(reference_users)-(set(found)|set(unavailable))), sorted((set(found)|set(unavailable))-set(reference_users)))
for pid,process in found.items():
    assert process["command_line"] == reference[pid], (label,pid,process["command_line"],reference[pid])
assert all(process["environment"] for process in found.values()), label
assert all(p["status"] == "not_applicable" for p in result["processes"] if p["active_list_member"] is True and p["pid"] in reference and reference[p["pid"]].startswith("[")), label
print("{} process-memory smoke passed: {} Volatility command lines match; {} active leaders have unavailable user pages".format(label,len(found),len(unavailable)))
PY
    python3 - "$output" "$label" <<'PY'
import json,sys
r=json.load(open(sys.argv[1])); label=sys.argv[2]
expected={1687:{"/usr/sbin/sshd","HOME=/"},1942:{"/usr/sbin/exim4","LANG=C"},2065:{"sh","PWD=/var/spool/exim4"}}
if label == "Ulysses":
    by_pid={p["pid"]:p for p in r["processes"]}
    for pid,values in expected.items():
        p=by_pid[pid]
        assert p["status"] == "found", (pid,p["status"])
        actual=set(p["arguments"]+p["environment"])
        assert values <= actual, (pid,values-actual)
PY
}

check_image "$ubuntu_image" "$project_dir/tests/corpus/expected-ubuntu-linux-psaux.json" "Ubuntu"
check_image "$ulysses_image" "$project_dir/tests/corpus/expected-ulysses-linux-psaux.json" "Ulysses"
