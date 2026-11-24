#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
ulysses_image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
ubuntu_image="${2:-/home/rayserver/memory/memory.vmem}"

check_tcp() {
    local image_path="$1"
    local expected_release="$2"
    local expected_status="$3"
    local expected_count="$4"
    local expected_candidates="$5"
    local expected_members="$6"
    local expected_nonmembers="$7"
    local output
    output="$("$mae_binary" linux-tcp "$image_path" --max-results 10000 --json)"
    python -c 'import json,sys; data=json.load(sys.stdin); release,status,count,candidates,members,nonmembers=sys.argv[1:]; sockets=data["sockets"]; assert data["status"] == "found", data; assert data["kernel_release"] == release, data["kernel_release"]; assert data["active_list_status"] == status, data; assert data["active_list_count"] == int(count), data; assert len(sockets) == int(candidates), len(sockets); assert sum(s["active_list_member"] is True for s in sockets) == int(members), sockets; assert sum(s["active_list_member"] is False for s in sockets) == int(nonmembers), sockets; assert all(s["validation"] == "structure_validated" for s in sockets), sockets; print(f"TCP smoke passed: {len(sockets)} candidates on {release}; active table={status} ({count} entries)")' "$expected_release" "$expected_status" "$expected_count" "$expected_candidates" "$expected_members" "$expected_nonmembers" <<<"$output"
}

check_tcp "$ulysses_image" "2.6.26-2-686" "complete" "8" "7" "6" "1"
check_tcp "$ubuntu_image" "6.5.0-41-generic" "complete" "39" "12" "12" "0"
