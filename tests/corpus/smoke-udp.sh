#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
ulysses_image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
ubuntu_image="${2:-/home/rayserver/memory/memory.vmem}"

check_udp() {
    local image_path="$1"
    local expected_release="$2"
    local expected_table_status="$3"
    local expected_table_count="$4"
    local output
    output="$("$mae_binary" linux-udp "$image_path" --max-results 10000 --json)"
    python -c 'import json,sys; data=json.load(sys.stdin); expected,table_status,table_count=sys.argv[1:]; sockets=data["sockets"]; assert data["status"] == "found", data; assert data["kernel_release"] == expected, data["kernel_release"]; assert sockets, "no UDP socket candidates"; assert all(s["validation"] == "structure_validated" for s in sockets), sockets; assert all(s["owner_status"] in ("matched", "unmatched", "unknown") and isinstance(s["owners"], list) for s in sockets), sockets; assert data["active_list_status"] == table_status, data; assert data["active_list_count"] == (None if table_count == "none" else int(table_count)), data; assert all(s["active_list_member"] is True for s in sockets) if table_status == "complete" else all(s["active_list_member"] is None for s in sockets); print(f"UDP smoke passed: {len(sockets)} candidates on {expected}; active table={table_status}")' "$expected_release" "$expected_table_status" "$expected_table_count" <<<"$output"
}

check_udp "$ulysses_image" "2.6.26-2-686" "complete" "4"
check_udp "$ubuntu_image" "6.5.0-41-generic" "complete" "12"
