#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"

python3 - "$mae_binary" "$image" <<'PY'
import json
import subprocess
import sys

binary, image = sys.argv[1:]
result = json.loads(subprocess.run(
    [binary, "linux-unix-sockets", image, "--max-results", "1000", "--json"],
    text=True, capture_output=True, check=True,
).stdout)
assert result["extractor"] == "linux_unix_sockets", result
assert result["status"] == "incomplete", result
assert result["kernel_release"] == "2.6.26-2-686", result
assert result["profile_source"].endswith("Debian5_26-mae-generated.zip"), result
assert result["partial_count"] > 0, result
assert result["active_list_status"] == "complete", result
assert result["active_list_count"] == 6, result
sockets = result["sockets"]
assert len(sockets) == 8, len(sockets)
assert all(socket["active_list_member"] is not None for socket in sockets)
assert sum(socket["active_list_member"] is True for socket in sockets) == 6
assert all(socket["physical_address"] == socket["file_offset"] for socket in sockets)
assert any(socket["path"] == "/var/run/acpid.socket" and socket["state"] == "LISTENING" for socket in sockets)
assert any(socket["path"] == "/dev/log" for socket in sockets)
assert any(socket["path"] == "@/org/kernel/udev/udevd" for socket in sockets)
assert any(socket["peer_path"] == "/dev/log" for socket in sockets)
assert any(socket["validation"] == "structure_validated_zero_refcount" for socket in sockets)
acpid = next(socket for socket in sockets if socket["path"] == "/var/run/acpid.socket")
assert acpid["active_list_member"] is True, acpid
assert acpid["owner_status"] == "matched_open_file_descriptor", acpid
assert any(owner["comm"] == "acpid" and owner["fd"] == 4 for owner in acpid["owners"]), acpid
syslog = next(socket for socket in sockets if socket["path"] == "/dev/log")
assert syslog["active_list_member"] is True, syslog
assert any(owner["comm"] == "rsyslogd" for owner in syslog["owners"]), syslog
assert any("hlist traversal validate" in item for item in result["limitations"])
assert any("unreadable descriptor tables" in item for item in result["limitations"])
print(f"Linux Unix socket smoke passed: {result['active_list_count']} active-table entries, {len(sockets)} structure candidates, process owners, and partial status preserved from {image}")
PY
