#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
windows7_image="${1:-/home/rayserver/memory/Challenge.raw}"
xp_image="${2:-/home/rayserver/memory/cridex.vmem}"

"$mae_binary" windows-command-lines "$windows7_image" --json | python3 -c '
import json,sys
report=json.load(sys.stdin)
rows=report["command_lines"]
found=[row for row in rows if row["status"] == "found"]
assert report["selected_layout"] == "Windows 6.1.7601 x64", report["selected_layout"]
assert len(rows) == 53, len(rows)
assert len(found) >= 45, len(found)
row=next(row for row in found if row["pid"] == 400)
assert row["command_line"] == r"C:\Windows\system32\svchost.exe -k LocalService", row
print(f"Windows 7 command-line smoke passed: {len(found)}/{len(rows)}; PID 400 command line recovered")
'

"$mae_binary" windows-command-lines "$xp_image" --json | python3 -c '
import json,sys
report=json.load(sys.stdin)
rows=report["command_lines"]
found=[row for row in rows if row["status"] == "found"]
assert report["selected_layout"] == "Windows XP SP3 x86", report["selected_layout"]
assert "validated XP paging mode: PAE" in report["completed_checks"], report
assert report["status"] == "found", report["status"]
assert report["page_frame_source"] == "flat VMware file-offset hypothesis; physical map unavailable", report["page_frame_source"]
assert len(rows) == 17, len(rows)
assert len(found) == 16, len(found)
assert sum(row["status"] == "not_applicable" for row in rows) == 1
row=next(row for row in found if row["pid"] == 1640)
assert row["image_name"] == "reader_sl.exe", row
assert "Reader_sl.exe" in row["command_line"], row
print(f"Windows XP PAE command-line smoke passed: {len(found)} found, System not applicable; reader_sl command line recovered")
'

python3 - "$mae_binary" "$windows7_image" "$xp_image" <<'PY'
import json
import subprocess
import sys

binary, windows7_image, xp_image = sys.argv[1:]
for image, pid, expected in [
    (windows7_image, 400, r"C:\Windows\system32\svchost.exe -k LocalService"),
    (xp_image, 1640, "Reader_sl.exe"),
]:
    command_lines = json.loads(subprocess.run(
        [binary, "windows-command-lines", image, "--pid", str(pid), "--json"],
        check=True, capture_output=True, text=True,
    ).stdout)
    command = command_lines["command_lines"][0]
    assert command["status"] == "found", command
    read = json.loads(subprocess.run(
        [binary, "read-process-memory", image, "--pid", str(pid), "--address",
         hex(command["command_line_buffer_address"]), "--length", "128", "--json"],
        check=True, capture_output=True, text=True,
    ).stdout)
    assert read["status"] == "found", read
    decoded = bytes.fromhex(read["data_hex"]).decode("utf-16le", errors="replace")
    assert expected.lower() in decoded.lower(), decoded
    print(f"Windows process-memory read passed: PID {pid}, {command_lines['selected_layout']}")
PY
