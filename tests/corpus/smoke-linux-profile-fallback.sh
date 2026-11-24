#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
ubuntu_image="${1:-/home/rayserver/memory/memory.vmem}"
ubuntu_profile="${MAE_PROFILE:-/home/rayserver/profiles/Ubuntu_6.5.0-41_6.5.0-41.41.zip}"

python3 - "$mae_binary" "$ubuntu_image" "$ubuntu_profile" <<'PY'
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

mae_binary, image_path, profile_path = sys.argv[1:]
with zipfile.ZipFile(profile_path) as archive:
    original = {name: archive.read(name) for name in archive.namelist()}


def check_fallback(temp_home, name, member, old_offset, wrong_offset, command, result_key,
                   expected_count=None, result_count_key=None, expected_process=None,
                   max_results=5000):
    profile_root = os.path.join(temp_home, name)
    os.makedirs(profile_root)
    altered = dict(original)
    dwarf_lines = altered["module.dwarf"].decode().splitlines()
    changed = 0
    for index, line in enumerate(dwarf_lines):
        if member in line and old_offset in line:
            dwarf_lines[index] = line.replace(old_offset, wrong_offset)
            changed += 1
    assert changed > 0, f"could not alter {member} in the fixture profile"
    altered["module.dwarf"] = "\n".join(dwarf_lines).encode()

    bad_path = os.path.join(profile_root, "A_wrong_but_parseable.zip")
    with zipfile.ZipFile(bad_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path, data in altered.items():
            archive.writestr(path, data)
    shutil.copyfile(profile_path, os.path.join(profile_root, "B_correct.zip"))

    env = os.environ.copy()
    env["HOME"] = temp_home
    env["MAE_SYMBOLS_DIRS"] = profile_root
    env["MAE_DISABLE_SYMBOL_DOWNLOAD"] = "1"
    result = subprocess.run(
        [mae_binary, command, image_path, "--max-results", str(max_results), "--json"],
        env=env,
        text=True,
        capture_output=True,
        check=True,
    )
    report = json.loads(result.stdout)
    rows = report[result_key]
    result_count = report[result_count_key] if result_count_key else len(rows)
    retried = any(
        "retried 2 extractor-compatible profile layouts" in check
        for check in report["completed_checks"]
    )
    recorded_empty_scan = any(
        "profile scan source=" in check
        and any(marker in check for marker in (
            "candidates=0", "regions=0", "descriptors=0", "available=false"
        ))
        for check in report["completed_checks"]
    )
    assert report["profile_source"].endswith("B_correct.zip"), report["profile_source"]
    if expected_count is not None:
        assert result_count == expected_count, (command, result_count, expected_count)
    else:
        assert result_count > 0, (command, result_count)
    if expected_process is not None:
        pid, command_line = expected_process
        assert any(
            process["pid"] == pid
            and process["status"] == "found"
            and process["command_line"] == command_line
            for process in rows
        ), (command, pid, command_line)
    assert retried, report["completed_checks"]
    assert recorded_empty_scan, report["completed_checks"]
    retried_count = next(
        int(check.split("retried ", 1)[1].split(" ", 1)[0])
        for check in report["completed_checks"]
        if "retried " in check and "extractor-compatible profile layouts" in check
    )
    print(f"{command} fallback passed: {result_count} results after retrying {retried_count} layouts")


with tempfile.TemporaryDirectory(prefix="mae-linux-profile-fallback-") as temp_home:
    check_fallback(
        temp_home,
        "process-profiles",
        "DW_AT_name<comm>",
        "DW_AT_data_member_location<2960>",
        "DW_AT_data_member_location<8>",
        "linux-processes",
        "tasks",
        1495,
    )
    check_fallback(
        temp_home,
        "module-profiles",
        "DW_AT_name<name>",
        "DW_AT_data_member_location<24>",
        "DW_AT_data_member_location<0>",
        "linux-modules",
        "modules",
        493,
    )
    check_fallback(
        temp_home,
        "network-profiles",
        "DW_AT_name<skc_family>",
        "DW_AT_data_member_location<16>",
        "DW_AT_data_member_location<500>",
        "linux-tcp",
        "sockets",
        12,
    )
    check_fallback(
        temp_home,
        "process-memory-profiles",
        "DW_AT_name<mm>",
        "DW_AT_data_member_location<2336>",
        "DW_AT_data_member_location<0>",
        "linux-process-memory",
        "processes",
        expected_process=(1, "/sbin/init splash"),
        max_results=1000,
    )
    read_profile_root = os.path.join(temp_home, "process-memory-read-profiles")
    os.makedirs(read_profile_root)
    read_profile = dict(original)
    dwarf_lines = read_profile["module.dwarf"].decode().splitlines()
    changed = 0
    for index, line in enumerate(dwarf_lines):
        if "DW_AT_name<mm>" in line and "DW_AT_data_member_location<2336>" in line:
            dwarf_lines[index] = line.replace(
                "DW_AT_data_member_location<2336>",
                "DW_AT_data_member_location<0>",
            )
            changed += 1
    assert changed > 0, "could not alter task_struct.mm for process-memory-read fallback"
    read_profile["module.dwarf"] = "\n".join(dwarf_lines).encode()
    for filename, contents in (("A_wrong_but_parseable.zip", read_profile), ("B_correct.zip", original)):
        with zipfile.ZipFile(os.path.join(read_profile_root, filename), "w", zipfile.ZIP_DEFLATED) as archive:
            for path, data in contents.items():
                archive.writestr(path, data)
    env = os.environ.copy()
    env["HOME"] = temp_home
    env["MAE_SYMBOLS_DIRS"] = read_profile_root
    env["MAE_DISABLE_SYMBOL_DOWNLOAD"] = "1"
    process_report = json.loads(subprocess.run(
        [mae_binary, "linux-process-memory", image_path, "--pid", "1", "--json"],
        env=env, text=True, capture_output=True, check=True,
    ).stdout)
    argument_range = process_report["processes"][0]["argument_range"]
    assert argument_range and argument_range[0] is not None, process_report
    read_report = json.loads(subprocess.run(
        [mae_binary, "read-process-memory", image_path, "--pid", "1", "--address",
         hex(argument_range[0]), "--length", "32", "--json"],
        env=env, text=True, capture_output=True, check=True,
    ).stdout)
    assert read_report["status"] == "found", read_report
    assert read_report["profile_source"].endswith("B_correct.zip"), read_report
    assert read_report["printable_ascii"].startswith("/sbin/init"), read_report
    assert any("A_wrong_but_parseable.zip" in check for check in read_report["completed_checks"])
    print("read-process-memory fallback passed: recovered init bytes with the second compatible profile")
    check_fallback(
        temp_home,
        "memory-region-profiles",
        "DW_AT_name<vm_start>",
        "DW_AT_data_member_location<0>",
        "DW_AT_data_member_location<8>",
        "linux-memory-regions",
        "processes",
        expected_count=79399,
        result_count_key="total_regions",
        max_results=100000,
    )
    check_fallback(
        temp_home,
        "file-descriptor-profiles",
        "DW_AT_name<files>",
        "DW_AT_data_member_location<3032>",
        "DW_AT_data_member_location<0>",
        "linux-files",
        "processes",
        expected_count=4897,
        result_count_key="total_descriptors",
        max_results=10000,
    )
PY
