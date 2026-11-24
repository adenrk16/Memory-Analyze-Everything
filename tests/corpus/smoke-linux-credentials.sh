#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
ubuntu_image="${1:-/home/rayserver/memory/memory.vmem}"
ulysses_image="${2:-/home/rayserver/memory/victoria-v8.memdump.img}"

python3 - "$mae_binary" "$ubuntu_image" "$ulysses_image" <<'PY'
import json
import subprocess
import sys

binary, ubuntu_image, ulysses_image = sys.argv[1:]
for image, source in [(ulysses_image, "task_struct"), (ubuntu_image, "cred")]:
    report = json.loads(subprocess.run(
        [binary, "linux-processes", image, "--json"],
        check=True, capture_output=True, text=True,
    ).stdout)
    assert report["status"] == "found", (image, report["status"])
    assert report["active_list_status"] == "complete", (image, report["active_list_diagnostic"])
    assert not report["truncated"], (image, report["result_limit"])
    by_pid = {task["pid"]: task for task in report["tasks"]}
    init = by_pid[1]
    assert init["active_list_member"] is True, init
    assert init["credentials_status"] == "found", init
    assert init["credentials"]["source"] == source, init["credentials"]
    assert init["credentials"]["uid"] == 0 and init["credentials"]["gid"] == 0, init["credentials"]
    effective = init["credentials"]["cap_effective"]
    assert effective and effective["raw"].startswith("0x"), effective
    assert "CAP_CHOWN" in effective["names"], effective
    if source == "task_struct":
        assert effective["raw"] == "0xfffffffffffffeff", effective
        assert "CAP_MAC_ADMIN" in effective["names"], effective
        assert "CAP_SYSLOG" not in effective["names"], effective
        assert not any(name.startswith("CAP_UNKNOWN_") for name in effective["names"]), effective
    else:
        assert "CAP_CHECKPOINT_RESTORE" in effective["names"], effective
    assert init["credentials"]["cap_permitted"] is not None, init["credentials"]
    found = sum(task["credentials_status"] == "found" for task in report["tasks"])
    assert found >= len(report["tasks"]) * 0.9, (image, found, len(report["tasks"]))
    print(f"Linux credential smoke passed: {found}/{len(report['tasks'])} tasks; PID 1 UID/GID 0 and CAP_CHOWN; source={source}")
PY
