#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
pdb="${2:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"

python3 - "$mae_binary" "$image" "$pdb" <<'PY'
import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

binary, image, pdb = sys.argv[1:]
image_path = pathlib.Path(image)
pdb_path = pathlib.Path(pdb)
assert hashlib.sha256(image_path.read_bytes()).hexdigest() == (
    "a18fff858422bc3957a71d242bb1776fff6d177281ff4bc6f86be5fb798e411b"
), "unexpected Windows 10 build 17134 image"
assert hashlib.sha256(pdb_path.read_bytes()).hexdigest() == (
    "d21c5db2b980e5670413c22c6bb7d8c02d1fb3ad73fa30b50c817ae3797e93eb"
), "unexpected matching kernel PDB"

with tempfile.TemporaryDirectory(prefix="mae-win10-17134-cache-") as cache:
    symbol_dir = pathlib.Path(cache) / (
        "mae/windows-symbols/1E158A6041094205BE17F93E54DD5E511"
    )
    symbol_dir.mkdir(parents=True)
    shutil.copy2(pdb_path, symbol_dir / "ntkrnlmp.pdb")
    env = dict(os.environ, XDG_CACHE_HOME=cache)
    report = json.loads(subprocess.run(
        [binary, "processes", image, "--max-results", "1000", "--json"],
        text=True, capture_output=True, check=True, env=env,
    ).stdout)
    assert report["status"] == "found", report
    assert report["selected_layout"] == "PDB-derived AMD64 EPROCESS", report
    assert report["symbol_source"].endswith(
        "/1E158A6041094205BE17F93E54DD5E511/ntkrnlmp.pdb"
    ), report["symbol_source"]
    assert len(report["processes"]) == 202, len(report["processes"])
    rogue = next(row for row in report["processes"] if row["pid"] == 8560)
    assert rogue["image_name"] == "svchost.exe", rogue
    assert rogue["parent_pid"] == 4824, rogue
    assert report["active_list_status"] == "incomplete", report["active_list_status"]
    assert not list(pathlib.Path(cache).rglob("*.part"))

print("Windows 10 build 17134 auto-PDB fallback smoke passed: selected the matching kernel PDB from competing embedded identities and recovered challenge PID 8560 (svchost.exe, parent 4824) among 202 PDB-derived candidates")
PY
