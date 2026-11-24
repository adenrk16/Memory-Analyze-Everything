#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source_image="${1:-${MAE_NIST_XP_SP2_IMAGE:-/home/rayserver/memory/mae-validation/nist-xp/win-xp-laptop-2005-06-25.img}}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

if [[ ! -f "$source_image" ]]; then
    printf 'Skipping Windows x86 bitmap smoke: NIST XP SP2 source image not found at %s\n' "$source_image"
    exit 0
fi

python3 - "$mae_binary" "$source_image" <<'PY'
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

binary, source_name = sys.argv[1:]
source = pathlib.Path(source_name)
source_size = source.stat().st_size
page_size = 4096
assert source_size % page_size == 0, source_size
page_count = source_size // page_size

def invoke(args):
    return subprocess.run(args, text=True, capture_output=True, check=True)

with tempfile.TemporaryDirectory(prefix="mae-x86-bitmap-") as temp_dir:
    bitmap_path = pathlib.Path(temp_dir) / "nist-xp-synthetic-bitmap.dmp"
    header_size = 0x6000
    summary_offset = 0x1000
    bitmap_offset = summary_offset + 0x38
    bitmap_size = page_count
    bitmap_length = (bitmap_size + 7) // 8

    # The original NIST image is authentic Windows x86 physical memory. The
    # PAGEDUMP/_SUMMARY_DUMP container fields below are synthetic; this fixture
    # checks bitmap page mapping without claiming Windows authored this file.
    header = bytearray(header_size)
    header[:8] = b"PAGEDUMP"
    header[4:8] = b"DUMP"
    header[8:12] = (5).to_bytes(4, "little")
    header[12:16] = (1).to_bytes(4, "little")
    header[0x20:0x24] = (0x14C).to_bytes(4, "little")
    header[0x24:0x28] = (1).to_bytes(4, "little")
    header[0xF88:0xF8C] = (5).to_bytes(4, "little")
    header[summary_offset + 0x20:summary_offset + 0x28] = header_size.to_bytes(8, "little")
    header[summary_offset + 0x28:summary_offset + 0x30] = page_count.to_bytes(8, "little")
    header[summary_offset + 0x30:summary_offset + 0x38] = bitmap_size.to_bytes(8, "little")
    header[bitmap_offset:bitmap_offset + bitmap_length] = b"\xff" * bitmap_length
    if bitmap_size % 8:
        header[bitmap_offset + bitmap_length - 1] = (1 << (bitmap_size % 8)) - 1

    with bitmap_path.open("wb") as output, source.open("rb") as input_file:
        output.write(header)
        while chunk := input_file.read(8 * 1024 * 1024):
            output.write(chunk)

    digest = hashlib.sha256()
    with source.open("rb") as source_file:
        while chunk := source_file.read(8 * 1024 * 1024):
            digest.update(chunk)
    source_sha256 = digest.hexdigest()
    assert source_sha256 == "c4aeeb1b461378eef796944884d1d60adaa99cbae4d035923c144b08deee1e6e", source_sha256
    info = json.loads(invoke([binary, "inspect", str(bitmap_path), "--json"]).stdout)
    assert info["format"] == "windows_crash_dump", info
    assert info["windows_crash_dump"]["architecture"] == "x86", info
    assert info["windows_crash_dump"]["dump_type"] == 5, info
    assert info["memory_regions"] == [{
        "physical_start": 0,
        "length": source_size,
        "file_offset": header_size,
    }], info["memory_regions"]

    raw = json.loads(invoke([
        binary, "processes", str(source), "--max-results", "1000", "--json",
    ]).stdout)
    bitmap = json.loads(invoke([
        binary, "processes", str(bitmap_path), "--max-results", "1000", "--json",
    ]).stdout)

    def semantic_rows(report):
        return {
            (
                row["pid"], row["parent_pid"], row["image_name"],
                row["physical_address"], row["directory_table_base"],
                row["kernel_virtual_address"], row["active_list_member"],
            )
            for row in report["processes"]
        }

    assert raw["status"] == bitmap["status"] == "found", (raw, bitmap)
    assert raw["active_list_status"] == bitmap["active_list_status"] == "complete", (raw, bitmap)
    assert raw["active_list_count"] == bitmap["active_list_count"] == 47, (raw, bitmap)
    assert len(raw["processes"]) == len(bitmap["processes"]) == 62, (raw, bitmap)
    assert semantic_rows(raw) == semantic_rows(bitmap)

print(json.dumps({
    "source_image": str(source),
    "source_sha256": source_sha256,
    "synthetic_container": "PAGEDUMP x86, DumpType 5",
    "physical_bytes_mapped": source_size,
    "process_candidates": 62,
    "active_processes": 47,
    "status": "same process evidence as raw source",
}, indent=2))
PY
