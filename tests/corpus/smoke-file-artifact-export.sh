#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/Challenge.raw}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image" <<'PY'
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile
import zlib

binary, image = sys.argv[1:]
expected_offset = 212341682
expected_name = (
    "jsloader/non-syntactic/resource/app/chrome/browser/res/activity-stream/"
    "common/PerfService.jsm"
)
expected_sha256 = "32719380ba18afa4542d9655ebae0ab46c33bd3a2d5f86923b038f926a0aa14d"

scan = json.loads(subprocess.run(
    [binary, "files", image, "--max-results", "10000", "--json"],
    text=True, capture_output=True, check=True,
).stdout)
artifact = next(
    row for row in scan["artifacts"] if row["file_offset"] == expected_offset
)
assert artifact["format"] == "ZIP member", artifact
assert artifact["filename"] == expected_name, artifact
assert "CRC validated" in artifact["validation"], artifact

with open(image, "rb") as source:
    source.seek(expected_offset)
    local_header = source.read(30)
    assert local_header[:4] == b"PK\x03\x04", local_header.hex()
    method = struct.unpack_from("<H", local_header, 8)[0]
    expected_crc = struct.unpack_from("<I", local_header, 14)[0]
    compressed_size = struct.unpack_from("<I", local_header, 18)[0]
    uncompressed_size = struct.unpack_from("<I", local_header, 22)[0]
    filename_size = struct.unpack_from("<H", local_header, 26)[0]
    extra_size = struct.unpack_from("<H", local_header, 28)[0]
    local_name = source.read(filename_size).decode("utf-8")
    assert method == 8, method
    assert local_name == expected_name, local_name
    assert uncompressed_size == 3558, uncompressed_size
    assert compressed_size == 1579, compressed_size
    assert expected_offset + 30 + filename_size + extra_size + compressed_size <= pathlib.Path(image).stat().st_size

with tempfile.TemporaryDirectory(prefix="mae-file-artifact-export-") as directory:
    destination = pathlib.Path(directory) / "PerfService.jsm"
    exported = json.loads(subprocess.run(
        [binary, "extract-file", image, hex(expected_offset), str(destination), "--json"],
        text=True, capture_output=True, check=True,
    ).stdout)
    recovered = destination.read_bytes()
    digest = hashlib.sha256(recovered).hexdigest()
    assert exported["format"] == "ZIP member", exported
    assert exported["extraction_kind"] == "decompressed_zip_member_contents", exported
    assert exported["source_file_offset"] == expected_offset, exported
    assert exported["bytes_written"] == uncompressed_size == len(recovered), exported
    assert (zlib.crc32(recovered) & 0xFFFFFFFF) == expected_crc, hex(zlib.crc32(recovered) & 0xFFFFFFFF)
    assert digest == expected_sha256 == exported["sha256"], digest

    refused = subprocess.run(
        [binary, "extract-file", image, hex(expected_offset), str(destination), "--json"],
        text=True, capture_output=True,
    )
    assert refused.returncode != 0, refused.stdout
    assert destination.read_bytes() == recovered

print(
    "Real-image ZIP recovery passed: deflated member length and CRC match its "
    "memory-resident ZIP header, SHA-256 matches the corpus fixture, and an "
    "existing destination is preserved"
)
PY
