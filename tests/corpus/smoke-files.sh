#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
linux_image="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
windows_image="${2:-/home/rayserver/memory/Challenge.raw}"

linux_output="$("$mae_binary" files "$linux_image" --max-results 32 --json)"
MAE_LINUX_SCAN="$linux_output" python3 - "$mae_binary" "$linux_image" <<'PY'
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import zlib

binary, image = sys.argv[1:]
scan = json.loads(os.environ["MAE_LINUX_SCAN"])
formats = {artifact["format"] for artifact in scan["artifacts"]}
assert any(name.startswith("ELF") for name in formats), formats
gzip_member = next(item for item in scan["artifacts"] if item["format"] == "GZIP member")

with tempfile.TemporaryDirectory(prefix="mae-gzip-recovery-") as directory:
    output = pathlib.Path(directory) / "recovered.gz-payload"
    result = json.loads(subprocess.run(
        [binary, "extract-file", image, hex(gzip_member["file_offset"]), str(output), "--json"],
        text=True, capture_output=True, check=True,
    ).stdout)
    recovered = output.read_bytes()
    assert result["format"] == "GZIP member", result
    assert result["extraction_kind"] == "decompressed_gzip_member_contents", result
    assert result["bytes_written"] == gzip_member["declared_size_bytes"] == len(recovered), result
    assert result["sha256"] == hashlib.sha256(recovered).hexdigest(), result
    with open(image, "rb") as source:
        source.seek(gzip_member["file_offset"])
        decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        independently_decoded = bytearray()
        while not decoder.eof:
            chunk = source.read(64 * 1024)
            assert chunk, "GZIP member ended before its checksum trailer"
            independently_decoded.extend(decoder.decompress(chunk))
            assert len(independently_decoded) <= 64 * 1024 * 1024
    assert independently_decoded == recovered

print("ELF and GZIP file-candidate smoke passed:", sorted(formats))
print("GZIP recovery smoke passed:", len(recovered), "bytes independently decompressed from the source image")
PY

windows_output="$("$mae_binary" files "$windows_image" --max-results 32 --json)"
python -c 'import json,sys; data=json.load(sys.stdin); artifacts=data["artifacts"]; formats={a["format"] for a in artifacts}; assert any(name.startswith("PE") for name in formats), formats; assert any(a["format"] == "ZIP member" and "CRC validated" in a["validation"] for a in artifacts), artifacts; print("PE and ZIP-member smoke passed:", sorted(formats))' <<<"$windows_output"

python - "$mae_binary" "$windows_image" <<'PY'
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import tempfile

binary, image = sys.argv[1:]
candidates = json.loads(subprocess.run(
    [binary, "files", image, "--max-results", "32", "--json"],
    capture_output=True, text=True, check=True,
).stdout)["artifacts"]
candidate = next(item for item in candidates if item["format"].startswith("PE"))
with tempfile.TemporaryDirectory(prefix="mae-pe-reconstruction-") as directory:
    output = pathlib.Path(directory) / "recovered.exe"
    result = json.loads(subprocess.run(
        [binary, "extract-file", image, hex(candidate["file_offset"]), str(output), "--json"],
        capture_output=True, text=True, check=True,
    ).stdout)
    recovered = output.read_bytes()
    assert result["extraction_kind"] == "reconstructed_pe_file_from_loaded_image", result
    assert result["bytes_written"] == len(recovered)
    assert result["sha256"] == hashlib.sha256(recovered).hexdigest()
    pe_offset = struct.unpack_from("<I", recovered, 0x3c)[0]
    assert recovered[pe_offset:pe_offset + 4] == b"PE\0\0"
    section_count = struct.unpack_from("<H", recovered, pe_offset + 6)[0]
    optional_size = struct.unpack_from("<H", recovered, pe_offset + 20)[0]
    section_table = pe_offset + 24 + optional_size
    for index in range(section_count):
        section = section_table + index * 40
        raw_size, raw_offset = struct.unpack_from("<II", recovered, section + 16)
        assert raw_offset + raw_size <= len(recovered), (index, raw_offset, raw_size, len(recovered))
    print("PE reconstruction smoke passed:", len(recovered), "bytes", candidate["format"])
PY

python3 - "$mae_binary" "$windows_image" <<'PY'
import hashlib
import json
import pathlib
import sqlite3
import subprocess
import sys
import tempfile

binary, image = sys.argv[1:]
expected_offset = 0x157265A0
scan = json.loads(subprocess.run(
    [binary, "files", image, "--max-results", "10000", "--json"],
    text=True, capture_output=True, check=True,
).stdout)
artifact = next(
    row for row in scan["artifacts"]
    if row["file_offset"] == expected_offset
    and row["format"] == "SQLite3 database"
)
assert artifact["declared_size_bytes"] == 512, artifact

with tempfile.TemporaryDirectory(prefix="mae-sqlite-recovery-") as directory:
    output = pathlib.Path(directory) / "recovered.db"
    result = json.loads(subprocess.run(
        [binary, "extract-file", image, hex(expected_offset), str(output), "--json"],
        text=True, capture_output=True, check=True,
    ).stdout)
    recovered = output.read_bytes()
    assert result["format"] == "SQLite3 database", result
    assert result["bytes_written"] == 512 == len(recovered), result
    assert result["sha256"] == hashlib.sha256(recovered).hexdigest(), result
    with sqlite3.connect(output) as database:
        integrity = database.execute("PRAGMA integrity_check").fetchone()[0]
        assert integrity == "ok", integrity
        assert database.execute("SELECT name FROM sqlite_master").fetchall() == []

print("SQLite recovery smoke passed: the 512-byte real-image database exports and passes SQLite integrity_check")
PY
