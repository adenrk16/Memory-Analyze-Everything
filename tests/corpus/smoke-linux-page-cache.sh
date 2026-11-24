#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/memory.vmem}"
la57_image="${2:-/home/rayserver/memory/la57-test/la57-module.elf}"
legacy_image="${3:-/home/rayserver/memory/victoria-v8.memdump.img}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" "$la57_image" "$legacy_image" "$project_dir" <<'PY'
import json
import pathlib
import subprocess
import sys
import tempfile

binary, image, la57_image, legacy_image, project_dir = sys.argv[1:]
files = subprocess.run(
    [binary, "linux-files", image, "--pid", "1", "--max-results", "1", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
descriptors = json.loads(files.stdout)
descriptor = descriptors["processes"][0]["descriptors"][0]
assert descriptor["path"] == "/dev/null", descriptor
assert descriptor["inode_number"] == 5, descriptor
inode_address = descriptor["inode_kernel_address"]
assert isinstance(inode_address, int) and inode_address > 0

cache = subprocess.run(
    [binary, "linux-page-cache", image, "--inode-address", hex(inode_address), "--max-results", "10", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
report = json.loads(cache.stdout)
assert report["kernel_release"] == "6.5.0-41-generic", report
assert report["inode_number"] == 5 and report["file_size"] == 0, report
assert report["status"] == "not_found", report
assert report["cached_page_count"] == 0 and report["unreadable_page_count"] == 0, report
assert any("Walked the XArray" in check for check in report["completed_checks"]), report

processes = subprocess.run(
    [binary, "linux-processes", la57_image, "--json"],
    check=True,
    capture_output=True,
    text=True,
)
process_report = json.loads(processes.stdout)
probe = next(task for task in process_report["tasks"] if task["comm"] == "la57probe" and task["active_list_member"] is True)
regions = subprocess.run(
    [binary, "linux-memory-regions", la57_image, "--pid", str(probe["pid"]), "--max-results", "1000", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
region_report = json.loads(regions.stdout)
executable = next(
    region for process in region_report["processes"] for region in process["regions"]
    if region["file_path"] == "/bin/la57probe" and region["inode_kernel_address"]
)
positive = subprocess.run(
    [binary, "linux-page-cache", la57_image, "--inode-address", hex(executable["inode_kernel_address"]), "--max-results", "10", "--json"],
    check=True,
    capture_output=True,
    text=True,
)
positive_report = json.loads(positive.stdout)
assert positive_report["status"] == "found", positive_report
assert positive_report["inode_number"] == 7 and positive_report["file_size"] == 5192, positive_report
pages = {page["index"]: page for page in positive_report["cached_pages"]}
assert set(pages) == {0, 1}, pages
with open(f"{project_dir}/../memory/la57-test/root/bin/la57probe", "rb") as probe_file:
    probe_bytes = probe_file.read()
assert pages[0]["preview_hex"] == probe_bytes[:32].hex(), pages[0]
assert pages[1]["preview_hex"] == probe_bytes[4096:4128].hex(), pages[1]
assert positive_report["unreadable_page_count"] == 0, positive_report

with tempfile.TemporaryDirectory(prefix="mae-page-cache-") as temp_dir:
    temp = pathlib.Path(temp_dir)
    cli_output = temp / "la57probe.recovered"
    cli_export = subprocess.run(
        [binary, "linux-export-cached-file", la57_image, "--inode-address", hex(executable["inode_kernel_address"]), "--destination", str(cli_output), "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    cli_export_report = json.loads(cli_export.stdout)
    assert cli_export_report["status"] == "complete", cli_export_report
    assert cli_export_report["missing_page_ranges"] == [], cli_export_report
    assert cli_output.read_bytes() == probe_bytes
    cli_manifest = json.loads(pathlib.Path(str(cli_output) + ".mae.json").read_text())
    assert cli_manifest["output_sha256"] == cli_export_report["output_sha256"]
    overwrite = subprocess.run(
        [binary, "linux-export-cached-file", la57_image, "--inode-address", hex(executable["inode_kernel_address"]), "--destination", str(cli_output), "--json"],
        capture_output=True,
        text=True,
    )
    assert overwrite.returncode != 0, overwrite

    partial_output = temp / "la57probe.partial"
    partial = subprocess.run(
        [binary, "linux-export-cached-file", la57_image, "--inode-address", hex(executable["inode_kernel_address"]), "--destination", str(partial_output), "--max-results", "1", "--json"],
        check=True,
        capture_output=True,
        text=True,
    )
    partial_report = json.loads(partial.stdout)
    assert partial_report["status"] == "partial", partial_report
    assert partial_report["missing_page_ranges"] == [{"start_offset": 4096, "end_offset": 5192}], partial_report
    partial_bytes = partial_output.read_bytes()
    assert partial_bytes[:4096] == probe_bytes[:4096]
    assert partial_bytes[4096:] == bytes(len(probe_bytes) - 4096)
    partial_manifest = json.loads(pathlib.Path(str(partial_output) + ".mae.json").read_text())
    assert partial_manifest["source_scan_status"] == "incomplete"
    assert partial_manifest["missing_page_ranges"] == partial_report["missing_page_ranges"]

    mcp_output = temp / "la57probe.mcp.recovered"
    mcp_export = subprocess.run(
        [binary, "mcp"],
        input=json.dumps({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "mae_export_linux_cached_file",
                "arguments": {"path": la57_image, "inode_address": hex(executable["inode_kernel_address"]), "destination": str(mcp_output), "max_results": 10},
            },
        }) + "\n",
        check=True,
        capture_output=True,
        text=True,
    )
    mcp_report = json.loads(mcp_export.stdout.splitlines()[0])["result"]["structuredContent"]
    assert mcp_report["status"] == "complete" and mcp_output.read_bytes() == probe_bytes, mcp_report

mcp = subprocess.run(
    [binary, "mcp"],
    input=json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "mae_linux_page_cache",
            "arguments": {"path": la57_image, "inode_address": hex(executable["inode_kernel_address"]), "max_results": 10},
        },
    }) + "\n",
    check=True,
    capture_output=True,
    text=True,
)
mcp_result = json.loads(mcp.stdout.splitlines()[0])["result"]["structuredContent"]
assert mcp_result["status"] == "found" and mcp_result["cached_page_count"] == 2, mcp_result
assert {page["index"] for page in mcp_result["cached_pages"]} == {0, 1}, mcp_result

legacy_files = subprocess.run(
    [binary, "linux-files", legacy_image, "--max-results", "1000", "--json"],
    check=True, capture_output=True, text=True,
)
legacy_report = json.loads(legacy_files.stdout)
passwd = next(
    fd for process in legacy_report["processes"] for fd in process["descriptors"]
    if fd.get("path") == "/etc/passwd" and fd.get("inode_kernel_address")
)
legacy_cache = subprocess.run(
    [binary, "linux-page-cache", legacy_image, "--inode-address", hex(passwd["inode_kernel_address"]), "--max-results", "10", "--json"],
    check=True, capture_output=True, text=True,
)
legacy_result = json.loads(legacy_cache.stdout)
assert legacy_result["kernel_release"] == "2.6.26-2-686", legacy_result
assert legacy_result["status"] == "found" and legacy_result["cached_page_count"] == 1, legacy_result
assert legacy_result["inode_number"] == 48355 and legacy_result["file_size"] == 957, legacy_result
legacy_page = legacy_result["cached_pages"][0]
assert legacy_page["index"] == 0 and legacy_page["preview_hex"].startswith(b"root:x:0:0:root:/root:/bin/bash\n".hex()), legacy_page
assert any("Walked the RadixTree" in check for check in legacy_result["completed_checks"]), legacy_result

legacy_mcp = subprocess.run(
    [binary, "mcp"],
    input=json.dumps({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "mae_linux_page_cache", "arguments": {
            "path": legacy_image, "inode_address": hex(passwd["inode_kernel_address"]), "max_results": 10,
        }},
    }) + "\n",
    check=True, capture_output=True, text=True,
)
legacy_mcp_result = json.loads(legacy_mcp.stdout.splitlines()[0])["result"]["structuredContent"]
assert legacy_mcp_result["status"] == "found" and legacy_mcp_result["cached_page_count"] == 1, legacy_mcp_result
print("Linux page-cache and sparse export passed: XArray and radix-tree paths, byte-matched pages, Codex MCP, manifests, and overwrite refusal")
PY
