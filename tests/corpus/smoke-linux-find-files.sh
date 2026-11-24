#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
ubuntu_image="${2:-/home/rayserver/memory/memory.vmem}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"

python3 - "$mae_binary" "$image_path" "$ubuntu_image" <<'PY'
import json
import subprocess
import sys

binary, image, ubuntu_image = sys.argv[1:]

def call(args, input=None):
    return subprocess.run(args, input=input, check=True, capture_output=True, text=True)

cli = call([
    binary, "linux-find-files", image, "--path", "/etc/passwd",
    "--max-results", "10", "--json",
])
report = json.loads(cli.stdout)
assert report["kernel_release"] == "2.6.26-2-686", report
assert report["profile_source"].endswith("Debian5_26-mae-generated.zip"), report
assert report["status"] == "incomplete", report
passwd = next(item for item in report["files"] if item["path"] == "/etc/passwd")
assert passwd["inode_number"] == 48355 and passwd["size_bytes"] == 957, passwd
assert passwd["inode_kernel_address"] > 0 and passwd["dentry_kernel_address"] > 0, passwd
assert report["total_file_count"] == 1 and report["visited_dentry_count"] > 0, report
assert report["unreadable_count"] > 0 and report["diagnostics"], report
assert report["mount_buckets_scanned"] < report["mount_bucket_count"], report
assert "exact extent unavailable" in report["mount_bucket_extent"], report

cache = call([
    binary, "linux-page-cache", image,
    "--inode-address", hex(passwd["inode_kernel_address"]),
    "--max-results", "10", "--json",
])
cache_report = json.loads(cache.stdout)
assert cache_report["status"] == "found", cache_report
assert cache_report["inode_number"] == 48355 and cache_report["file_size"] == 957, cache_report
page = next(page for page in cache_report["cached_pages"] if page["index"] == 0)
assert page["preview_hex"].startswith(b"root:x:0:0:root:/root:/bin/bash\n".hex()), page

legacy_unfiltered = json.loads(call([
    binary, "linux-find-files", image, "--max-results", "20", "--json",
]).stdout)
assert legacy_unfiltered["visited_inode_count"] == 1915, legacy_unfiltered
assert legacy_unfiltered["pathless_inode_count"] == 427, legacy_unfiltered
assert any(
    item["path"] is None
    and item["discovery_source"] == "superblock_inode_list"
    and item["dentry_kernel_address"] is None
    and isinstance(item["dentry_alias_names"], list)
    for item in legacy_unfiltered["files"]
), legacy_unfiltered

modern = json.loads(call([
    binary, "linux-find-files", ubuntu_image, "--path", "/etc/passwd",
    "--max-results", "10", "--json",
]).stdout)
assert modern["kernel_release"] == "6.5.0-41-generic", modern
assert modern["profile_source"] and "Ubuntu_6.5.0-41" in modern["profile_source"], modern
assert modern["status"] == "found" and modern["mount_count"] > 0, modern
assert modern["mount_bucket_count"] == 8192, modern
assert modern["mount_bucket_extent"] == "exact profile m_hash_mask", modern
ubuntu_passwd = next(item for item in modern["files"] if item["path"] == "/etc/passwd")
assert ubuntu_passwd["inode_number"] == 262359 and ubuntu_passwd["size_bytes"] == 2973, ubuntu_passwd
assert ubuntu_passwd["mount_namespace_addresses"] and all(
    address > 0 for address in ubuntu_passwd["mount_namespace_addresses"]
), ubuntu_passwd
assert ubuntu_passwd["namespace_process_ids"] and ubuntu_passwd["namespace_process_ids"] == sorted(
    set(ubuntu_passwd["namespace_process_ids"])
), ubuntu_passwd
assert isinstance(ubuntu_passwd["process_path_views"], list), ubuntu_passwd
assert ubuntu_passwd["process_path_view_count"] == len(ubuntu_passwd["process_path_views"]), ubuntu_passwd
assert isinstance(ubuntu_passwd["process_path_views_truncated"], bool), ubuntu_passwd
assert modern["total_file_count"] == 1, modern
assert modern["visited_dentry_count"] > 0 and modern["unreadable_count"] == 0, modern
modern_cache = json.loads(call([
    binary, "linux-page-cache", ubuntu_image,
    "--inode-address", hex(ubuntu_passwd["inode_kernel_address"]),
    "--max-results", "10", "--json",
]).stdout)
assert modern_cache["status"] == "found", modern_cache
assert modern_cache["inode_number"] == 262359 and modern_cache["file_size"] == 2973, modern_cache
modern_page = next(page for page in modern_cache["cached_pages"] if page["index"] == 0)
assert modern_page["preview_hex"].startswith(b"root:x:0:0:root:/root:/bin/bash\n".hex()), modern_page

modern_unfiltered = json.loads(call([
    binary, "linux-find-files", ubuntu_image, "--max-results", "100000", "--json",
]).stdout)
assert modern_unfiltered["status"] == "found" and not modern_unfiltered["truncated"], modern_unfiltered
assert modern_unfiltered["visited_inode_count"] == 43710, modern_unfiltered
assert modern_unfiltered["pathless_inode_count"] == 4131, modern_unfiltered
pathless = [
    item for item in modern_unfiltered["files"]
    if item["path"] is None and item["discovery_source"] == "superblock_inode_list"
]
assert len(pathless) > 0 and all(item["dentry_kernel_address"] is None for item in pathless), pathless
assert all(isinstance(item["dentry_alias_names"], list) for item in pathless), pathless
root_aliases = [
    item for item in pathless
    if item["inode_number"] == 1 and item["dentry_alias_names"]
]
assert len(root_aliases) == 1 and root_aliases[0]["dentry_alias_names"] == ["/"], root_aliases
pathless_regular = [item for item in pathless if item.get("mode", 0) & 0xF000 == 0x8000]
assert pathless_regular, pathless
pathless_sample = min(pathless_regular, key=lambda item: item["inode_kernel_address"])
pathless_cache = json.loads(call([
    binary, "linux-page-cache", ubuntu_image,
    "--inode-address", hex(pathless_sample["inode_kernel_address"]),
    "--max-results", "32", "--json",
]).stdout)
assert pathless_cache["inode_number"] == pathless_sample["inode_number"], pathless_cache
assert pathless_cache["cached_page_count"] == len(pathless_cache["cached_pages"]), pathless_cache
assert not pathless_cache["truncated"], pathless_cache

analysis = json.loads(call([binary, "analyze", ubuntu_image, "--json"]).stdout)
analysis_find = next(
    item for item in analysis["artifact_summaries"]
    if item["extractor"] == "linux_find_file"
)
assert analysis["status"] == "incomplete", analysis
assert analysis_find["status"] == "incomplete" and analysis_find["count"] == 62510, analysis_find
assert analysis_find["truncated"], analysis_find
assert 0 < len(analysis_find["examples"]) <= 10, analysis_find
assert all(
    example.startswith("path=/") and not example.startswith("path=/ inode=")
    for example in analysis_find["examples"]
), analysis_find
assert "Ubuntu_6.5.0-41-generic" in analysis_find["profile_source"], analysis_find
assert any(
    "Mount hash extent=exact profile m_hash_mask bucket_count=8192" in item
    for item in analysis_find["limitations"]
), analysis_find

modern_mcp = call(
    [binary, "mcp"],
    input=json.dumps({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "mae_linux_find_file", "arguments": {
            "path": ubuntu_image, "path_filter": "/etc/passwd", "max_results": 10,
        }},
    }) + "\n",
)
modern_mcp_report = json.loads(modern_mcp.stdout.splitlines()[0])["result"]["structuredContent"]
modern_mcp_passwd = next(
    item for item in modern_mcp_report["files"] if item["path"] == "/etc/passwd"
)
assert modern_mcp_report["status"] == "found", modern_mcp_report
assert modern_mcp_passwd["inode_number"] == 262359, modern_mcp_passwd

modern_mcp_unfiltered = call(
    [binary, "mcp"],
    input=json.dumps({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "mae_linux_find_file", "arguments": {
            "path": ubuntu_image, "max_results": 20,
        }},
    }) + "\n",
)
modern_mcp_unfiltered_report = json.loads(
    modern_mcp_unfiltered.stdout.splitlines()[0]
)["result"]["structuredContent"]
assert any(item["path"] is None for item in modern_mcp_unfiltered_report["files"]), modern_mcp_unfiltered_report

mcp = call(
    [binary, "mcp"],
    input=json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "mae_linux_find_file", "arguments": {
            "path": image, "path_filter": "/etc/passwd", "max_results": 10,
        }},
    }) + "\n",
)
mcp_report = json.loads(mcp.stdout.splitlines()[0])["result"]["structuredContent"]
mcp_passwd = next(item for item in mcp_report["files"] if item["path"] == "/etc/passwd")
assert mcp_report["status"] == "incomplete", mcp_report
assert mcp_passwd["inode_number"] == 48355 and mcp_passwd["inode_kernel_address"] == passwd["inode_kernel_address"], mcp_passwd
print("Linux filesystem path discovery passed: Ulysses legacy and Ubuntu modern mounts, radix/XArray page-cache follow-up, and Codex MCP")
PY
