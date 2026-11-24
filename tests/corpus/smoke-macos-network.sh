#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image="${1:-/home/rayserver/memory/mae-validation/macos/MacDump.dmp}"
symbol_pack="/home/rayserver/memory/mae-validation/macos/volatility3-mac-symbols.zip"
expected="$project_dir/tests/corpus/expected-macos-mavericks-network.json"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_image_sha256="fc9d0123ec2d7411e0656b43540929ee63968e093140ecce2c91693b77f234ab"
expected_pack_sha256="fd12c8338724b175b0c5765af3313328b700ad53de4a00b4aa50e9a8bcef9129"
[[ "$(sha256sum "$image" | awk '{print $1}')" == "$expected_image_sha256" ]]
[[ "$(sha256sum "$symbol_pack" | awk '{print $1}')" == "$expected_pack_sha256" ]]

python3 - "$mae_binary" "$image" "$symbol_pack" "$expected" <<'PY'
import ipaddress
import json
import os
import pathlib
import subprocess
import sys
import tempfile

binary, image, symbol_pack, expected_path = sys.argv[1:]
expected = json.load(open(expected_path))
assert expected["source"] == "Volatility Foundation Volatility Framework 2.6.1 mac_network_conns"
temporary = tempfile.TemporaryDirectory(prefix="mae-macos-network-symbols-")
root = pathlib.Path(temporary.name)
symbols = root / "symbols" / "macos"
home = root / "home"
symbols.mkdir(parents=True)
home.mkdir()
os.symlink(symbol_pack, symbols / "mac.zip")
env = dict(os.environ, MAE_SYMBOLS_DIR=str(root / "symbols"), HOME=str(home))

def run(*args):
    return subprocess.run([binary, *args], text=True, capture_output=True, check=True, env=env)

cli = json.loads(run("macos-network", image, "--json").stdout)
assert cli["extractor"] == "macos_network" and cli["status"] == "complete", cli
assert cli["kernel_banner"].startswith("Darwin Kernel Version 13.2.0:")
assert cli["connection_count"] == 27 and (cli["tcp_count"], cli["udp_count"], cli["raw_count"]) == (4, 23, 0)
assert cli["pcb_table_counts"] == [
    {"protocol": "TCP", "declared_count": 4, "recovered_count": 4},
    {"protocol": "UDP", "declared_count": 23, "recovered_count": 23},
    {"protocol": "RAW", "declared_count": 0, "recovered_count": 0},
]
assert all(row["local_port"] >= 0 and row["remote_port"] >= 0 for row in cli["connections"])

def signature(row, legacy_ipv4=False):
    local, remote = row["local_address"], row["remote_address"]
    if legacy_ipv4 and row.get("address_family") == 30:
        local = str(ipaddress.IPv4Address(ipaddress.IPv6Address(local).packed[-4:]))
        remote = str(ipaddress.IPv4Address(ipaddress.IPv6Address(remote).packed[-4:]))
    return (row["protocol"], local, row["local_port"], remote, row["remote_port"], row["state"])

reference_rows = expected["rows"]
observed = {row["kernel_virtual_address"]: row for row in cli["connections"]}
reference_signatures = {signature(row) for row in reference_rows}
observed_signatures = {signature(row, legacy_ipv4=True) for row in cli["connections"]}
assert len(reference_rows) == 40 and len(observed) == 27
assert len(reference_signatures) == len(observed_signatures) == 11
assert reference_signatures == observed_signatures
assert all(signature(row) in observed_signatures for row in reference_rows)
direct_offsets = sum(row["kernel_virtual_address"] in observed for row in reference_rows)
assert direct_offsets == 7
for row in reference_rows:
    address = row["kernel_virtual_address"]
    if address not in observed:
        # Volatility 2 sometimes reports the address of an embedded inp_hash
        # or inp_list next pointer, not the base address of the inpcb.
        assert any(address - member_offset in observed for member_offset in (16, 32)), hex(address)

limited = json.loads(run("macos-network", image, "--max-results", "5", "--json").stdout)
assert limited["connection_count"] == 5 and limited["truncated"] and limited["status"] == "incomplete"

analysis = json.loads(run("analyze", image, "--json").stdout)
summary = next(item for item in analysis["artifact_summaries"] if item["extractor"] == "macos_network")
assert (summary["count"], summary["status"]) == (27, "complete"), summary

request = {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"mae_macos_network", "arguments":{"path":image}}}
mcp = subprocess.run([binary, "mcp"], input=json.dumps(request)+"\n", text=True, capture_output=True, check=True, env=env)
response = json.loads(mcp.stdout)
assert response["id"] == 1, response
mcp_result = response["result"]["structuredContent"]
assert mcp_result["connections"] == cli["connections"] and mcp_result["pcb_table_counts"] == cli["pcb_table_counts"]

print("macOS network smoke passed: all 40 Volatility rows' endpoint signatures match 27 unique MAE PCB records; 11 unique endpoint signatures match, and MAE reports actual inpcb base addresses instead of 33 embedded-link offsets emitted by Volatility 2")
PY
