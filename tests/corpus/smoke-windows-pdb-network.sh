#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/windows_challenge/memory/memory.dmp}"
reference="$project_dir/tests/corpus/expected-windows-11-network.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import datetime
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def created(filetime):
    if filetime is None:
        return None
    value = datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)
    value += datetime.timedelta(microseconds=filetime // 10)
    return value.isoformat(timespec="seconds")

def mae_key(row):
    return (
        row["protocol"], row["local_address"], row["local_port"],
        row["foreign_address"], row["foreign_port"], row["state"] or "",
        row["pid"], row["process_name"], created(row["created_time_filetime"]),
    )

def reference_key(row):
    return (
        row["protocol"], row["local_address"], row["local_port"],
        row["foreign_address"], row["foreign_port"], row["state"] or "",
        row["pid"], row["process_name"], row["created"],
    )

result = cli(["windows-network", image, "--max-results", "10000", "--json"])
assert result["strategy"] == "windows_11_24h2_build_26100_pool_scan", result["strategy"]
assert result["status"] == "found" and not result["truncated"], result
assert result["active_tcp_table_status"] == "not_applicable"
assert result["active_socket_table_status"] == "not_applicable"
rows = result["endpoints"]
observed = {mae_key(row) for row in rows}
expected = {reference_key(row) for row in reference["valid_netscan_rows"]}
assert len(expected) == 78, len(expected)
assert observed == expected, (
    f"netscan semantic rows differ: missing={expected - observed}, extra={observed - expected}"
)
active = {reference_key(row) for row in reference["active_netstat_rows"]}
assert len(active) == 57 and active <= observed, active - observed
assert len(reference["excluded_netscan_rows"]) == 1
assert all(row["local_address"] and row["foreign_address"] for row in rows)
print("Windows 11 build 26100 network smoke passed: all 78 valid unique netscan rows match; all 57 netstat rows are present")

analysis = cli(["analyze", image, "--json"])
summary = next(row for row in analysis["artifact_summaries"] if row["extractor"] == "windows_network")
assert summary["status"] == "found" and summary["count"] == len(rows), summary
print("General Windows analysis includes the Windows 11 network results")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_network", "arguments": {
        "path": image, "max_results": 10000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert {mae_key(row) for row in mcp_result["endpoints"]} == expected
print("Codex MCP returns the same Windows 11 network evidence")
PY
