#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
image="${1:-/home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp}"
reference="$project_dir/tests/corpus/expected-windows-10-19041-userassist.json"

python3 - "$mae_binary" "$image" "$reference" <<'PY'
import collections
import hashlib
import json
import subprocess
import sys

binary, image, reference_path = sys.argv[1:]
reference = json.load(open(reference_path, encoding="utf-8"))
assert hashlib.sha256(open(image, "rb").read()).hexdigest() == reference["image_sha256"]

def cli(args):
    return json.loads(subprocess.run(
        [binary, *args], text=True, capture_output=True, check=True,
    ).stdout)

def normalize(row):
    return (
        row["registry_key_path"], row["value_name"], row["run_count"],
        row["focus_count"], row["focused_time"] or "",
        row.get("last_updated") or row.get("mae_last_updated") or "",
    )

expected = collections.Counter(normalize(row) for row in reference["rows"]
                               if row["value_name"] != "UEME_CTLSESSION")
result = cli([
    "windows-user-assist", image, "--hive", "NTUSER.DAT",
    "--max-results", "1000", "--json",
])
assert result["selected_layout"] == "PDB-derived AMD64 EPROCESS", result
assert result["userassist_keys"] == 9 and len(result["entries"]) == 28, result
assert result["status"] == "incomplete", result
actual = collections.Counter(normalize(row) for row in result["entries"]
                             if row["status"] == "decoded")
missing = [row for row in result["entries"] if row["status"] != "decoded"]
assert len(actual) == 27 and not (expected - actual), "decoded rows differ from Volatility 3"
assert len(missing) == 1 and missing[0]["value_name"] == "UEME_CTLSESSION", missing
print("Windows 10 build 19041 UserAssist: all 27 readable decoded values match Volatility 3; one value remains unavailable")

# Compare raw registry bytes for every value MAE can read.
tree = cli([
    "windows-registry", image, "--hive", "NTUSER.DAT",
    "--key", "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist",
    "--max-depth", "6", "--json",
])
actual_raw = collections.Counter(
    value["data_hex"]
    for key in tree["keys"] if key["path"].lower().endswith("\\count")
    for value in key["values"] if value.get("data_hex") is not None
)
unreadable = [
    value for key in tree["keys"] if key["path"].lower().endswith("\\count")
    for value in key["values"] if value["name"] == "HRZR_PGYFRFFVBA"
]
expected_raw = collections.Counter(
    row["data_hex"] for row in reference["rows"]
    if row["value_name"] != "UEME_CTLSESSION"
)
assert actual_raw == expected_raw, "readable registry bytes differ from Volatility 3"
assert sum(actual_raw.values()) == 27, actual_raw
assert len(unreadable) == 1 and unreadable[0]["data_status"] == "unavailable"
assert "not mapped in the process" in unreadable[0]["data_diagnostic"], unreadable
print("All 27 readable UserAssist registry values match the Volatility 3 reference bytes")

report = cli(["analyze", image, "--json"])
summary = next(row for row in report["artifact_summaries"]
               if row["extractor"] == "windows_userassist")
assert summary["count"] == 28 and summary["status"] == "incomplete", summary
print("General analysis reports Windows 10 UserAssist coverage and its incomplete state")

request = {
    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
    "params": {"name": "mae_windows_userassist", "arguments": {
        "path": image, "hive_name": "NTUSER.DAT", "max_results": 1000,
    }},
}
response = json.loads(subprocess.run(
    [binary, "mcp"], input=json.dumps(request) + "\n", text=True,
    capture_output=True, check=True,
).stdout)
mcp_result = response["result"]["structuredContent"]
assert collections.Counter(normalize(row) for row in mcp_result["entries"]
                           if row["status"] == "decoded") == actual
assert mcp_result["selected_layout"] == result["selected_layout"]
print("Codex MCP returns the same Windows 10 UserAssist results")
PY
