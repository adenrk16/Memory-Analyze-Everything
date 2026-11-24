#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
binary="$project_dir/target/release/mae"

"$project_dir/scripts/setup-codex.sh"
"$binary" --version
"$binary" --help >/dev/null

python3 - "$binary" "$project_dir/.codex/config.toml" <<'PY'
import json
import pathlib
import subprocess
import sys

binary, config_path = sys.argv[1:]
config = pathlib.Path(config_path).read_text(encoding="utf-8")
assert str(pathlib.Path(binary)) in config, config
assert 'args = ["mcp"]' in config, config

requests = [
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "mae-install-smoke", "version": "0.1.0"},
        },
    },
    {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
]
run = subprocess.run(
    [binary, "mcp"],
    input="\n".join(json.dumps(request) for request in requests) + "\n",
    text=True,
    capture_output=True,
    check=True,
)
responses = [json.loads(line) for line in run.stdout.splitlines() if line.strip()]
by_id = {response.get("id"): response for response in responses}
assert by_id[1]["result"]["serverInfo"]["name"] == "mae-codex", by_id.get(1)
tools = by_id[2]["result"]["tools"]
names = {tool["name"] for tool in tools}
assert {"mae_inspect_image", "mae_analyze_image", "mae_windows_processes"} <= names
assert len(names) >= 1
print(f"Local install smoke passed: Codex MCP initialized and listed {len(names)} MAE tools.")
PY
