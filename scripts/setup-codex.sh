#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cargo build --release --locked --manifest-path "$project_dir/Cargo.toml"

python3 - "$project_dir" <<'PY'
import json
import pathlib
import sys

project = pathlib.Path(sys.argv[1])
binary = project / "target" / "release" / "mae"
config_dir = project / ".codex"
config_dir.mkdir(parents=True, exist_ok=True)
config = config_dir / "config.toml"
config.write_text(
    "[mcp_servers.mae]\n"
    f"command = {json.dumps(str(binary))}\n"
    'args = ["mcp"]\n'
    f"cwd = {json.dumps(str(project))}\n"
    "enabled = true\n"
    'default_tools_approval_mode = "writes"\n'
    "tool_timeout_sec = 180\n"
)
print(f"Wrote {config}")
print("Open this directory as a trusted Codex project to load its MCP server and MAE skill.")
PY
