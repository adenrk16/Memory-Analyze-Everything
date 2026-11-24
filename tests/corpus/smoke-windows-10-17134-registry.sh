#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export MAE_WIN10_REGISTRY_REFERENCE="$script_dir/expected-windows-10-17134-registry-select.json"
export MAE_WIN10_REGISTRY_PDB="${MAE_WIN10_REGISTRY_PDB:-/home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb}"
exec "$script_dir/smoke-windows-10-19041-registry.sh" \
    "${1:-/home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem}"
