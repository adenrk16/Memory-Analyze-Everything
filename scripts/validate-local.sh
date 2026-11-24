#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
include_live_codex=false
include_network=false
start_at=""

usage() {
    cat <<'EOF'
Usage: scripts/validate-local.sh [--with-live-codex] [--with-network] [--from SMOKE_SCRIPT]

Runs formatting, Rust tests, Clippy, the release build, corpus validation, and
all local smoke scripts. The optional flags add the authenticated Codex agent
conversation and the Microsoft symbol-server auto-resolution test.
--from resumes at a corpus smoke after an earlier failure; the preceding
smokes are skipped, and the unit/build checks still run.
EOF
}

while (($#)); do
    case "$1" in
        --with-live-codex) include_live_codex=true ;;
        --with-network) include_network=true ;;
        --from)
            shift
            if (($# == 0)); then usage >&2; exit 2; fi
            start_at="$1"
            ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

required_files=(
    /home/rayserver/memory/Challenge.raw
    /home/rayserver/memory/cridex.vmem
    /home/rayserver/memory/memory.vmem
    /home/rayserver/memory/memory.vmsn
    /home/rayserver/memory/victoria-v8.memdump.img
    /home/rayserver/memory/windows_challenge/memory/memory.dmp
    /home/rayserver/memory/windows_challenge/symbols/ntkrnlmp.pdb
    /home/rayserver/memory/WinDump.mem
    /home/rayserver/memory/WinDump_ntkrnlmp.pdb
    /home/rayserver/memory/mae-validation/win10-build-17134/memdump.mem
    /home/rayserver/memory/mae-validation/win10-build-17134/ntkrnlmp.pdb
    /home/rayserver/memory/mae-validation/win10-build-19041/win-10_19041-2025_03.dmp
    /home/rayserver/memory/mae-validation/win10-build-19041/ntkrnlmp.pdb
    /home/rayserver/memory/mae-validation/macos/MacDump.dmp
    /home/rayserver/memory/mae-validation/macos/Mavericks_10.9.3_13d65.zip
    /home/rayserver/memory/mae-validation/macos/volatility3-mac-symbols.zip
    /home/rayserver/memory/la57-test/la57-guest.elf
    /home/rayserver/memory/la57-test/la57-module.elf
    /home/rayserver/memory/la57-chroot-test/chroot.elf
    /home/rayserver/profiles/Debian5_26-mae-generated.zip
    /home/rayserver/profiles/Ubuntu_6.5.0-41_6.5.0-41.41.zip
)
missing=()
for file in "${required_files[@]}"; do
    [[ -f "$file" ]] || missing+=("$file")
done
if ((${#missing[@]})); then
    printf 'Required corpus files are missing:\n' >&2
    printf '  %s\n' "${missing[@]}" >&2
    printf 'See tests/corpus/README.md for corpus sources and setup.\n' >&2
    exit 2
fi

if ! command -v codex >/dev/null 2>&1; then
    printf 'Codex CLI is required for the Codex-only MCP validation.\n' >&2
    exit 2
fi

run() {
    printf '\n==> %s\n' "$*"
    "$@"
}

run cargo fmt --check
run cargo test --all-targets
run cargo clippy --all-targets -- -D warnings
run "$project_dir/scripts/setup-codex.sh"

started=false
for script in "$project_dir"/tests/corpus/smoke-*.sh; do
    name="$(basename "$script")"
    if [[ -n "$start_at" && "$started" != true ]]; then
        if [[ "$name" == "$start_at" ]]; then
            started=true
        else
            printf '\n-- Skipping %s (resuming at %s).\n' "$name" "$start_at"
            continue
        fi
    fi
    case "$name" in
        smoke-codex-agent.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-win10.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-privileges.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-sids.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-linux-bash-history.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-linux-dmesg.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-macos.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-linux-modules.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-codex-agent-windows-10-17134-files.sh)
            if [[ "$include_live_codex" != true ]]; then
                printf '\n-- Skipping %s (pass --with-live-codex to use the authenticated model).\n' "$name"
                continue
            fi
            ;;
        smoke-windows-pdb-autoresolve.sh)
            if [[ "$include_network" != true ]]; then
                printf '\n-- Skipping %s (pass --with-network to fetch the public Microsoft PDB).\n' "$name"
                continue
            fi
            ;;
    esac
    if [[ "$name" == smoke-nist-xp-sp2.sh && -z "${MAE_NIST_XP_SP2_IMAGE:-}" ]]; then
        nist_xp_image="/home/rayserver/memory/mae-validation/nist-xp/win-xp-laptop-2005-06-25.img"
        if [[ -f "$nist_xp_image" ]]; then
            run "$script" "$nist_xp_image"
            continue
        fi
    fi
    run "$script"
done
if [[ -n "$start_at" && "$started" != true ]]; then
    printf 'No smoke script named %s was found.\n' "$start_at" >&2
    exit 2
fi

for script in "$project_dir"/tests/corpus/validate-*.sh; do
    run "$script"
done

printf '\nMAE local validation suite passed.\n'
