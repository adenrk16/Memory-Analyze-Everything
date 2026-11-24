#!/usr/bin/env bash
set -euo pipefail

project_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
image_path="${1:-/home/rayserver/memory/victoria-v8.memdump.img}"
mae_binary="${MAE_BIN:-$project_dir/target/release/mae}"
expected_sha1="da9e222ba8eebeafc140f16c8a76808dfb4d3a8c"

actual_sha1="$(sha1sum "$image_path" | awk '{print $1}')"
if [[ "$actual_sha1" != "$expected_sha1" ]]; then
    printf 'Unexpected Ulysses image SHA-1: %s\n' "$actual_sha1" >&2
    exit 1
fi

output="$("$mae_binary" linux-processes "$image_path" --max-results 10000)"
grep -Fq 'Status: found' <<<"$output"
grep -Fq 'Kernel release: 2.6.26-2-686' <<<"$output"
grep -Eq '[[:space:]]1687[[:space:]]+1687.*[[:space:]]yes[[:space:]]+sshd$' <<<"$output"
grep -Eq '[[:space:]]1942[[:space:]]+1942.*[[:space:]]yes[[:space:]]+exim4$' <<<"$output"
grep -Eq '[[:space:]]2065[[:space:]]+2065.*[[:space:]]yes[[:space:]]+sh$' <<<"$output"

module_output="$("$mae_binary" linux-modules "$image_path" --max-results 10000)"
grep -Fq 'Status: incomplete' <<<"$module_output"
grep -Fq 'Kernel release: 2.6.26-2-686' <<<"$module_output"
for expected_module in e1000 ext3 ipv6; do
    if ! grep -Eq "[[:space:]]${expected_module}$" <<<"$module_output"; then
        printf 'Expected Linux module candidate %s was not recovered.\n' "$expected_module" >&2
        exit 1
    fi
done

tcp_output="$("$mae_binary" linux-tcp "$image_path" --max-results 10000)"
grep -Fq 'Status: found' <<<"$tcp_output"
grep -Fq '192.168.56.102:43327 -> 192.168.56.1:4444' <<<"$tcp_output"
grep -Fq '192.168.56.102:43327 -> 192.168.56.1:4444  sh:0,sh:1,sh:2 (matched)' <<<"$tcp_output"
grep -Fq '0.0.0.0:22 -> 0.0.0.0:0  sshd:4 (matched)' <<<"$tcp_output"
grep -Fq 'TCP active-table status: complete (entries: 8)' <<<"$tcp_output"
grep -Fq 'ESTABLISHED    true          192.168.56.102:43327 -> 192.168.56.1:4444' <<<"$tcp_output"
grep -Fq 'CLOSE          false         192.168.56.102:25 -> 192.168.56.101:37202' <<<"$tcp_output"

dmesg_output="$("$mae_binary" linux-dmesg "$image_path" --json)"
python3 - "$dmesg_output" <<'PY'
import json
import sys

report = json.loads(sys.argv[1])
assert report["status"] == "complete"
assert report["kernel_release"] == "2.6.26-2-686"
assert report["format"] == "legacy_char_buffer"
assert report["buffer_length"] == 131072
assert report["message_count"] == 278
assert report["text"].startswith("<6>[    0.000000] Initializing cgroup subsys cpuset")
assert "Linux version 2.6.26-2-686" in report["text"]
assert "eth0: no IPv6 routers present" in report["text"]
PY

printf 'Ulysses validation passed: recovered sshd PID 1687, exim4 PID 1942, and sh PID 2065.\n'
printf 'Linux module scan also recovered e1000, ext3, and ipv6 candidates (status incomplete).\n'
printf 'Linux TCP scan recovered the established connection 192.168.56.102:43327 -> 192.168.56.1:4444.\n'
printf 'Linux TCP table validation marked linked sockets and excluded the recovered CLOSE candidate.\n'
printf 'Linux dmesg recovered all 278 Ulysses printk lines from the exact-profile kernel buffer.\n'
