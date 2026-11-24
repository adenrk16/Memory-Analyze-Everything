# Install MAE beta

MAE is a Rust CLI and local MCP server for **Codex**. The MCP server runs on the tester's machine over stdio; MAE does not call an AI API or upload memory images.

## Requirements

- Linux x86_64 is the validated host platform. The setup script uses Bash and Python 3.
- Rust stable 1.88 or later, including `cargo`.
- Codex CLI installed and authenticated. Use the official Codex installation instructions for your environment.
- Git and network access for cloning. Network is also needed when MAE must fetch a matching symbol pack or PDB; local symbols can be used where supported.

The repository does not include memory images. Acquire a capture separately and make sure you are authorized to examine it.

## Build and connect Codex

Clone the beta repository and build it:

```sh
git clone https://github.com/adenrk16/Memory-Analyze-Everything.git mae
cd mae
cargo test --locked --all-targets
./scripts/setup-codex.sh
./scripts/smoke-install.sh
```

`setup-codex.sh` builds the release binary and generates `.codex/config.toml` for this checkout. That file contains a local absolute path, is ignored by Git, and should not be committed or sent to testers. Open the `mae` folder in Codex and trust the project so Codex can load the local MCP server and the `mae-memory-analysis` skill.

The install smoke verifies the binary, generated project configuration, MCP initialization, and tool discovery. It does not require a memory image or a Codex conversation.

## First use

```sh
target/release/mae --help
target/release/mae inspect /path/to/capture
target/release/mae analyze /path/to/capture --json
```

In Codex, ask it to inspect the capture and answer a specific question. MAE returns bounded evidence and extraction status; Codex can call a focused extractor for follow-up details. Large general analyses may exceed Codex's configured 180-second MCP tool timeout on some images. If that happens, ask Codex to run the relevant focused extractor.

## Tests and corpus validation

`cargo test --locked --all-targets` runs the included Rust tests. `./scripts/smoke-install.sh` checks the release build and local MCP protocol without private corpus images.

The scripts under `tests/corpus/` compare outputs with pinned references. Full corpus validation needs separately acquired images, symbol files, and profiles; those large captures are not distributed with this repository. `scripts/validate-local.sh` is the maintainer corpus runner and currently expects the maintainer's local image/profile paths. See `tests/corpus/README.md` for artifact names, sources, hashes, and reference coverage.

## Beta feedback

When reporting a result, include the MAE version, host OS, capture OS/build if known, the MAE command or MCP tool used, and the returned status/diagnostic. Do not attach memory images, credentials, or unredacted output containing personal data. A hash and a small redacted excerpt are usually enough to identify a reproducible issue.
