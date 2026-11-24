# MAE — Memory Analyze Everything

MAE extracts evidence from memory images using a fast, standalone Rust program. It does not require Volatility. Codex integration is optional: Codex can call MAE's local tools and explain their results, while MAE itself does not use an AI API.

> **Beta:** Linux x86_64 is the validated host platform. Extractor support depends on the image and available symbols. MAE reports partial or unsupported results instead of treating every empty result as a successful scan.

## Install

See [INSTALL.md](INSTALL.md) for prerequisites and complete setup instructions. The short version:

```sh
git clone https://github.com/adenrk16/Memory-Analyze-Everything.git mae
cd mae
cargo build --release --locked
```

Requires Rust 1.88 or later. Memory images are not included in the repository.

## Try MAE

```sh
target/release/mae --help
target/release/mae inspect /path/to/capture
target/release/mae analyze /path/to/capture
```

`inspect` identifies the image and reports what MAE can recognize. `analyze` runs the available general checks. Use `--json` for machine-readable output. Run a focused command, such as `mae processes`, when you want a specific result.

## Connect Codex

From the project directory, run:

```sh
./scripts/setup-codex.sh
codex -C "$PWD"
```

The setup script builds MAE and creates a local project configuration for its MCP server. Trust the project when Codex asks. The server runs on your machine; MAE does not upload memory images.

## Learn more

- [Installation and beta feedback](INSTALL.md)
- [Supported features and validation details](docs/technical-reference.md)
- [Test corpus and reference data](tests/corpus/README.md)

MAE's extractors return evidence and limits. Codex can interpret that evidence and request focused follow-up scans; it cannot make unsupported image layouts readable by itself.
