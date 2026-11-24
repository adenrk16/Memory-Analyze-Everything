# MAE — Memory Analyze Everything

MAE is a fast Rust tool for extracting information from memory images. It can run on its own or provide local tools to Codex. MAE does not send images to an AI service.

> **Beta:** Linux x86_64 is the validated platform. Results depend on the image and available symbols; MAE reports when an extraction is partial or unsupported.

## Install

```sh
git clone https://github.com/adenrk16/Memory-Analyze-Everything.git mae
cd mae
cargo build --release --locked
```

Requires Rust 1.88 or later. See [INSTALL.md](INSTALL.md) for full setup instructions.

## Run

```sh
target/release/mae --help
target/release/mae inspect /path/to/memory-image
target/release/mae analyze /path/to/memory-image
```

Use `inspect` to identify a capture, `analyze` for a general report, or a focused command such as `processes` for specific evidence. Add `--json` for JSON output.

## Use with Codex (optional)

```sh
./scripts/setup-codex.sh
codex -C "$PWD"
```

This builds MAE and connects its local tools to Codex. See [INSTALL.md](INSTALL.md) for prerequisites and details.

## More information

- [Supported features and limitations](docs/technical-reference.md)
- [Volatility plugin parity tracker](docs/volatility-parity.md)
- [Test corpus](tests/corpus/README.md)
