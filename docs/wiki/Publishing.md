# Publishing to crates.io

[简体中文](Publishing-zh-CN.md) · [Package manifest](../../Cargo.toml) · [CI workflow](https://github.com/blueokanna/TypeBit/blob/main/.github/workflows/ci.yml)

TypeBit ships as the single crate `typebit`. Before a release, update the package version and lockfile, review Rust API and C ABI compatibility, and record migration requirements in both READMEs. For versions below 1.0, increment the minor version for breaking changes. The C ABI is unstable until 1.0.

## Verify the package

Run these commands from a clean checkout of the release revision.

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo clippy --locked --all-targets --no-default-features -- -D warnings
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo doc --locked --all-features --no-deps
cargo package --locked --list
cargo package --locked
```

The manifest includes Rust sources, `include/typebit.h`, the READMEs, license, documentation, examples, benchmarks and selected integration tests. `cargo package` verifies the extracted crate. docs.rs builds all features with `--cfg docsrs`.

CI covers Linux, Windows and macOS, checks Rust 1.95, builds the core for `aarch64-unknown-none` and `riscv64gc-unknown-none-elf`, and runs RustSec and packaging checks. [External interoperability tests](Supported-Formats.md#reproduction) require separate executables.

## Release and documentation

Tags matching `v*` trigger CI. Publishing is a separate action. An authorized maintainer can authenticate with `cargo login`, verify with `cargo publish --locked --dry-run`, then run `cargo publish --locked` for the reviewed version.

The [wiki workflow](https://github.com/blueokanna/TypeBit/blob/main/.github/workflows/wiki-sync.yml) updates the separate GitHub Wiki when the guides or renderer change on `main`. It uses `GH_PAT` if configured, otherwise the workflow token. The [PowerShell and Bash scripts](https://github.com/blueokanna/TypeBit/tree/main/scripts) require Python 3 and an authenticated GitHub CLI for manual sync. All three paths replace the published Markdown pages and resolve links to the Wiki or source repository.
