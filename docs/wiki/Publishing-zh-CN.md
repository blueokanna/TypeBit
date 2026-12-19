# 发布到 crates.io

[English](Publishing.md) · [包配置](../../Cargo.toml) · [持续集成](https://github.com/blueokanna/TypeBit/blob/main/.github/workflows/ci.yml)

TypeBit 以单个 crate `typebit` 发布。发布前应更新包版本与锁文件，检查 Rust API 和 C ABI 的兼容性，在中英文 README 中记录迁移要求。1.0 之前的版本如有破坏性变更，应提升次版本号。C ABI 在 1.0 前仍可能变动。

## 验证发布包

在待发布版本的干净工作树中执行以下命令。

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

包内容包括 Rust 源码、`include/typebit.h`、中英文 README、许可证、文档、示例、基准程序和指定的集成测试。`cargo package` 会解包并验证构建。docs.rs 使用 `--cfg docsrs` 和全部功能构建文档。

持续集成覆盖 Linux、Windows 和 macOS，检查 Rust 1.95 兼容性，为 `aarch64-unknown-none` 和 `riscv64gc-unknown-none-elf` 构建核心，并执行 RustSec 审计和打包检查。[外部互通测试](Supported-Formats.md#reproduction) 需另行准备客户端程序。

## 发布与文档同步

匹配 `v*` 的标签会触发持续集成。向 crates.io 发布需要单独执行。具有发布权限的维护者可通过 `cargo login` 完成认证，使用 `cargo publish --locked --dry-run` 预检，再执行 `cargo publish --locked` 发布已审核的版本。

`main` 分支中的文档或渲染脚本更新后，[同步工作流](https://github.com/blueokanna/TypeBit/blob/main/.github/workflows/wiki-sync.yml) 会更新独立的 GitHub Wiki 仓库。工作流优先使用 `GH_PAT`，未配置时使用工作流令牌。手动执行 [PowerShell 或 Bash 脚本](https://github.com/blueokanna/TypeBit/tree/main/scripts) 需要 Python 3 和已登录的 GitHub CLI。三种同步方式均会替换已发布的 Markdown 页面，并将相对链接转换为对应的 Wiki 或源码仓库地址。
