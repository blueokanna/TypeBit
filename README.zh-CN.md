# TypeBit

[English](README.md) · [快速开始](docs/wiki/Getting-Started-zh-CN.md) · [引擎 API](docs/wiki/Engine-API-zh-CN.md) · [下载格式](docs/wiki/Supported-Formats.md) · [文档目录](docs/wiki/Home-zh-CN.md) · [许可证](LICENSE)

TypeBit 是可嵌入应用的 Rust 下载引擎，支持 BitTorrent v1、v2 和混合种子的下载、校验与做种。`typebit://` 链接用完整的 info hash 标识种子。应用可通过独立的 libp2p 网络发现提供者，再用标准 BitTorrent 协议交换元数据和分片。

应用负责驱动事件循环。`Engine<H>` 负责连接管理、文件选择、限速、分片校验和磁盘缓存。[`Host`](src/platform.rs) 提供网络、存储、时钟和随机数。核心要求 Rust 1.95 和 `alloc`。

## 构建选项

| Cargo 功能 | 用途 |
| --- | --- |
| `--no-default-features` | `no_std` 核心、链接解析、协议状态机和同步校验 |
| `simd`（默认） | 在支持的处理器上加速 SHA-1，其他平台使用可移植实现 |
| `std` | `StdHost`、套接字、文件系统、后台 HTTP 与 DNS、并行校验、curl 和 Kubo 适配器 |
| `libp2p` | 包含 `std`，通过 TCP、Noise、Yamux、Identify 和 Kademlia 发现 TypeBit 提供者 |
| `ffi` | 包含 `std`，提供 [C ABI](docs/wiki/FFI-Binding-zh-CN.md)、宿主回调和 [C/C++ 头文件](include/typebit.h) |

若应用与 TypeBit 源码目录同级，可通过路径依赖构建当前版本。

```toml
[dependencies]
typebit = { path = "../TypeBit", features = ["std"] }
```

核心使用 NextJson 处理 JSON，使用 rustbinary 编解码二进制状态和回执，使用 tzcraft 处理时间，使用 Courierust 解析 HTTP 地址。`std` 引入 socket2、RecurseX 并启用 Courierust 客户端。`StdHost::new()` 默认使用系统 DNS。通过 `StdHost::with_resolver(resolver)` 指定共享的 RecurseX 解析器后，BEP-5 引导节点和 UDP Tracker 的域名仅由该解析器处理。HTTP 客户端与外部程序各自处理 DNS。libp2p、Tokio 及其传递依赖按需启用。

## 下载来源

| 输入 | 调用入口 | 传输方式 |
| --- | --- | --- |
| `.torrent` 文件内容 | `Engine::add_torrent` | BitTorrent TCP 或 µTP，完全落在单个文件内的分片还可使用 HTTP(S) Web Seed |
| `typebit://`、`magnet:?` | `Engine::add_link` 或 `Engine::add_magnet` | 通过 BEP-9 获取元数据，按需补全 BEP-52 分片哈希层，再下载并校验分片 |
| `http://`、`https://`、`ftp://` | `links::parse_link` → `url_source()` → `UrlSource::download_to` | 需要 `std` 和 curl。可设置 `expected` 校验长度与摘要。 |
| `ipfs://`、`ipns://` | `transfer::Kubo` | 需要 `std`、本机 Kubo 守护进程及配套的 `ipfs` 命令，支持 UnixFS、IPNS、固定内容和导出 CAR |
| `thunder://`、`qqdl://`、`flashget://` | `links::parse_link`，种子类链接也可用 `Engine::add_link` | 按解码后的 URI 选择传输方式，最多解开四层封装 |

### TypeBit 链接

```text
typebit://<40 位十六进制 v1 哈希>
typebit://<64 位十六进制 v2 哈希>[?btih=<40 位十六进制 v1 哈希>]
```

哈希对应 bencode 编码的 `info` 字典。混合链接使用 v2 网络，可保留 v1 哈希用于转回磁力链接。查询参数值采用 UTF-8 百分号编码。`dn` 为显示名，`tr` 为 Tracker 地址，`x.pe` 为 `IP:端口` 或 `[IPv6]:端口`，`ws` 和 `as` 为支持 HTTP Range 的数据源。单条链接最长 64 KiB，最多携带 256 个来源。Web Seed 在取得元数据后可用。

分享已解析的公开种子时，调用 `Engine::typebit_uri(&hash)`。导出的链接只含哈希，省略文件名、网络地址和 Tracker 凭证。`InfoHash::to_typebit_uri()` 直接格式化哈希，不检查私有标记。`Magnet::to_typebit_uri()` 会保留传入的来源参数及其中的凭证。

TypeBit 链接默认不追加内置 Tracker，仍使用链接和应用配置中显式指定的 Tracker。BEP-5 DHT 与局域网发现默认开启。仅含哈希的链接需要可用的发现渠道和在线的内容提供者。

## 任务生命周期

1. 用 `StdHost::listen_tcp` 绑定 BitTorrent 监听端口，将实际端口写入 `EngineConfig::listen_port`，再调用 `Engine::new(host, config)`。
2. 添加种子或链接，保存返回的 `InfoHash`。使用 `.torrent` 时，可在 `start` 前通过 `recheck` 校验已有文件并设置优先级。若链接尚未解析且需要先选文件，在 `start` 前调用 `set_hold_data(&hash, true)`。收到 `MetadataComplete` 后按需执行 `recheck`，再调用 `set_file_priorities` 提交选择并开始下载。
3. 定期调用 `tick`，即使调用失败也应通过 `take_events` 读取事件。用 `session_status(&hash)` 定位失败的任务。排除文件打开或写入故障后，可再次调用 `start`。`swarm_report` 按来源统计候选节点与成功握手次数。`is_complete` 表示所选分片均已通过校验。继续驱动引擎即可做种。
4. `flush_cache` 成功后再持久化 `save_state()` 的结果。快照含回执签名密钥，应妥善保存。重启后调用 `load_state`，重新添加原始来源，在启动各任务前调用 `restore_torrent`。未完成的分片会重新下载。若本地文件可能被改动，应重新校验。

## 分布式发现

启用 `libp2p` 功能，在已开启 I/O 和计时器的 Tokio 运行时中调用 `enable_libp2p(DiscoveryConfig)`。驱动引擎期间需保持运行时可用。[三节点传输测试](src/engine/loopback_tests.rs) 在本机回环网络中验证了以下流程。

1. **路由节点**使用 `engine::discovery::DiscoveryConfig::new(listen)` 创建独立的 TCP 监听端口。首个节点的引导列表可以为空。监听成功后将 `peer_id()` 和可达地址提供给其他节点。如需重启后沿用原 `PeerId`，单独保存 `identity`。
2. **提供者**将路由节点的 `(PeerId, SocketAddr)` 写入 `bootstrap`。使用通配监听地址或端口映射时，通过 `external` 指定外部可达的 libp2p 地址。BitTorrent 监听端口也需在同一 IP 上可达。对运行中的公开任务调用 `track_libp2p(&hash)`。发布记录需要已校验的分片和非零 BitTorrent 端口。
3. **接收端**配置路由节点，添加仅含哈希的链接，启动任务并调用 `track_libp2p(&hash)`。`/typebit/kad/1.0.0` 网络按完整二进制 info hash 查询提供者。引擎通过 Noise 确认节点身份，将连接对端 IP 与 Identify 报告的 BitTorrent 端口组合，随后发起标准握手。

该发现网络独立于 BEP-5 和 Kubo。Noise 保护发现连接，文件数据沿用 BitTorrent 传输和分片校验。代理模式下禁用 libp2p，已知私有种子无法注册。元数据返回前，查询操作已向网络披露哈希。私有内容应在启动发现前载入原始 `.torrent`。`untrack_libp2p` 停止本地查询和发布，远端记录在十分钟后过期。

## 资源限制

- `cache_bytes` 默认为 256 MiB，最低为 1 MiB。写缓存使用独立的额度，所有任务共同使用一份同等大小的分片组装与校验额度。超出额度的分片可额外处理一个。暂停会释放未完成的数据，连续两分钟未收到新数据的分片也会归还额度。
- 对端和 Web Seed 共用分片组装逻辑。64 MiB 分片仅收到一个 16 KiB 块时，有效载荷缓冲区仍为 16 KiB。至少 1 MiB 的分片在稀疏缓冲区达到分片长度的八分之一时转为连续缓冲区，避免临到校验才分配整片副本。`recheck` 使用 64 KiB 读缓冲区流式校验本地文件。
- 完整落在单个文件中的已校验分片可将缓冲区移入写缓存，再移入 1 MiB 的读缓存。`Engine::stats()` 分别报告 `assembly_bytes`、`verification_bytes` 和缓存用量。这些统计不含分配器开销、协议状态和进程的其他内存。
- 校验池以工作线程数的两倍限制任务总量，覆盖排队、执行中和待领取的结果。缓冲区总预算取 `cache_bytes`，限制在 1–64 MiB。超出预算时引擎同步校验。直接调用 `VerifyPool::submit` 的代码应处理 `Result<(), VerifyJob>`，接管未入队的任务。
- `StdHost` 按需启动最多四个 Web Seed 工作线程，最多保留 16 个未回收的 Range 请求，包含已完成但尚未领取的响应。队列满时延后提交，不扣减下载额度。磁盘操作和显式同步宿主调用在调用线程执行。

## 接口变更

- Rust 调用方对 `DiscoverySource` 做穷举匹配时，需处理新增的 `Libp2p` 分支。`SwarmReport` 新增 `libp2p` 字段，读取旧报告时相关计数默认为零。恢复快照时，任务应处于停止或暂停状态。
- C 调用方应检查 `typebit_engine_resume` 返回的任务失败或不存在错误。从 `typebit_engine_take_event` 收到 `FFI_BUFFER_TOO_SMALL`（−5）时，应扩大缓冲区后重试，原事件仍在队首。

[在线 API 文档](https://docs.rs/typebit) 对应 crates.io 发布版。执行 `cargo doc --locked --all-features --no-deps` 可生成当前源码的 API 文档。

## 验证

```sh
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --release --features std --lib tracker_to_verified_tcp_transfer -- --ignored --nocapture
```

最后一条命令在回环网络中传输 32 MiB 数据，刷新缓存后逐字节核对文件。详见[性能测量方法](docs/performance.md)与[外部测试环境](docs/wiki/Supported-Formats.md)。外部客户端和公网测试需单独运行。

本项目采用 [PolyForm Perimeter License 1.0.0](LICENSE)。
