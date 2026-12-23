# TypeBit

[English](README.md) · [快速开始](docs/wiki/Getting-Started-zh-CN.md) · [引擎 API](docs/wiki/Engine-API-zh-CN.md) · [下载格式](docs/wiki/Supported-Formats.md) · [文档目录](docs/wiki/Home-zh-CN.md) · [许可证](LICENSE)

TypeBit 是用于下载、校验与做种的 Rust 库，支持 BitTorrent v1、v2 和混合种子。`typebit://` 链接使用完整的 info hash。应用可启用 libp2p 发现提供者，并通过标准 BitTorrent 协议交换元数据和分片。

`Engine<H>` 管理传输状态。应用通过 `tick` 推进引擎，通过 `Host` 提供网络、存储、单调时钟和随机数。本文适用于 0.1.12，最低支持 Rust 1.95。[宿主接口](src/platform.rs)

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

NextJson 和 rustbinary 负责持久化数据编解码。Courierust 提供 HTTP 类型和 `std` 的 HTTP 客户端。依赖版本见 [Cargo 清单](Cargo.toml)。

`StdHost` 默认使用系统 DNS。调用 `StdHost::with_resolver` 后，BEP-5 引导节点和 UDP Tracker 的域名由传入的 RecurseX 解析器处理。HTTP 客户端与外部程序各自处理 DNS。[宿主配置](docs/wiki/Implementing-a-Host-zh-CN.md)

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

启用 `libp2p` 功能，在已开启 I/O 和计时器的 Tokio 运行时中调用 `enable_libp2p(DiscoveryConfig)`。驱动引擎期间需保持运行时可用。

1. **路由节点**使用独立的 TCP 监听端口。首个节点的引导列表可以为空。向其他节点提供稳定的 `PeerId` 和可达地址。
2. **提供者**将路由节点的 `(PeerId, SocketAddr)` 写入 `bootstrap`，对公开任务调用 `track_libp2p(&hash)`。发布记录需要已校验的分片和可达的 BitTorrent 端口。使用通配监听地址或端口映射时，通过 `external` 指定可达的 libp2p 地址。
3. **接收端**使用相同的引导网络，添加仅含哈希的链接，启动任务并调用 `track_libp2p(&hash)`。引擎使用经 Noise 认证的连接对端 IP 和 Identify 报告的 BitTorrent 端口。

发现使用 `/typebit/kad/1.0.0`。Noise 保护发现连接，文件数据沿用 BitTorrent 传输和分片校验。代理模式禁用 libp2p，已知私有种子无法注册。查询尚未解析的链接会在判断私有标记前披露哈希。远端记录在十分钟后过期。[发现接口及生命周期](docs/wiki/Engine-API-zh-CN.md#提供者发现)

## 资源限制

- `cache_bytes` 默认为 256 MiB，最低为 1 MiB。写缓存使用独立的额度，所有任务共同使用一份同等大小的分片组装与校验额度。超出额度的分片可额外处理一个。暂停会释放未完成的数据，连续两分钟未收到新数据的分片也会归还额度。
- 对端和 Web Seed 共用分片组装逻辑。64 MiB 分片仅收到一个 16 KiB 块时，有效载荷缓冲区仍为 16 KiB。至少 1 MiB 的分片在稀疏缓冲区达到分片长度的八分之一时转为连续缓冲区，避免临到校验才分配整片副本。`recheck` 使用 64 KiB 读缓冲区流式校验本地文件。
- 完整落在单个文件中的已校验分片可将缓冲区移入写缓存，再移入 1 MiB 的读缓存。对端解码器在收到数据后分配缓冲区，直接读取帧并及时释放大缓冲区。每块使用一份请求记录，其中保存请求长度和各对端的发出时间。单对端请求无需单独分配列表。
- 每次 `tick` 对每个已建立的对端连接最多执行 64 次读取，每次至多 16 KiB。单个入站协议帧上限为 4 MiB。BEP-9 元数据分块组装，总长度上限为 64 MiB。
- `Engine::stats()` 分别报告组装缓冲区容量、校验缓冲区容量和磁盘缓存用量。进程内存还包含协议状态、元数据、套接字和分配器开销。
- 校验池以工作线程数的两倍限制任务总量，覆盖排队、执行中和待领取的结果。缓冲区总预算取 `cache_bytes`，限制在 1–64 MiB。超出预算时引擎同步校验。直接调用 `VerifyPool::submit` 的代码应处理 `Result<(), VerifyJob>`，接管未入队的任务。
- `StdHost` 按需启动最多四个 Web Seed 工作线程，最多保留 16 个未回收的 Range 请求，包含已完成但尚未领取的响应。队列满时延后提交，不扣减下载额度。磁盘操作和显式同步宿主调用在调用线程执行。

## 接口与验证

Rust 签名、C 布局及快照格式与 0.1.11 兼容。`DhtNodeCount` 报告初始节点数及后续变化。`typebit_engine_take_event` 返回 `FFI_BUFFER_TOO_SMALL`（−5）时，扩大缓冲区后重试即可读取原事件。[引擎 API](docs/wiki/Engine-API-zh-CN.md) · [C ABI](docs/wiki/FFI-Binding-zh-CN.md)

```sh
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo doc --locked --all-features --no-deps
```

性能报告包含回环负载、原始记录和复现命令。外部客户端互通测试需提供对应的可执行文件。[性能报告](docs/performance.md) · [互通测试](docs/wiki/Supported-Formats.md#reproduction)

本项目采用 [PolyForm Perimeter License 1.0.0](LICENSE)。
