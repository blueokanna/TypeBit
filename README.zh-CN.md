# TypeBit

[![crates.io](https://img.shields.io/crates/v/typebit.svg)](https://crates.io/crates/typebit)
[![crates.io downloads](https://img.shields.io/crates/d/typebit.svg)](https://crates.io/crates/typebit)
[![docs.rs](https://img.shields.io/docsrs/typebit.svg)](https://docs.rs/typebit)
[![CI](https://img.shields.io/github/actions/workflow/status/blueokanna/TypeBit/ci.yml?branch=main)](https://github.com/blueokanna/TypeBit/actions)
[![MSRV](https://img.shields.io/badge/MSRV-1.95-blueviolet)](https://github.com/blueokanna/TypeBit/blob/main/Cargo.toml)
[![no_std](https://img.shields.io/badge/no__std-%E2%9C%93-brightgreen)](#no_std单一-crate)
[![License](https://img.shields.io/badge/license-PolyForm%20Perimeter%201.0.0-orange)](LICENSE)

**支持分片校验、文件选择和做种的 `no_std` BitTorrent 引擎。**

TypeBit 是一个下载引擎**核心**——是库，不是 GUI。你把它绑进你的 Android
（Kotlin）、iOS（Swift）、桌面或嵌入式产品，然后只实现一个接口：
[`Host`](https://docs.rs/typebit/latest/typebit/trait.Host.html)。其余一切
（选片、DHT、receipt、限速、反吸血）都在那层缝后面。

- `no_std + alloc` 核心，可选 SHA-1 硬件加速和 C FFI
- 核心直接依赖四个 crate，启用 `std` 时另用 `socket2`
- 单一 crate，不搞 workspace 仪式
- `#![warn(missing_docs)]`、完整 docs.rs 覆盖、CI 门禁 `-D warnings`

---

## 协议矩阵

> 哈希吞吐数据与复现命令见 [`docs/performance.md`](docs/performance.md)
> （`cargo bench --features std`）：带 Intel SHA 扩展的 x86 上 SHA-1 比 0.1.9
> 快 4–5 倍（aarch64 的 ARMv8 crypto 路径默认启用）；其他目标靠标量重写
> 也快约 1.1–1.3 倍。

| 协议 | 规范 | 状态 |
|---|---|---|
| v1 / v2 / hybrid 元信息 | BEP-3 / BEP-52 | v1 用 SHA-1 逐片校验，v2 用 SHA-256 Merkle 树校验。hybrid 使用 v2 的 peer 群和哈希。 |
| Peer wire + Fast 扩展 | BEP-6 | ✅ |
| DHT（Kademlia） | BEP-5 | ✅ 路由表、KRPC、查找、peer 存储 |
| PEX | BEP-11 | ✅ |
| 元数据交换 | BEP-9 / BEP-52 | 交换 `info` 字典，并用文件 Merkle 根校验 peer 返回的 v2 分片哈希。 |
| 私有种子 | BEP-27 | 元数据确认私有后，同时只使用一个 tracker，为该种子禁用 DHT、PEX 和 LSD。 |
| Web seed | BEP-19 | 对完整落在单个文件内的分片使用 HTTP 范围请求。跨文件的 v1 分片从 peer 获取。 |
| LSD 本地发现 | BEP-14 | ✅ 组播，IPv4 + IPv6 |
| uTP | BEP-29 | ✅ LEDBAT 拥塞控制 |
| UDP tracker | BEP-15 | 按 tracker 连接使用的地址族解析回复中的 IPv4 或 IPv6 节点。 |
| 磁力 / `btmh` | BEP-9 / BEP-52 | 支持从 v1 和 v2 磁力链接下载。混合种子的链接含两种哈希时选择 v2，仅含 `btih` 时走 v1。 |
| SOCKS5 代理 | RFC 1928/1929 | 支持出站 peer 连接和 HTTP tracker 请求 |
| NAT-PMP / UPnP IGD | RFC 6886 / UPnP | ✅ |

### 与真实客户端的互通验证

测试使用 Windows、本机 HTTP tracker 和 IPv4 回环。下表七项 TCP 传输均由 qBittorrent 5.1.4（libtorrent 2.0.11）主动连接 TypeBit。libtorrent 1.2.20 构建通过了其中三项 v1 TCP 测试。TypeBit 主动连接 Transmission 4.0.6（38c164933e）也通过了这三项。将 qBittorrent 限定为纯 uTP 后，双方还完成了私有 v1 `.torrent` 的双向传输。每项使用可重复生成的 196,731 字节文件，分片长度为 32 KiB，共 7 片，最后一片较短。

| 传输方向 | TypeBit 的输入 | 接收端校验 |
|---|---|---|
| TypeBit → qBittorrent | 私有 v1 `.torrent` 及已有文件 | 文件逐字节比较、SHA-256 |
| qBittorrent → TypeBit | 私有 v1 `.torrent` | 文件逐字节比较、SHA-256、全部 7 片的哈希 |
| qBittorrent → TypeBit | 公开 v1 磁力链接 | BEP-9 元数据、文件逐字节比较、SHA-256、全部 7 片的哈希 |
| TypeBit → qBittorrent | 带 piece layers 的私有 v2 `.torrent` 及已有文件 | 文件逐字节比较、SHA-256，包含末尾短块 |
| qBittorrent → TypeBit | 带 piece layers 的私有 v2 `.torrent` | 文件逐字节比较、SHA-256、全部 7 片的哈希 |
| TypeBit ↔ qBittorrent | 公开 v2 磁力链接，7 个分片 | 双向接收端均从磁力链接启动，各自从对方取得文件。两个 196,731 字节的文件均逐字节一致。 |
| TypeBit ↔ qBittorrent | 带 piece layers 的私有单文件 hybrid `.torrent`，通过 v2 swarm 传输 | 两个方向均逐字节比较并核对 SHA-256，TypeBit 另行重校验全部 7 片 |

在同一台机器的私有 IPv4 地址上，TypeBit 主动连接 BitComet 2.23，分别发送了两个 196,731 字节的文件。每次下载完成后，BitComet 做种，供一个全新的 TypeBit 接收端回传验证。两次接收分别从私有 v1 `.torrent` 和公开 v1 磁力链接启动，文件逐字节一致，SHA-256 和全部 7 个分片的哈希均吻合。

在 Windows PowerShell 中指定 `qt6_lt20` 构建、Transmission 和 BitComet 的路径，即可复现互通测试。使用 libtorrent 1.2 构建时，在 `--` 前指定 `v1_bidirectional_and_magnet` 可单独运行三项 v1 传输。[qBittorrent 5.1.4 下载页](https://sourceforge.net/projects/qbittorrent/files/qbittorrent-win32/qbittorrent-5.1.4/)

```powershell
$env:TYPEBIT_QBITTORRENT = 'C:\Program Files\qBittorrent\qbittorrent.exe'
$env:TYPEBIT_TRANSMISSION = 'C:\Program Files\Transmission\transmission-daemon.exe'
$env:TYPEBIT_BITCOMET = 'C:\Program Files\BitComet\BitComet.exe'
$env:TYPEBIT_TEST_IPV4 = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress
cargo test --locked --features std --test qbittorrent -- --ignored --skip comparison --nocapture --test-threads=1
```

两个 TypeBit 种子主动连接 BitComet 2.23 时，BitComet 三轮均下载了完整的 32 MiB，文件逐字节一致。换成种子监听、BitComet 发起连接时，tracker 收到了上报，但两个种子在 180 秒内均未观察到握手。性能报告还记录了 Debian 和 Ubuntu 的公网实测、UDP 映射探测和两项出站 uTP 模拟。两端都在真实目的端点相关 NAT 后的传输仍待实测。[测量结果与复现命令](docs/performance.md)

`links::parse_link` 接受磁力链接、`ipfs://`、`ipns://`、HTTP(S)/FTP 文件直链，以及封装上述目标的 Thunder、QQDL 和 FlashGet 链接。[格式与运行条件](docs/wiki/Supported-Formats.md)

## 真正难啃的部分

- **语义驱动调度器**——片优先级是内容语义的函数，不只是稀有度。下视频
  时头尾片先调度，边下边播，中间还在传。
- **反吸血引擎**——基于互惠的 unchoke（tit-for-tat）、坏块问责（按实际
  供块者加权定罪）、peer-id 指纹、按子网限连接数、跨会话持久化声誉库
  （重进 swarm 也记得你是谁）。
- **下载凭证**记录内容根哈希、字节范围、时间窗口和字节数。第三方可用节点的
  Ed25519 公钥验证这份记录的签名。
- **多核校验**——片哈希池把 SHA 摊到所有核上，`no_std` 下自动退回零线程
  内联实现。一条代码路径，两种执行策略。
- **uTP 传输**——BEP-29 + LEDBAT：拥塞时让出带宽，空闲时灌满管道。
- **限速**——全局 + 单会话令牌桶，在线上强制执行。
- **磁盘缓存**——合并写回 + 读穿 LRU，不会把 SSD 磨死。
- **Swarm 监控**——可恢复性估计、污染/可用性观测。没错，它能比你先知道
  这个 swarm 要死。

所有密码学都在仓库内、`no_std`：SHA-1/256/512、Ed25519（RFC 8032）、
ChaCha20（RFC 8439）、MD4、Base58/32/64、CSPRNG。不依赖 `ring`、`openssl`、
`sha2`。

---

## 快速开始——解析链接

```rust,no_run
use typebit::links::parse_link;

let link = parse_link(
    "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=hello",
)?;
match link {
    typebit::links::DownloadLink::BitTorrent(m) => {
        println!("torrent: {}", m.name.as_deref().unwrap_or("<unnamed>"));
    }
    _ => unreachable!(),
}
# Ok::<(), typebit::Error>(())
```

## 快速开始——跑引擎

引擎以
[`Host`](https://docs.rs/typebit/latest/typebit/trait.Host.html) 为泛型。
开 `std` feature 就有开箱即用的完整 OS 后端：

```toml
[dependencies]
typebit = { version = "0.1", features = ["std"] }
```

```rust,no_run
use typebit::{Engine, EngineConfig};

let mut engine = Engine::new(typebit::host_std::StdHost::new(), EngineConfig::default());
let hash = engine.add_magnet(
    "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
    "/path/to/downloads",
)?;
engine.start(&hash)?;

// 在适合执行宿主网络和磁盘 I/O 的线程上定期调用 tick。
loop {
    engine.tick()?;
    for ev in engine.take_events() {
        println!("event: {ev:?}");
    }
    println!("progress: {:.1}%", engine.progress(&hash) * 100.0);
    std::thread::sleep(std::time::Duration::from_millis(500));
}
# Ok::<(), typebit::Error>(())
```

嵌入式 / 移动端请自行实现 `Host` 的约 18 个方法——引擎驱动其余一切。
完整的内存版实现见 [`examples/minimal_host.rs`](examples/minimal_host.rs)，
完整教学见 [Wiki](https://github.com/blueokanna/TypeBit/wiki)。

要接收入站 TCP，先调用 `StdHost::listen_tcp`，再把绑定的端口传给
`EngineConfig::listen_port`。`Engine::recheck` 会读取已有文件并重建已验证分片位图。
保存时先执行 `flush_cache()?`，成功后调用 `save_state()`。重启后重新添加种子或磁力链接，
再调用 `restore_torrent`。如果文件曾被外部程序改动，启动任务前先运行 `recheck`。

## Features

| Feature | 给你什么 |
|---|---|
| （默认） | 裸 `no_std` 核心 |
| `std` | OS 后端 `StdHost`：socket、文件、时钟、DNS |
| `ffi` | `extern "C"` ABI，对接 Kotlin / Swift / C# / Go |

## 示例

```sh
cargo run --example parse_links -- 'ipns://docs.ipfs.tech/'
cargo run --example minimal_host             # 完整的内存 Host + 引擎生命周期
cargo run --example ffi_demo --features ffi  # 通过 C ABI 驱动引擎
```

---

## 引擎生命周期

```
add_torrent / add_magnet  →  start(hash)  →  tick() × N  →  flush_cache()?  →  save_state()
                                                 │
        on_inbound_connection / take_events ◄───┘
```

- `add_torrent(&[u8], save_dir)` / `add_magnet(&str, save_dir)` 返回
  [`InfoHash`](https://docs.rs/typebit/latest/typebit/metainfo/struct.InfoHash.html)。
- `start(hash)` 开始 announce；`pause` / `resume` / `remove_torrent` 控制
  会话。
- `tick()` 驱动所有会话、DHT、UDP socket、端口映射、web seed、uTP socket
  和校验池。用定时器调用（约 100–500 ms）。
- `take_events()` 排空 `EngineEvent`——接进你的事件循环。
- `load_state()` 恢复 DHT 路由表和节点身份。重新添加任务后，`restore_torrent()` 恢复该任务已校验的分片、文件优先级、限速和声誉。未完成的分片会重新下载。

## Tracker 与 DHT

- 公开种子会合并自带的 tracker、`SessionConfig::trackers` 及已启用的内置备用 tracker。私有 `.torrent` 文件只使用自身的 tracker 列表。
  运行时从 `consts::TRACKERS_LIST_URL` 拉取社区完整列表，用
  `tracker::parse_tracker_list` 解析后注入 `SessionConfig::trackers`。
- 公开种子轮询 tracker。私有种子持续使用当前 tracker，失败后先断开旧连接，再切换到下一个 tracker。
- DHT 从主流常驻路由引导，有真正的 peer 存储、定时重新 announce，
  UDP 挂了还能优雅降级。

---

## 用 IPFS 共享文件

启用 `std` 后，`transfer::Kubo` 可连接本机 Kubo 守护进程。`add` 将文件或目录导入 UnixFS，递归固定整个 Merkle DAG，并返回可分享的根 CID。`provide` 将该 CID 加入提供者公告队列；另一个节点可用 `find_providers` 检查路由结果。守护进程在线时通过 Bitswap 供块，接收方用 `pin` 固定同一 CID 后也能继续供块。

读取单个文件用 `read_file`，取回整个目录用 `get`，保留块和链接结构用 `export_car`。同一份文件也可以在 BitTorrent 做种：加载对应的 `.torrent`，重校验已有文件，再启动任务。IPFS 分享根 CID，BitTorrent 分享对应的磁力链接或种子文件。[配置与复测](docs/wiki/Supported-Formats.md)

---

## 设计

```
src/
  crypto/      SHA-1/256/512、Ed25519、ChaCha20、MD4、base58/32/64、PRNG
  bencode.rs   无依赖的 bencode 编解码，带深度/大小限制
  metainfo.rs  v1/v2/hybrid torrent 解析 + 逐片布局/校验
  magnet.rs    磁力链接（BEP-9/53）
  links.rs     下载链接解析和直链文件标识
  transfer.rs  std 环境中的本机 Kubo 和 curl 适配器
  wire.rs      peer-wire 编解码（BEP-6/9/10/11），带帧长限制
  dht.rs       Kademlia 路由表 + KRPC + 查找 + peer 存储
  tracker.rs   HTTP + UDP（BEP-15）tracker 客户端
  trackerlist.rs 内置 tracker 列表
  lsd.rs       本地 peer 发现（BEP-14）
  pex.rs       peer 交换（BEP-11）
  utp.rs       uTP 传输（BEP-29、LEDBAT）
  leech.rs     反吸血：互惠评分 + 坏块问责
  ratelimit.rs 令牌桶限速
  scheduler.rs 效用驱动的片调度（视频头尾优先）
  disk_cache.rs 合并写回缓存 + 读穿 LRU
  verify.rs    多核片校验（no_std 下内联兜底）
  receipt.rs   可验证下载证明（Ed25519 签名）
  socks.rs     SOCKS5（RFC 1928/1929）代理管线
  portmap.rs   NAT-PMP（RFC 6886）+ UPnP IGD
  state.rs     会话状态（保存/恢复）
  session.rs   单 torrent 会话状态机
  engine.rs    顶层引擎：host + 会话 + DHT + 缓存 + uTP
  platform.rs  `Host` 缝（你唯一要实现的东西）
```

## 版本与发布

- CI 在 feature × OS 矩阵上强制 `-D warnings`，外加 rustdoc + doc test、
  三个裸机 `no_std` 目标、MSRV 1.95、`cargo-audit` 和 `cargo package`
  验证，全部通过才允许合并。
- 在 `main` 打 `v0.x.y` 标签，[`publish` 工作流](.github/workflows/publish.yml)
  就会把它发到 crates.io（需配置 `CARGO_REGISTRY_TOKEN` secret）。

## 许可

[PolyForm Perimeter License 1.0.0](https://polyformproject.org/licenses/perimeter/1.0.0)
