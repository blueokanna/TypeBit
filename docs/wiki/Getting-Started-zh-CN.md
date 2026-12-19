# 快速开始

本页介绍如何添加种子或链接、选择文件、校验下载内容以及在重启后恢复任务。代码片段所在的函数返回 `Result<(), Box<dyn std::error::Error>>`，`torrent_bytes`、`piece_data`、`uri` 和 `save_dir` 由应用提供。

## 1. 添加依赖

```toml
[dependencies]
typebit = { path = "../TypeBit", features = ["std"] }
```

| 构建选项 | 用途 |
|---|---|
| `simd`（默认） | 在支持的处理器上加速 SHA-1。`no_std` 核心需要应用实现 `Host`。 |
| `std` | 由 `StdHost` 和 `Engine` 提供套接字、存储、HTTP、DNS 和后台校验 |
| `libp2p` | 在 Tokio 运行时中启用[分布式发现](../../README.zh-CN.md#分布式发现) |
| `ffi` | 对接 Kotlin / Swift / C# / Go |

## 2. 解析链接与 torrent 文件

所有功能组合都支持 `parse_link`。`Engine::add_link` 可直接添加 `typebit://`、`magnet:?` 及其封装链接。TypeBit 链接默认不追加内置 Tracker。

```rust
use typebit::links::parse_link;

let link = parse_link(uri)?;
match link {
    typebit::links::DownloadLink::BitTorrent(m) => {
        println!("torrent: {}", m.name.as_deref().unwrap_or("<unnamed>"));
        println!("{} 个 Tracker，{} 个节点", m.trackers.len(), m.peers.len());
    }
    _ => println!("请使用对应的直链或 Kubo 传输接口"),
}
```

`Torrent::from_bytes` 可独立解析 `.torrent`。校验首片时，`piece_data` 须包含该分片的完整数据。

```rust
use typebit::metainfo::Torrent;

let t = Torrent::from_bytes(&torrent_bytes)?;
println!(
    "{}: {} 片 × {} KiB，共 {} 字节，类型={:?}",
    t.name,
    t.piece_count(),
    t.piece_length / 1024,
    t.total_size,
    t.kind, // TorrentKind::V1 | V2 | Hybrid
);
// 校验已有的一片：
t.verify_piece(0, &piece_data)?; // Ok(()) 或 Err(Error::HashMismatch)
```

## 3. 通过 StdHost 启动引擎

将 `listen_tcp` 实际绑定的端口传给引擎，供其他节点连接。以下循环在所选分片全部校验通过后退出。如需做种，继续调用 `tick`。

```rust,no_run
use typebit::host_std::StdHost;
use typebit::{Engine, EngineConfig, EngineEvent};

fn open_engine() -> std::io::Result<Engine<StdHost>> {
    let mut host = StdHost::new();
    let listen_port = host.listen_tcp(([0, 0, 0, 0], 0).into())?.port();
    Ok(Engine::new(host, EngineConfig { listen_port, ..Default::default() }))
}

let mut engine = open_engine()?;
// TypeBit 链接和磁力链接使用 engine.add_link(uri, save_dir)。
let hash = engine.add_torrent(&torrent_bytes, save_dir)?;
engine.recheck(&hash)?;
engine.start(&hash)?;

// 较短的轮询间隔可以减少高速连接等待下一批请求的时间。
while !engine.is_complete(&hash) {
    let result = engine.tick();
    for ev in engine.take_events() {
        match ev {
            EngineEvent::PieceVerified { piece, .. } => println!("片 {piece} 校验通过"),
            EngineEvent::TorrentComplete { .. } => println!("下载完成！"),
            EngineEvent::MetadataComplete { .. } => println!("磁力元数据到达"),
            EngineEvent::MetadataFailed { .. } => return Err(typebit::Error::MetaInfo.into()),
            EngineEvent::PeerConnected { addr, .. } => println!("peer {addr} 已连接"),
            EngineEvent::HashFailure { piece, .. } => println!("片 {piece} 哈希校验失败"),
            EngineEvent::PeerBanned { addr, reason, .. } => {
                println!("peer {addr} 被封禁: {reason:?}")
            }
            EngineEvent::DhtNodeCount(n) => println!("DHT 节点数: {n}"),
            EngineEvent::Error { code, detail } => {
                eprintln!("{detail}（错误码 {code}）")
            }
            _ => {}
        }
    }
    result?;
    std::thread::sleep(std::time::Duration::from_millis(5));
}
engine.flush_cache()?;
```

通过 `add_link` 添加链接时，收到 `MetadataComplete` 后才能调用 `recheck`。仅在目标路径已有文件时执行扫描。代理模式下可跳过监听步骤，引擎会拒绝入站连接并禁用 DHT、UDP Tracker、端口映射和 libp2p 发现。

## 4. 选择性下载与限速

使用 `.torrent` 时，在 `start` 前设置文件优先级。使用链接时，可在 `start` 前调用 `engine.set_hold_data(&hash, true)?`，待收到 `MetadataComplete` 后再选择文件。`set_file_priorities` 会解除等待状态，末尾未指定的文件采用 `Normal` 优先级。

```rust
use typebit::session::FilePriority;

// 两个文件，顺序与元数据中的文件列表一致。
engine.set_file_priorities(&hash, &[
    FilePriority::Skip,   // 文件 0：不下载
    FilePriority::High,   // 文件 1：优先下载
])?;

// 限速（字节/秒；0 = 不限）：
engine.set_global_limits(2 * 1024 * 1024, 512 * 1024);        // 全局
engine.set_session_limits(&hash, 1 * 1024 * 1024, 256 * 1024)?; // 单任务
```

## 5. 观测与持久化

```rust
println!("进度: {:.1}%", engine.progress(&hash) * 100.0);
println!("已下载: {} 字节", engine.downloaded(&hash));
println!("已上传: {} 字节", engine.uploaded(&hash));
println!("完成: {}", engine.is_complete(&hash));

let stats = engine.stats();
println!("连接中的 peer: {}", stats.connected_peers);
println!("缓存脏条目: {}", stats.cache_dirty_entries);

// peer 列表 UI：
for p in engine.peer_snapshot(&hash) {
    println!("{} phase={:?} seed={} down={}B/s", p.addr, p.phase, p.is_seed, p.down_rate);
}

// 快照包含回执签名密钥，需妥善保管。
engine.flush_cache()?;
let snapshot = engine.save_state().to_binary()?;
drop(engine);

let state = typebit::state::SessionState::from_binary(&snapshot)?;
let mut engine = open_engine()?;
let now = typebit::Host::now_ms(&engine.host);
engine.load_state(&state, now);
let saved = state.torrents.first().ok_or(typebit::Error::NotFound)?;
let hash = engine.add_torrent(&torrent_bytes, &saved.save_path)?;
engine.restore_torrent(&hash, saved)?;
if !saved.paused { engine.start(&hash)?; }
```

此处快照中只有一个任务。多任务恢复时，应按哈希匹配各自的原始来源。`load_state` 恢复 DHT 节点和回执签名身份。逐个重新添加来源，在启动前调用 `restore_torrent`。若本地文件可能已被修改，应在恢复任务后执行 `recheck`。

## 6. 管理公开种子的 Tracker

```rust
engine.add_tracker(&hash, "udp://tracker.opentrackr.org:1337/announce")?;
engine.remove_tracker(&hash, "udp://tracker.opentrackr.org:1337/announce")?;
for url in engine.trackers(&hash).unwrap_or_default() {
    println!("当前 tracker: {url}");
}
```

## 7. 完整示例程序

```sh
cargo run --example parse_links -- 'ipns://docs.ipfs.tech/'
cargo run --example minimal_host             # 内存 Host 驱动真实引擎
cargo run --example ffi_demo --features ffi  # 通过内存宿主调用 C ABI
```

`minimal_host.rs` 使用内存测试宿主。套接字、存储和 HTTP 的实现要求见[实现 Host](Implementing-a-Host-zh-CN.md)。
