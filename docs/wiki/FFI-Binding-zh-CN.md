# C ABI

[English](FFI-Binding.md) · [C 和 C++ 头文件](../../include/typebit.h) · [Rust 实现](../../src/ffi.rs)

在仓库根目录构建动态库，在宿主项目中包含 `typebit.h`。

```sh
cargo rustc --locked --release --features ffi --lib --crate-type cdylib
```

默认输出目录为 `target/release`。Windows 生成 `typebit.dll` 和导入库，Linux 生成 `libtypebit.so`，macOS 生成 `libtypebit.dylib`。

## 宿主回调

`typebit_engine_new` 在创建时复制 `HostCbs`。回调表为空或缺少必需的回调时返回 `NULL`。排在 `resolve_host` 之前的 18 个回调均须实现。`ctx` 和回调代码需保持有效，直到调用 `typebit_engine_free`。对同一引擎的调用应串行执行，回调期间不得重入该引擎。

- `now_ms` 返回单调递增的毫秒数。`fill_random` 使用安全随机源填满整个缓冲区。
- 套接字回调使用四字节 IPv4 地址和主机字节序的端口。`tcp_connect` 发起连接后写入连接 ID 并返回 `FFI_OK`。套接字未就绪时，`tcp_connect_done`、`tcp_send`、`tcp_recv` 和 `udp_recv` 可返回 `FFI_WOULD_BLOCK`。
- 可选的 `resolve_host` 解析 DHT 引导节点和 UDP Tracker。`http_get` 同步执行，自行处理 DNS，最多可写入 4 MiB 的响应数据。
- `disk_open` 成功时返回非负句柄，失败时返回负值。`disk_write` 写完全部数据后才能报告成功。所有回调返回的字节数均不得超过缓冲区容量，所报告的每个字节都须已初始化。

头文件定义了 `FFI_OK`（0）、`FFI_ERR`（−1）、`FFI_WOULD_BLOCK`（−2）、`FFI_NOT_FOUND`（−3）、`FFI_INVALID`（−4）和 `FFI_BUFFER_TOO_SMALL`（−5）。

## 引擎生命周期

1. 调用 `typebit_engine_new` 创建引擎，传入监听端口、以字节计的缓存预算和 DHT 开关值 0 或 1。
2. 通过 `typebit_engine_add_torrent` 添加 `.torrent` 字节，通过 `typebit_engine_add_magnet` 添加 `magnet:?` 和 `typebit://` 链接。字符串采用以 NUL 结尾的 UTF-8 编码。为 `out_hash` 提供 32 个可写字节，并传入可写的 `size_t *out_hash_len`。无需输出时将两者均设为 `NULL`。后续调用应使用实际返回的哈希长度 20 或 32。
3. 调用 `typebit_engine_start` 启动任务，定期调用 `typebit_engine_tick`，每轮通过 `typebit_engine_take_event` 读完事件。正数表示编码字节数，0 表示队列为空。收到 `FFI_BUFFER_TOO_SMALL` 时，队首事件仍然保留，可扩大缓冲区后重试。
4. `typebit_engine_progress` 将所选内容的完成比例写入 `*out`。调用 `typebit_engine_pause` 和 `typebit_engine_resume` 暂停和恢复任务。`typebit_engine_remove` 停止任务并同步文件。处理完写入错误后，调用 `typebit_engine_free` 释放引擎。

任务不存在时，`typebit_engine_resume` 返回 `FFI_NOT_FOUND`。任务进入失败状态时返回 `FFI_ERR`。即使 `typebit_engine_tick` 或 `typebit_engine_resume` 返回错误，也应读取队列中的事件。错误码 2 表示分片写入失败，3 表示文件打开失败。排除存储故障后，再次调用 `typebit_engine_start`。

## 事件格式

首字节标识事件类型。整数采用大端字节序。所有哈希均占 32 字节，v1 哈希末尾补 12 个零字节。

| 首字节 | 事件 | 后续字段 |
|---|---|---|
| 1 | `PeerConnected` | 哈希、IPv4 地址、端口（2 字节） |
| 2 | `PieceVerified` | 哈希、分片索引（4 字节） |
| 3 | `HashFailure` | 哈希、分片索引（4 字节） |
| 4 | `TorrentComplete` | 哈希 |
| 5 | `MetadataComplete` | 哈希 |
| 6 | `MetadataFailed` | 哈希 |
| 7 | `TrackerAnnounced` | 哈希、节点数（4 字节） |
| 8 | `DhtNodeCount` | 初始节点数及后续变化（4 字节） |
| 9 | `PeerBanned` | 哈希、IPv4 地址、端口（2 字节）、原因码（1 字节） |
| 10 | `PortMapping` | 阶段（1 字节）、外部端口（2 字节，未知时为 0） |
| 11 | `Error` | 错误码（1 字节）、以 NUL 结尾的详情 |

`cargo run --locked --example ffi_demo --features ffi` 通过内存宿主调用 C ABI。[互通测试](Supported-Formats.md#reproduction) 使用真实客户端。
