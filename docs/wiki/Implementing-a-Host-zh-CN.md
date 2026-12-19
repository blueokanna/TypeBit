# 实现 Host

[English](Implementing-a-Host.md) · [接口定义](../../src/platform.rs) · [原生实现](../../src/host_std.rs) · [C ABI](FFI-Binding-zh-CN.md)

`Engine<H>` 在驱动引擎的线程上调用 `H: Host`。阻塞操作会延迟同一引擎中的所有任务。核心接口支持 `no_std + alloc`。启用 `std` 后，可使用 `StdHost` 提供的原生套接字、文件、HTTP 和 DNS 服务。可选的 libp2p 网络使用独立的 TCP 套接字和 Tokio 运行时。

## 必需方法

| 服务 | 方法 | 实现要求 |
|---|---|---|
| 时钟、随机数和日志 | `now_ms`、`fill_random`、`log` | 使用单调递增的毫秒时钟计算超时与限速额度。用密码学安全随机源填满整个缓冲区。 |
| Tracker HTTP | `http_get` | 将响应体追加到指定缓冲区。读取时限制响应大小，并对整个请求设置超时。 |
| TCP | `tcp_connect`、`tcp_connect_done`、`tcp_send`、`tcp_recv`、`tcp_close` | 非阻塞发起连接并返回句柄，随后单独报告连接状态。部分读写时返回实际字节数。 |
| UDP | `udp_open`、`udp_send`、`udp_recv` | 保留数据报边界。接收时返回每个数据报的来源地址和实际长度。 |
| 存储 | `disk_open`、`disk_read`、`disk_write`、`disk_prealloc`、`disk_flush`、`disk_close` | 偏移量从当前文件起点计算。打开时创建缺失文件，保留已有数据。接受全部数据后才能报告写入成功。 |

## 连接句柄

为每个已打开的 TCP 连接分配唯一的 `u32` 句柄，最高位保持为零。引擎将该位保留给 µTP。连接尚未建立或套接字暂不可用时，返回 `Err(Error::WouldBlock)`。使用非空缓冲区读取 TCP 流时，`Ok(0)` 表示流已结束。双栈套接字返回的 IPv4 映射地址应转换为 `NetAddr::V4`。

使用 `tcp_accept` 提供入站连接，或通过 `Engine::on_inbound_connection` 注册已接收的连接。每个连接只提交一次。使用 `StdHost` 时，在创建引擎前调用 `listen_tcp`，将实际绑定的端口传入 `EngineConfig::listen_port`。

`udp_open` 失败时，引擎报告错误码 0 和 `udp_open_failed`，TCP 和 HTTP Tracker 仍可使用。接收 BEP-14 公告需要在 UDP 端口 6771 上单独监听。该套接字使用 `udp_open_lsd`、`udp_join_multicast_lsd`、`udp_recv_lsd` 和 `udp_close_lsd`。`udp_multicast_send_lsd` 决定发送公告的源端口。

## HTTP 请求和队列容量

所有会话的 `submit_tracker_get` 和 `submit_range_get` 共用一组任务 ID。两者默认分别调用 `http_get_async` 和 `http_get_range_async`。

| 返回值 | 引擎行为 |
|---|---|
| `Ok(id)` 且 `id > 0` | 等待 `http_take_done` 返回一次 `(id, result)`。结果被领取前，该 ID 必须保持唯一。 |
| `Ok(0)` | 在引擎线程同步调用 `http_get` 或 `http_get_range`。 |
| `Err(Error::WouldBlock)` | 延后提交。等待提交的 Web Seed 分块不消耗下载额度。 |
| 其他错误 | 按该来源的失败和重试策略处理。 |

队列容量应计入排队中、执行中和已完成但尚未领取的请求。每个已接受的请求均须返回响应体或错误，包括超时的请求。`StdHost` 最多同时保留 8 个 Tracker 请求，每个响应体上限为 4 MiB。[Web Seed 工作线程](../../src/host_std/ranges.rs) 最多有 4 个，共享 16 个请求名额。

Web Seed 的起止偏移量均相对于源文件，包含首尾两个字节。响应体长度须恰好为 `end - start + 1`。收到 HTTP 206 时，检查 `Content-Range` 的单位和两个偏移量。`StdHost` 仅在起点为零且响应体长度完全匹配时接受 HTTP 200。`http_get_range` 默认返回 `Error::NotSupported`。

## DNS 和存储

`poll_resolve` 为 DHT 引导节点和 UDP Tracker 提供地址。查询尚未完成或解析器容量已满时，返回 `Error::WouldBlock`。默认实现调用 `resolve_host_all`，后者默认使用 `resolve_host`。DHT 引导也支持配套的 `resolve_host_async` 和 `take_resolved_hosts`。使用 `StdHost::with_resolver` 后，这些查询仅由共享的 RecurseX 解析器处理。HTTP 客户端自行解析目标地址。

`Engine::recheck` 依赖 `disk_open_read`，文件缺失时应返回 `Error::NotFound`。预分配前，`disk_set_alloc` 可接收分配策略提示。`disk_flush` 应将写入同步到持久存储。`Engine::flush_cache` 成功后再保存续传快照。任务启动、文件选择和恢复流程见[快速开始](Getting-Started-zh-CN.md)。
