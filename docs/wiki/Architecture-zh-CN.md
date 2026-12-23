# 架构

TypeBit 的 `no_std + alloc` 核心通过 [`Host`](../../src/platform.rs) 获取 BitTorrent 网络与存储服务、时间和随机数。启用 `std` 后，引擎可以在后台校验分片。可选的 libp2p 发现网络使用独立的套接字、节点身份和 Tokio 运行时句柄。

## 分层

```
┌──────────────────────────────────────────────────────────┐
│  你的应用（UI / Kotlin / Swift / C# / Go / RTOS）         │
└───────────────────────────┬──────────────────────────────┘
                            │ tick() / take_events() / add_*()
┌───────────────────────────▼──────────────────────────────┐
│  typebit::Engine                                          │
│   ├─ TorrentSession × N   （单 torrent 状态机）           │
│   ├─ Dht                  （Kademlia：表、KRPC、查找）     │
│   ├─ Discovery            （可选的 libp2p 发现网络）       │
│   ├─ DiskCache            （写回 + 读穿 LRU）             │
│   ├─ UtpManager           （BEP-29 传输）                 │
│   ├─ PortMapManager       （NAT-PMP / UPnP IGD）          │
│   ├─ LsdScheduler         （BEP-14 组播公告）             │
│   └─ VerifyPool           （多核片哈希）                   │
└───────────────────────────┬──────────────────────────────┘
                            │ BitTorrent 网络和存储
┌───────────────────────────▼──────────────────────────────┐
│  typebit::Host  ◄── 应用提供的适配器或 StdHost           │
│   socket · 文件 · 时钟 · 随机数 · DNS · HTTP              │
└──────────────────────────────────────────────────────────┘
```

引擎在同一线程轮询多个节点。套接字未就绪时，`tcp_recv`、`udp_recv` 等回调应返回 `Err(Error::WouldBlock)`。

## 模块职责

```
src/
  platform.rs   Host 接口和 NetAddr、ConnId、DiskId 类型
  engine.rs     Engine 管理会话、DHT、缓存、µTP、端口映射、LSD 和校验池
  engine/discovery.rs   [libp2p] 内容提供者的注册与查询
  session.rs    TorrentSession 管理单个任务的节点、分片、Tracker、Web Seed 和元数据
  session/requests.rs   在途分块请求及各对端的超时状态
  wire.rs       peer-wire 编解码（BEP-6/9/10/11），有界帧
  metainfo.rs   v1/v2/hybrid torrent 解析 + 逐片布局/校验
  dht.rs        Kademlia 路由表 + KRPC + 查找 + peer 存储
  tracker.rs    HTTP + UDP（BEP-15）tracker 客户端
  trackerlist.rs 内置 tracker 列表 + 社区列表解析
  lsd.rs        BEP-14 本地 peer 发现
  pex.rs        BEP-11 peer 交换
  utp.rs        BEP-29 uTP（LEDBAT）
  leech.rs      节点评分、损坏分片归因、信誉记录和封禁
  ratelimit.rs  令牌桶限速
  scheduler.rs  效用驱动片调度
  picker.rs     根据调度评分选择分片和分块
  piece.rs      单片块追踪（in-flight/partial/have）
  disk_cache.rs 合并写回缓存 + 读穿 LRU
  verify.rs     纯 verify_piece + 可选线程池
  receipt.rs    Ed25519 可验证下载证明
  socks.rs      SOCKS5（RFC 1928/1929）客户端 + 代理 HTTP
  portmap.rs    NAT-PMP（RFC 6886）+ UPnP IGD
  state.rs      会话持久化编解码（二进制 + JSON）
  monitoring.rs swarm 可恢复性估计
  links.rs      下载链接解析和直链文件哈希
  transfer.rs   本机 Kubo 和 curl 传输适配器
  magnet.rs     TypeBit 链接和磁力链接的解析与生成
  bencode.rs    无依赖 bencode 编解码，带深度/大小限制
  crypto/       SHA-1/256/512、Ed25519、ChaCha20、MD4、base58/32/64、CSPRNG
  host_std.rs   [std] OS 后端 Host
  host_std/ranges.rs   [std] Web Seed 的有界 HTTP 范围请求线程池
  ffi.rs        [ffi] extern "C" 桥
```

## 事件循环

应用调用 `Engine::tick()` 推进任务，通过 `take_events()` 读取事件。

1. 轮询可选的 libp2p 网络，接受 TCP 入站连接，清理失效连接。
2. 更新端口映射和限速额度，处理 UDP 数据报、µTP 连接、TCP 节点和 SOCKS5 握手，维护 BEP-5 路由表。
3. 把 HTTP 结果交给所属会话。轮换调度起点，连接候选节点，发出元数据、分块和 Web Seed 请求，发送待处理的对端消息。
4. 领取各任务本次运行的校验结果，将新组装的分片交给有容量限制的校验池。`no_std` 构建或校验池拒绝任务时，改在当前线程校验。
5. 定期刷新磁盘缓存，在局域网公告符合条件的种子。报告初始 DHT 节点数及后续变化。

`StdHost` 在后台执行 Tracker 请求、Web Seed 范围请求和 DNS 查询。同步宿主回调、磁盘操作和当前线程上的校验可能延长单次调用时间。队列和内存预算详见[资源限制](../../README.zh-CN.md#资源限制)。

## 分片生命周期

`Picker` 根据文件优先级、分片可用性、调度评分和对端位图选择分片。全局与会话级令牌桶分别限制请求和发送流量。宿主接受 Web Seed 请求后，调度器才扣减下载额度。

在途的每个块使用一份请求记录。末段重复请求共用坐标与长度，分别记录发出时间。收到数据或取消该分片的选择时，一并结束该块的请求。超时、拒绝或断开只归还对应对端的请求名额。最后一个在途请求释放后，调度器可重新请求该块。

会话在请求对端或 Web Seed 数据前从引擎的共享预算中预留该分片的空间，并在校验结果返回或任务取消时归还额度。预算已满时，对端仍可继续补齐已分配的分片。引擎额外允许一个超过预算的分片。暂停时释放未完成数据，分片连续两分钟未收到新数据时归还额度。

`Assembly` 按索引保存已收到的块，记录确切的字节范围。重复数据无法覆盖已接收的字节。至少 1 MiB 的分片在块缓冲区达到其长度的八分之一时转为连续缓冲区。收齐后，原缓冲区直接用于当前线程或 `VerifyPool` 的校验。每次运行使用独立标识，暂停或删除任务后，旧校验结果随即失效。

会话在写入已校验分片后才发送 `Have`。完整落在一个文件中的分片可将缓冲区移交给写缓存，写入后由读缓存继续使用。跨文件的 v1 分片按文件分别写入。写入失败时，会话进入失败状态，不发送 `Have`。持久化快照前调用 `flush_cache`，将文件同步到存储设备。

`udp_open` 失败时，引擎发出错误码为 0 的 `EngineEvent::Error`，仍可使用 TCP 和 HTTP Tracker。libp2p 发现网络使用独立的 TCP 监听端口。
