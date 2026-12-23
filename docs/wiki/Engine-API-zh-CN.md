# 引擎 API

[English](Engine-API.md) · [引擎源码](../../src/engine.rs) · [宿主接口](Implementing-a-Host-zh-CN.md)

`Engine<H: Host>` 管理 BitTorrent 任务。下表中的 `hash` 表示 `&InfoHash`。可通过 `cargo doc --locked --all-features --no-deps` 生成当前版本的完整 API 文档。

## 配置

`Engine::new(host, cfg)` 接管宿主和 `EngineConfig`。默认公告端口为 6881。接收入站 TCP 连接时，先绑定监听套接字，再将实际端口写入 `listen_port`。`StdHost::listen_tcp` 会注册监听套接字供引擎轮询。自定义宿主也可通过 `on_inbound_connection(conn, addr)` 提交已接收的连接。

| 配置项 | 默认值与行为 |
|---|---|
| `dht_enabled`、`lsd_enabled`、`lsd_interval_ms` | 启用 BEP-5 和局域网发现，每分钟发送一次局域网公告 |
| `proxy`、`port_mapping` | 默认均关闭。SOCKS5 模式拒绝入站连接，禁用 UDP、端口映射和 libp2p。 |
| `global_max_connections`、`max_connections_per_ip`、`connect_timeout_ms` | 最多 512 个连接，每个 IP 最多 8 个，连接超时 30 秒 |
| `cache_bytes`、`verify_workers` | 写缓存和共享分片额度各为 256 MiB，可额外处理一个超大分片。线程数为零时，`std` 自动选择工作线程数。`no_std` 在当前线程校验。 |
| `global_download_limit_bps`、`global_upload_limit_bps` | 单位为字节每秒，零表示不限速。 |
| `session`、`node_secret` | 单任务默认配置和可选的 32 字节回执签名种子。未提供时由引擎生成。 |

## 来源与生命周期

| 方法 | 行为 |
|---|---|
| `add_torrent(data, save_dir)` / `add_torrent_obj(torrent, save_dir)` | 添加 `.torrent` 字节或已解析的 `Torrent`，成功后返回完整哈希。 |
| `add_link(uri, save_dir)` | 添加 TypeBit 链接、磁力链接或支持的封装链接。直链和 Kubo 使用[独立的传输接口](Supported-Formats.md)。 |
| `add_magnet(uri, save_dir)` | 接受未封装的 `magnet:?` 和 `typebit://` 链接。 |
| `add_torrents_batch(items)` / `add_magnets_batch(items)` | 按输入顺序逐项返回结果。 |
| `metainfo(hash)` / `install_metadata(hash, info_raw)` | 读取已解析的元数据，或校验并载入缓存的 `info` 字典。含多个分片的 v2 文件需通过 `restore_torrent` 恢复分片哈希层。 |
| `typebit_uri(hash)` | 导出仅含哈希的链接。元数据未就绪时返回 `NotFound`，私有种子返回 `NotSupported`。 |
| `recheck(hash)` | 同步扫描本地文件，返回通过校验的分片数。收到 `WouldBlock` 时，待未完成的校验结束后重试。 |
| `start(hash)` / `pause(hash)` / `resume(hash)` | 启动、暂停或恢复任务。暂停时释放连接和未完成的数据，恢复后保留已校验的分片。 |
| `tick()` / `take_events()` | 推进网络、存储和校验操作。即使 `tick` 返回错误也应读取事件。 |
| `session_status(hash)` | 返回 `FetchingMetadata`、`Downloading`、`Seeding`、`Paused`、`Stopped` 或 `Failed`。任务不存在时返回 `None`。 |
| `remove_torrent(hash)` | 停止任务，同步文件后移除。遇到存储错误时，排除故障后可重试移除。 |

`InfoHash::v1` 和 `InfoHash::v2` 分别接收 20 和 32 字节。`from_hex`、`to_hex`、`as_bytes`、`len`、`is_v1` 和 `is_v2` 保留两者的长度差异。`full()` 在 v1 哈希末尾补 12 个零字节。`InfoHash::to_typebit_uri()` 直接格式化哈希，不检查私有标记。

## 提供者发现

`libp2p` 功能提供[发现接口](../../src/engine/discovery.rs)。`enable_libp2p(config)` 需要启用 I/O 与计时器的 Tokio 运行时。通过 `libp2p()` 取得节点后，可查询 `peer_id`、`listeners`、`provider_count`、`is_tracking` 和 `is_providing`。

对需要加入发现网络的公开任务调用 `track_libp2p(hash)`。查询未解析的链接时会公开哈希。发布需要非零的 BitTorrent 端口、公开元数据和至少一个已校验分片。暂停任务后，下一轮 `tick` 会暂停该任务的网络发现。`untrack_libp2p(hash)` 取消单个任务的订阅，`disable_libp2p()` 清空全部订阅并关闭发现网络。远端记录在十分钟后过期。

## 控制与监测

| 方法 | 行为 |
|---|---|
| `set_hold_data`、`holding_data` | 等待文件选择期间暂缓请求文件数据，继续发现节点和交换元数据。 |
| `set_file_priority`、`set_file_priorities`、`file_priority`、`file_priorities` | 优先级可选 `Skip`、`Normal` 和 `High`。批量设置后解除等待状态，末尾未指定的文件默认为 `Normal`。 |
| `set_global_limits(down, up)`、`set_session_limits(hash, down, up)` | 调整下载和上传限速，单位为字节每秒。 |
| `add_tracker`、`remove_tracker`、`trackers`、`active_trackers` | 管理公开任务的 Tracker 地址，统计所有任务的活跃 Tracker 数。 |
| `progress`、`is_complete`、`downloaded`、`uploaded` | 按所选分片计算完成度，按有效载荷字节数统计传输量。 |
| `peer_snapshot`、`swarm_report`、`stats`、`torrent_count` | 查询节点速率、发现来源、失败记录、缓存用量、`assembly_bytes`、`verification_bytes` 与任务数量。 |
| `peer_id`、`dht`、`dht_external`、`lsd_stats`、`lsd_dht_promotions` | 查询 BitTorrent 节点身份、BEP-5 路由表和局域网发现统计。 |
| `port_mapping_status`、`stop_port_mapping` | 查询或请求移除 NAT 端口映射。 |
| `node_public_key`、`export_receipt` | 获取回执验证公钥，为已校验的字节范围申请签名回执。 |

## 持久化与事件

`flush_cache()` 成功后再持久化 `save_state()` 的结果。妥善保管快照中的签名种子。`load_state(&state, now)` 恢复 DHT 节点与回执签名身份。逐个重新添加原始来源，在停止或暂停状态下调用 `restore_torrent(hash, saved)`。引擎恢复已验证的分片，重新下载未完成的分片。完整流程见[快速开始](Getting-Started-zh-CN.md)。

`EngineEvent` 标记为 `#[non_exhaustive]`，匹配时须保留通配分支。网络事件包括 `PeerConnected`、`PeerBanned`、`TrackerAnnounced`、`PortMapping` 和 `DhtNodeCount`，其中 `DhtNodeCount` 报告初始路由表节点数及后续变化。传输事件包括 `MetadataComplete`、`MetadataFailed`、`PieceVerified`、`HashFailure` 和 `TorrentComplete`。

元数据哈希不匹配时，任务会轮换可用节点，重新请求首块。连续五次不匹配后，任务关闭连接并发出 `MetadataFailed`。再次调用 `start` 可重置重试次数。如果收到的数据与链接哈希一致，但无法解析为种子元数据，`start` 会返回 `Error::MetaInfo`，此时应核对来源链接。

`EngineEvent::Error` 包含错误码和说明字符串。收到错误码 2 或 3 时，可通过 `session_status` 定位失败的任务。首次调用 `start` 也可能直接返回宿主错误，进入事件循环前应检查返回值。

| `Error` 错误码 | 含义 | 处理方式 |
|---|---|---|
| 0 | UDP 套接字不可用 | 仍可使用 TCP 和 HTTP Tracker。 |
| 1 | 无法解析 DHT 引导节点 | 检查宿主解析器及引导节点的可达性。 |
| 2 | 分片写入失败 | 排除存储故障后，对失败的任务调用 `start`。 |
| 3 | 所选文件打开失败 | 检查路径和访问权限后调用 `start`，已解析的元数据仍然保留。 |
