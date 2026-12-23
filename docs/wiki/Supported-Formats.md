# Transfer formats / 下载格式

| Input | Transfer entry point | Runtime |
|---|---|---|
| `typebit://` + 40 or 64 hexadecimal digits | `Engine::add_link`, then `Engine::start`. `Engine::typebit_uri` exports a resolved public torrent. | Core `Host` for BitTorrent. Optional `libp2p` for provider discovery. |
| `magnet:?xt=urn:btih:…`, `magnet:?xt=urn:btmh:1220…` | `Engine::add_magnet`, then `Engine::start` | BitTorrent engine and its `Host` |
| `.torrent` | `Engine::add_torrent`, `Engine::recheck` for existing data, `Engine::start` | Same engine |
| `ipfs://CID[/path]`, `ipns://name[/path]` | `Kubo::read_file`, `Kubo::get`, `Kubo::export_car` | `std`, local Kubo daemon and matching `ipfs` CLI. Tested with 0.43.2 |
| `http://`, `https://`, `ftp://` | `UrlSource::download_to` | `std` and curl with the requested protocol enabled |
| `thunder://`, `qqdl://`, `flashget://` | `parse_link` unwraps the target. `url_source()` exposes a direct file. `Engine::add_link` accepts a wrapped magnet or TypeBit link. | Same as the decoded target |

`parse_link` returns `Error::NotSupported` for eD2k, eMule Kad and Baidu/Xunlei Netdisk shares, including these targets inside wrappers. Callers upgrading from the parser-only API should remove matches on `Ed2k`, `Kad`, `BaiduPan` and `XunleiPan`. 用户界面可直接根据此错误提示用户改用受支持的文件来源。

## TypeBit provider discovery / TypeBit 节点发现

The full v1 or v2 info hash is the content key. Encode query values as UTF-8 with percent escapes. `dn` and a hybrid v2 link's `btih` may appear once. `tr`, `x.pe`, `ws` and `as` may repeat up to a combined limit of 256. Exact peers use a numeric IP and port, with brackets around IPv6 addresses. A web seed supplies byte ranges after metadata is available. The engine omits built-in trackers for TypeBit links, including wrapped links.

`libp2p` adds a separate Kademlia network. Supply a reachable `(PeerId, SocketAddr)` bootstrap contact and call `Engine::track_libp2p` per public task. With wildcard listeners or NAT, set `DiscoveryConfig::external` to the reachable libp2p address. See the [deployment notes](../../README.md#distributed-discovery).

原生链接解析与 BitTorrent 传输适用于 `no_std`。可选的 libp2p 网络需要 Tokio 运行时、独立端口和已知引导节点。查询未解析的链接会披露哈希。已知私有种子和代理模式禁止注册。详见[分布式发现](../../README.zh-CN.md#分布式发现)。

## IPFS node setup

Use a Kubo repository controlled by the application or operator. Run `ipfs init` once for a new repository. For a DHT server, configure `ipfs config Routing.Type dht`. `ipfs config --json Datastore.HashOnRead true` enables CID checks when reading blocks back from local storage. Apply configuration before starting `ipfs daemon`. Pass the absolute path to the `ipfs` executable, the loopback RPC address (typically `127.0.0.1:5001`) and a per-operation timeout to `Kubo::new`.

`add` includes hidden children and preserves symlinks. The returned CID identifies the encoded root block. A directory links names to child CIDs. A multi-block file links its chunks through UnixFS. `verify_root_block` accepts encoded blocks using identity, SHA-256 or SHA-512. `read_file` traverses the DAG to stream the assembled file. Pin a root to retain the reachable blocks across garbage collection. Provider visibility depends on the daemon's routing configuration and reachability. `provide` queues an announcement and `find_providers` returns provider peer IDs.

TypeBit accepts base58btc CIDv0 and CIDv1 in base32, base58btc, base36 or hexadecimal. An IPNS name can be a peer ID, a libp2p-key CID or a DNSLink hostname. Use percent-encoded UTF-8 for path components, for example `a%20%23%25.bin` for `a #%.bin`. `publish_name` signs a CID with an existing Kubo key. Call `resolve` once and retain its CID when several operations need the same immutable version.

纯 Rust 的链接解析可在 `no_std` 下使用。IPFS 的块存储、DHT、Bitswap 和 IPNS 解析由本机 Kubo 提供。对外发布文件时使用 `add` 返回的 CID，接收方用 `pin` 可成为另一份独立副本。`get` 要求一个尚不存在的目标目录，成功后返回其中 `content` 的路径。私有 BitTorrent 任务与 IPFS 发布是两项独立操作。

## Direct files

Supply an absolute curl executable path. The transfer streams into the caller's `Write` implementation. Set `UrlSource::expected` to verify the expected length and digest. Commit the output after `download_to` succeeds. HTTPS uses curl's trust store or the CA bundle selected by `CURL_CA_BUNDLE`. A wrapper must decode to a supported URI. A vendor login or file-listing page requires a separate service integration.

## Windows interoperability in 0.1.12

On December 23, 2026, five local interoperability tests passed with qBittorrent 5.2.4 and Transmission 4.1.5. They covered v1, v2, hybrid torrents, magnet links and µTP. The direct transfer tests passed with curl 8.23.0, including HTTP, HTTPS, passive FTP and wrapped links. Kubo 0.43.1 passed the local DHT, UnixFS, IPNS and CAR tests, including retrieval from a second provider after the original seed stopped.

## Reproduction

- Run `cargo test --locked --all-features --lib libp2p_discovers` for a provider, a routing-only node and a receiver using a bare link. Run `cargo test --locked --features std --lib typebit_exact_peer` for direct `x.pe` discovery across pause and resume.
- Set `TYPEBIT_KUBO` to the Kubo binary and run `python tests/kubo_network.py`. A seed and reader initially connect only to a routing node on a loopback DHT. The reader verifies provider discovery, UnixFS files and directories and a signed IPNS record. After the seed stops, a fresh receiver retrieves the 2,000,003-byte file. A separate offline repository imports the 2,001,211-byte CAR and reproduces the same file. The fixture disables mDNS and public bootstrap peers.
- Run `python tests/kubo_network.py --public-read` for the public DNSLink and DHT check. On 2026-11-20 `docs.ipfs.tech` resolved to `bafybeier6ud42ptljtfaxrdlknktw54b7ohfpg5h33mosxpxjndxs7xzvm`. A fresh Kubo DHT client found a provider and retrieved `index.html`, 23,716 bytes with SHA-256 `cdcc02d62dd10bf2057dc561eda945dc8e0bd3fdbcfb8cdbde15f917fa8dc573`. The site owner can update the record.
- Set `TYPEBIT_CURL` and `TYPEBIT_OPENSSL` to the installed executables and run `python tests/direct_sources.py`. The fixtures use local HTTP, HTTPS and passive FTP. OpenSSL issues a test certificate trusted only by the test process.
- On Windows set `TYPEBIT_QBITTORRENT` to the path of `qbittorrent.exe` built with libtorrent 2.0 and `TYPEBIT_TRANSMISSION` to the path of `transmission-daemon.exe`. Run `cargo test --locked --features std --test qbittorrent -- --ignored --test-threads=1 bidirectional utp_only transmission_v1_transfers` for local client interoperability. The suite covers v1, v2, hybrid and µTP with qBittorrent, and v1 with Transmission.
