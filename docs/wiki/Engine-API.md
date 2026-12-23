# Engine API

[简体中文](Engine-API-zh-CN.md) · [Engine source](../../src/engine.rs) · [Host interface](Implementing-a-Host.md)

`Engine<H: Host>` manages BitTorrent sessions. In the tables below, `hash` is a borrowed `InfoHash`. Use `cargo doc --locked --all-features --no-deps` to generate the full API reference for this checkout.

## Configuration

`Engine::new(host, cfg)` takes ownership of the host and `EngineConfig`. The default advertised port is 6881. For inbound TCP, bind a listener before construction and pass the assigned port in `listen_port`. `StdHost::listen_tcp` registers the listener for polling. A custom host can submit accepted connections via `on_inbound_connection(conn, addr)`.

| Settings | Defaults and behavior |
|---|---|
| `dht_enabled`, `lsd_enabled`, `lsd_interval_ms` | BEP-5 and LAN discovery enabled, one LAN announcement per minute |
| `proxy`, `port_mapping` | Both off. SOCKS5 mode rejects inbound peers and disables UDP, port mapping and libp2p. |
| `global_max_connections`, `max_connections_per_ip`, `connect_timeout_ms` | 512 connections, 8 per IP, 30 seconds to connect |
| `cache_bytes`, `verify_workers` | 256 MiB each for write caching and shared piece reservations. One oversized piece can advance separately. Zero workers selects automatic sizing under `std`. The core verifies inline under `no_std`. |
| `global_download_limit_bps`, `global_upload_limit_bps` | Bytes per second. Zero means unlimited. |
| `session`, `node_secret` | Per-task defaults and an optional 32-byte receipt signing seed. The engine generates a seed when omitted. |

## Sources and lifecycle

| Method | Behavior |
|---|---|
| `add_torrent(data, save_dir)` / `add_torrent_obj(torrent, save_dir)` | Add `.torrent` bytes or a parsed `Torrent`. Successful additions return the full hash. |
| `add_link(uri, save_dir)` | Add a TypeBit link, magnet or a supported wrapper around either. Direct files and Kubo use [separate adapters](Supported-Formats.md). |
| `add_magnet(uri, save_dir)` | Accept an unwrapped `magnet:?` or `typebit://` link. |
| `add_torrents_batch(items)` / `add_magnets_batch(items)` | Return one result per input, in order. |
| `metainfo(hash)` / `install_metadata(hash, info_raw)` | Read parsed metadata or validate and install a cached `info` dictionary. Multi-piece v2 files need the piece layers from `restore_torrent`. |
| `typebit_uri(hash)` | Export a hash-only link. Returns `NotFound` until metadata is available and `NotSupported` for a private torrent. |
| `recheck(hash)` | Scan existing files synchronously and return the matching piece count. Retry after pending verification on `WouldBlock`. |
| `start(hash)` / `pause(hash)` / `resume(hash)` | Start a session, release connections and incomplete data on pause, or resume a paused session. Verified pieces stay available after resuming. |
| `tick()` / `take_events()` | Advance network, storage and verification work. Drain the events even when `tick` returns an error. |
| `session_status(hash)` | Return `FetchingMetadata`, `Downloading`, `Seeding`, `Paused`, `Stopped` or `Failed`. An unknown hash returns `None`. |
| `remove_torrent(hash)` | Stop, sync and remove the task. On a storage error, correct the cause and retry removal. |

`InfoHash::v1` and `InfoHash::v2` accept 20 and 32 bytes respectively. `from_hex`, `to_hex`, `as_bytes`, `len`, `is_v1` and `is_v2` preserve that distinction. `full()` pads v1 with twelve trailing zeros. `InfoHash::to_typebit_uri()` formats a raw hash without checking the private flag.

## Provider discovery

The `libp2p` feature exposes the [discovery API](../../src/engine/discovery.rs). `enable_libp2p(config)` requires a Tokio runtime with I/O and timers. `libp2p()` returns the active node for inspecting `peer_id`, `listeners`, `provider_count`, `is_tracking` and `is_providing`.

Call `track_libp2p(hash)` per public task. An unresolved lookup discloses its hash. Publication requires a nonzero BitTorrent port, public metadata and at least one verified piece. The next tick suspends discovery for a paused task. `untrack_libp2p(hash)` removes its subscription. `disable_libp2p()` drops all subscriptions and closes the swarm. Remote records expire after ten minutes.

## Controls and monitoring

| Methods | Behavior |
|---|---|
| `set_hold_data`, `holding_data` | Delay payload requests while allowing discovery and metadata exchange. |
| `set_file_priority`, `set_file_priorities`, `file_priority`, `file_priorities` | Use `Skip`, `Normal` or `High`. Batch updates release the hold. Unspecified trailing files default to `Normal`. |
| `set_global_limits(down, up)`, `set_session_limits(hash, down, up)` | Change rate limits in bytes per second. |
| `add_tracker`, `remove_tracker`, `trackers`, `active_trackers` | Manage public tracker URLs and count active entries across tasks. |
| `progress`, `is_complete`, `downloaded`, `uploaded` | Completion uses selected pieces. Transfer counters measure payload bytes. |
| `peer_snapshot`, `swarm_report`, `stats`, `torrent_count` | Inspect peer rates, discovery sources, failures, cache usage, `assembly_bytes`, `verification_bytes` and session count. |
| `peer_id`, `dht`, `dht_external`, `lsd_stats`, `lsd_dht_promotions` | Inspect the BitTorrent identity, BEP-5 routing and LAN discovery. |
| `port_mapping_status`, `stop_port_mapping` | Inspect or request removal of a NAT mapping. |
| `node_public_key`, `export_receipt` | Obtain the receipt verification key and request a signed receipt for a verified byte range. |

## Persistence and events

Call `flush_cache()` successfully before storing `save_state()`. Protect the signing seed in the snapshot. `load_state(&state, now)` restores DHT contacts and the receipt identity. Re-add each source and call `restore_torrent(hash, saved)` while stopped or paused. The engine restores verified pieces and fetches incomplete pieces again. See [Getting started](Getting-Started.md) for the full sequence.

`EngineEvent` is non-exhaustive. Include a wildcard arm when matching it. Network events include `PeerConnected`, `PeerBanned`, `TrackerAnnounced`, `PortMapping` and `DhtNodeCount`. `DhtNodeCount` reports the initial routing table size and subsequent changes. Transfer events include `MetadataComplete`, `MetadataFailed`, `PieceVerified`, `HashFailure` and `TorrentComplete`.

After a metadata hash mismatch, the session requests the first block again and rotates among available peers. Five consecutive mismatches close the connections and produce `MetadataFailed`. Calling `start` resets the retry count. If the bytes match the link hash but cannot be parsed as torrent metadata, `start` returns `Error::MetaInfo`. Check the source link in that case.

`EngineEvent::Error` carries a code and detail string. For codes 2 and 3, use `session_status` to identify the failed task. An initial `start` can also return a host error directly. Check its result before entering the event loop.

| `Error` code | Meaning | Recovery |
|---|---|---|
| 0 | UDP socket unavailable | TCP and HTTP trackers remain available. |
| 1 | No DHT router resolved | Check the host resolver and router reachability. |
| 2 | Piece write failed | Correct the storage problem and call `start` for the failed task. |
| 3 | Selected file could not be opened | Check the path and access rights, then call `start`. Resolved metadata is retained. |
