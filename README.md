# TypeBit

[简体中文](README.zh-CN.md) · [Getting started](docs/wiki/Getting-Started.md) · [Engine API](docs/wiki/Engine-API.md) · [Transfer formats](docs/wiki/Supported-Formats.md) · [Documentation](docs/wiki/Home.md) · [License](LICENSE)

TypeBit is an embeddable Rust engine for downloading, verifying and seeding BitTorrent v1, v2 and hybrid torrents. A `typebit://` link identifies a swarm by its full info hash. Applications can discover providers through a separate libp2p network and exchange metadata and pieces with ordinary BitTorrent peers.

The application owns the event loop. `Engine<H>` coordinates peer sessions, file selection, rate limits, verification and disk caching. The [`Host`](src/platform.rs) trait supplies networking, storage, clocks and entropy. The core requires Rust 1.95 and `alloc`.

## Build

| Cargo features | Capabilities |
| --- | --- |
| `--no-default-features` | `no_std` core, link parsing, protocol state machines and inline verification |
| `simd` (default) | SHA-1 acceleration on supported CPUs with a portable fallback |
| `std` | `StdHost`, sockets, filesystem, HTTP and DNS workers, parallel verification, curl and Kubo adapters |
| `libp2p` | Includes `std` and adds TypeBit provider discovery over TCP, Noise, Yamux, Identify and Kademlia |
| `ffi` | Includes `std` and exposes the [C ABI](docs/wiki/FFI-Binding.md) with host callbacks and a [C/C++ header](include/typebit.h) |

For a checkout next to the application, use a path dependency to build the code documented here.

```toml
[dependencies]
typebit = { path = "../TypeBit", features = ["std"] }
```

The core uses NextJson for JSON, rustbinary for binary state and receipts, tzcraft for time and Courierust for HTTP types. `std` adds socket2 and RecurseX and enables the Courierust client. `StdHost::new()` uses system DNS. `StdHost::with_resolver(resolver)` uses the supplied RecurseX resolver exclusively for engine lookups such as BEP-5 routers and UDP trackers. HTTP clients and external programs resolve names independently. The libp2p and Tokio dependency trees are optional.

## Sources

| Input | Entry point | Data path |
| --- | --- | --- |
| `.torrent` bytes | `Engine::add_torrent` | BitTorrent over TCP or µTP, with HTTP(S) web seeds for pieces contained in one file |
| `typebit://`, `magnet:?` | `Engine::add_link` or `Engine::add_magnet` | BEP-9 metadata exchange, BEP-52 piece layers where needed, then verified pieces |
| `http://`, `https://`, `ftp://` | `links::parse_link` → `url_source()` → `UrlSource::download_to` | `std` and curl. Set `expected` to check size and digest. |
| `ipfs://`, `ipns://` | `transfer::Kubo` | `std`, a local Kubo daemon and its `ipfs` executable for UnixFS, IPNS, pinning and CAR export |
| `thunder://`, `qqdl://`, `flashget://` | `links::parse_link`, or `Engine::add_link` for torrent targets | The decoded URI selects the transport. Up to four wrappers are accepted. |

### TypeBit links

```text
typebit://<40 hexadecimal digits for v1>
typebit://<64 hexadecimal digits for v2>[?btih=<40 hexadecimal digits>]
```

The hash covers the bencoded `info` dictionary. Hybrid links select the v2 swarm and can retain the v1 hash for conversion to a magnet. Query values use percent-encoded UTF-8. `dn` is a display name, `tr` a tracker, `x.pe` a numeric `IP:port` or `[IPv6]:port`, and `ws` and `as` HTTP range sources. A link can contain up to 256 source hints and occupy up to 64 KiB. Web seeds require resolved metadata.

Use `Engine::typebit_uri(&hash)` to share a resolved public torrent. It exports only the hash, omitting file names, network addresses and tracker credentials. `InfoHash::to_typebit_uri()` formats a raw identity without checking privacy. `Magnet::to_typebit_uri()` preserves the supplied hints, including credentials.

TypeBit links omit the built-in tracker list. Explicit trackers and application-configured trackers still apply. BEP-5 DHT and LAN discovery are enabled by default. A bare link needs a reachable discovery path and a peer serving the content.

## Running a transfer

1. Bind the BitTorrent listener with `StdHost::listen_tcp` and set `EngineConfig::listen_port` to the returned port. Construct the engine with `Engine::new(host, config)`.
2. Add the torrent or link and retain the returned `InfoHash`. With a `.torrent`, call `recheck` for existing files and set file priorities before `start`. With an unresolved link, call `set_hold_data(&hash, true)` before `start` to fetch metadata first. On `MetadataComplete`, call `recheck` if needed, then `set_file_priorities` to release the hold.
3. Call `tick` regularly and drain `take_events`, including after an error. Use `session_status(&hash)` to identify failed tasks. After correcting a file open or write failure, call `start` again. `swarm_report` counts candidates and accepted handshakes by source. `is_complete` covers the selected pieces. Continue ticking to seed.
4. Call `flush_cache` successfully before persisting `save_state()`. Store the snapshot securely because it includes the receipt signing seed. On restart, call `load_state`, re-add each source and apply `restore_torrent` before starting it. Partial pieces are fetched again. Recheck files if their contents may have changed.

## Distributed discovery

Enable the `libp2p` feature and call `enable_libp2p(DiscoveryConfig)` inside a Tokio runtime with I/O and time enabled. Keep the runtime running while polling the engine. The [three-node transfer test](src/engine/loopback_tests.rs) exercises the following topology on loopback.

1. **Router** — Start with `engine::discovery::DiscoveryConfig::new(listen)` on a separate TCP socket. The first router can have an empty bootstrap list. After the listener binds, distribute its `peer_id()` and reachable address. Persist `identity` separately for a stable `PeerId` across restarts.
2. **Provider** — Put the router's `(PeerId, SocketAddr)` in `bootstrap`. For a wildcard listener or port mapping, set `external` to the reachable libp2p socket. The advertised BitTorrent port must also be reachable on the same IP. Call `track_libp2p(&hash)` for the active public torrent. Publication requires verified data and a nonzero BitTorrent port.
3. **Receiver** — Configure the router, add the bare link, start it and call `track_libp2p(&hash)`. The `/typebit/kad/1.0.0` network indexes the full binary info hash. A provider ID leads to a Noise-authenticated connection. The engine combines its remote IP with the BitTorrent port reported by Identify and queues a normal peer handshake.

The libp2p network is independent of BEP-5 and Kubo. Noise protects discovery traffic. BitTorrent payloads use their own transport and piece checks. Proxy mode disables libp2p. Known private torrents cannot be registered. A lookup for an unresolved link discloses its hash before the private flag is known. For private content, supply the original `.torrent` before starting discovery. `untrack_libp2p` stops local queries and publication. Remote provider records expire after ten minutes.

## Resource limits

- `cache_bytes` defaults to 256 MiB, with a 1 MiB minimum. It controls the write cache and provides a separate, shared budget for pieces being downloaded or verified across the engine. One piece larger than the budget can advance alongside regular pieces. A paused task releases incomplete data, and a piece with no new bytes for two minutes releases its reservation.
- Peer and Web Seed blocks use the same assembly buffer. A single 16 KiB block in a 64 MiB piece still occupies only 16 KiB of payload capacity. For pieces at least 1 MiB long, the engine moves to one contiguous allocation once sparse storage reaches one eighth of the piece size. Verification reuses that buffer. Local `recheck` scans with a 64 KiB read buffer and retains only the current hash state.
- Verified pieces that fit in one file can transfer their buffers to the write cache and the 1 MiB read cache. `Engine::stats()` reports `assembly_bytes`, `verification_bytes` and cache usage separately. These counters exclude allocator overhead, protocol state and other process memory.
- The engine limits queued, running and completed verification jobs to two per worker and a combined payload capacity of `cache_bytes` clamped to 1–64 MiB. It verifies overflow inline. Direct callers of `VerifyPool::submit` must handle `Result<(), VerifyJob>` and retain rejected work.
- `StdHost` starts up to four web seed workers on demand. The limit of 16 outstanding ranges includes completed responses awaiting collection. A full queue defers submission without consuming the download allowance. Disk operations and explicit synchronous host calls run on the caller's thread.

## Integration changes

- Rust callers matching `DiscoverySource` exhaustively need a `Libp2p` arm. `SwarmReport` adds `libp2p`, which defaults to zero counts when decoding older reports. Apply saved state to stopped or paused tasks.
- C callers should check `typebit_engine_resume` for failed or missing tasks. On `FFI_BUFFER_TOO_SMALL` (−5), retry `typebit_engine_take_event` with a larger buffer. The event stays queued.

The [published API reference](https://docs.rs/typebit) follows the crates.io release. To generate the reference for this checkout, run `cargo doc --locked --all-features --no-deps`.

## Verification

```sh
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked --release --features std --lib tracker_to_verified_tcp_transfer -- --ignored --nocapture
```

The release measurement uses a 32 MiB loopback transfer and checks the flushed file byte for byte. See [performance methodology](docs/performance.md) and [external test prerequisites](docs/wiki/Supported-Formats.md) for reproducible runs. External clients and public network checks are opt-in.

Licensed under the [PolyForm Perimeter License 1.0.0](LICENSE).
