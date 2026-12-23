# TypeBit

[简体中文](README.zh-CN.md) · [Getting started](docs/wiki/Getting-Started.md) · [Engine API](docs/wiki/Engine-API.md) · [Transfer formats](docs/wiki/Supported-Formats.md) · [Documentation](docs/wiki/Home.md) · [License](LICENSE)

TypeBit is a Rust library for downloading, verifying, and seeding BitTorrent v1, v2, and hybrid torrents. It accepts `typebit://` links keyed by the full info hash. Optional libp2p discovery finds providers that serve metadata and pieces over the standard BitTorrent wire protocol.

`Engine<H>` owns the transfer state. The application drives it through `tick` and supplies network and storage operations, monotonic time, and entropy through `Host`. This guide covers version 0.1.12. The minimum supported Rust version is 1.95. [Host interface](src/platform.rs)

## Build

| Cargo features | Capabilities |
| --- | --- |
| `--no-default-features` | `no_std` core, link parsing, protocol state machines and inline verification |
| `simd` (default) | SHA-1 acceleration on supported CPUs with a portable fallback |
| `std` | `StdHost`, sockets, filesystem, HTTP and DNS workers, parallel verification, curl and Kubo adapters |
| `libp2p` | Includes `std` and adds TypeBit provider discovery over TCP, Noise, Yamux, Identify and Kademlia |
| `ffi` | Includes `std` and exposes the [C ABI](docs/wiki/FFI-Binding.md) with host callbacks and a [C/C++ header](include/typebit.h) |

To build from an adjacent source checkout, add the library as a path dependency.

```toml
[dependencies]
typebit = { path = "../TypeBit", features = ["std"] }
```

NextJson and rustbinary handle persisted data. Courierust supplies HTTP types and the `std` HTTP client. The manifest specifies dependency versions. [Cargo manifest](Cargo.toml)

`StdHost` uses system DNS by default. `StdHost::with_resolver` routes BEP-5 bootstrap and UDP tracker lookups through a supplied RecurseX resolver. HTTP clients and external programs use their own resolvers. [Host configuration](docs/wiki/Implementing-a-Host.md)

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

Enable the `libp2p` feature and call `enable_libp2p(DiscoveryConfig)` inside a Tokio runtime with I/O and time enabled. Keep the runtime running while polling the engine.

1. **Router.** Use a separate TCP listener. The first router can have an empty bootstrap list. Distribute its stable `PeerId` and reachable address to the other nodes.
2. **Provider.** Set the router's `(PeerId, SocketAddr)` in `bootstrap` and call `track_libp2p(&hash)` for a public task. Provider records require verified data and a reachable BitTorrent port. For wildcard or mapped listeners, set `external` to the reachable libp2p address.
3. **Receiver.** Use the same bootstrap network, add the bare link, start the task, and subscribe with `track_libp2p(&hash)`. The engine takes the IP from the Noise-authenticated connection and the BitTorrent port from Identify.

Discovery runs on `/typebit/kad/1.0.0`. Noise protects the discovery connection. Peer traffic uses BitTorrent framing and piece verification. Proxy mode disables libp2p. Private torrents cannot register, and a lookup for an unresolved link discloses the hash before the private flag is available. Remote records expire after ten minutes. [Discovery API and lifecycle](docs/wiki/Engine-API.md#provider-discovery)

## Resource limits

- `cache_bytes` defaults to 256 MiB, with a 1 MiB minimum. It controls the write cache and provides a separate, shared budget for pieces being downloaded or verified across the engine. One piece larger than the budget can advance alongside regular pieces. A paused task releases incomplete data, and a piece with no new bytes for two minutes releases its reservation.
- Peer and Web Seed blocks use the same assembly buffer. A single 16 KiB block in a 64 MiB piece still occupies only 16 KiB of payload capacity. For pieces at least 1 MiB long, the engine moves to one contiguous allocation once sparse storage reaches one eighth of the piece size. Verification reuses that buffer. Local `recheck` scans with a 64 KiB read buffer and retains only the current hash state.
- Verified pieces that fit in one file can transfer their buffers to the write cache and the 1 MiB read cache. The peer decoder allocates on receipt, reads frames from its buffer in place, and releases large buffers after use. Each block's request record holds its wire length and a timestamp for each peer. Single-peer requests fit in the record itself.
- The engine reads at most 64 batches of up to 16 KiB per established peer per `tick`. Incoming wire frames are capped at 4 MiB. Metadata is assembled separately from BEP-9 pieces and may reach 64 MiB.
- `Engine::stats()` reports assembly and verifier buffer capacities separately from disk cache usage. Process memory also includes protocol state, metadata, sockets, and allocator overhead.
- The engine limits queued, running and completed verification jobs to two per worker and a combined payload capacity of `cache_bytes` clamped to 1–64 MiB. It verifies overflow inline. Direct callers of `VerifyPool::submit` must handle `Result<(), VerifyJob>` and retain rejected work.
- `StdHost` starts up to four web seed workers on demand. The limit of 16 outstanding ranges includes completed responses awaiting collection. A full queue defers submission without consuming the download allowance. Disk operations and explicit synchronous host calls run on the caller's thread.

## API and verification

Rust signatures, C layouts, and saved-state formats remain compatible with 0.1.11. `DhtNodeCount` reports the initial count and subsequent changes. On `FFI_BUFFER_TOO_SMALL` (−5), retry `typebit_engine_take_event` with a larger buffer. The event stays queued. [Engine API](docs/wiki/Engine-API.md) · [C ABI](docs/wiki/FFI-Binding.md)

```sh
cargo test --locked --no-default-features
cargo test --locked --all-features
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo doc --locked --all-features --no-deps
```

The performance report records loopback workloads, raw measurements, and reproduction commands. External client tests require separate executables. [Performance](docs/performance.md) · [Interoperability](docs/wiki/Supported-Formats.md#reproduction)

Licensed under the [PolyForm Perimeter License 1.0.0](LICENSE).
