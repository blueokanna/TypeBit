# Architecture

TypeBit's `no_std + alloc` core obtains BitTorrent I/O, time and entropy through [`Host`](../../src/platform.rs). With `std`, the engine can also run verification workers. The optional libp2p discovery network has its own sockets, identity and Tokio runtime handle.

## Layering

```
┌──────────────────────────────────────────────────────────┐
│  your app (UI, Kotlin/Swift/C#/Go, embedded RTOS)         │
└───────────────────────────┬──────────────────────────────┘
                            │ tick() / take_events() / add_*()
┌───────────────────────────▼──────────────────────────────┐
│  typebit::Engine                                          │
│   ├─ TorrentSession × N   (per-torrent state machine)     │
│   ├─ Dht                  (Kademlia: table, KRPC, lookups)│
│   ├─ Discovery            (optional libp2p swarm)         │
│   ├─ DiskCache            (write-back + read-through LRU) │
│   ├─ UtpManager           (BEP-29 transport)              │
│   ├─ PortMapManager       (NAT-PMP / UPnP IGD)            │
│   ├─ LsdScheduler         (BEP-14 multicast announce)     │
│   └─ VerifyPool           (multi-core piece hashing)      │
└───────────────────────────┬──────────────────────────────┘
                            │ BitTorrent I/O
┌───────────────────────────▼──────────────────────────────┐
│  typebit::Host  ◄── application adapter or StdHost       │
│   sockets · files · clock · RNG · DNS · HTTP              │
└──────────────────────────────────────────────────────────┘
```

The engine polls multiple peers on one thread. Socket callbacks such as `tcp_recv` and `udp_recv` return `Err(Error::WouldBlock)` when idle.

## Module map

```
src/
  platform.rs   Host trait and NetAddr/ConnId/DiskId
  engine.rs     Engine: owns sessions, DHT, cache, uTP, portmap, LSD, pool
  engine/discovery.rs   [libp2p] provider registration and lookup
  session.rs    TorrentSession: one torrent's state machine (peers, pieces,
                trackers, web seeds, metadata fetch, choke passes)
  session/requests.rs   in-flight block requests and peer deadlines
  wire.rs       peer-wire codec (BEP-6/9/10/11), bounded frames
  metainfo.rs   v1/v2/hybrid torrent parsing + piece layout/verification
  dht.rs        Kademlia routing table + KRPC + lookups + peer store
  tracker.rs    HTTP + UDP (BEP-15) tracker clients
  trackerlist.rs built-in tracker list + community-list parsing
  lsd.rs        BEP-14 local peer discovery
  pex.rs        BEP-11 peer exchange
  utp.rs        BEP-29 uTP with LEDBAT
  leech.rs      peer scoring, corrupt piece attribution, reputation and bans
  ratelimit.rs  token-bucket rate limiting
  scheduler.rs  utility-driven piece scheduling
  picker.rs     stateless piece/block selection over scheduler utilities
  piece.rs      per-piece block tracker (in-flight/partial/have)
  disk_cache.rs coalesced write-back cache + read-through LRU
  verify.rs     pure verify_piece + optional worker pool
  receipt.rs    Ed25519 provable-download receipts
  socks.rs      SOCKS5 (RFC 1928/1929) client + proxied HTTP
  portmap.rs    NAT-PMP (RFC 6886) + UPnP IGD
  state.rs      session persistence codecs (binary + JSON)
  monitoring.rs swarm recoverability estimation
  links.rs      transfer URI parsing and whole-file digests
  transfer.rs   std adapters for Kubo and curl
  magnet.rs     TypeBit and magnet URI parsing and formatting
  bencode.rs    dependency-free bencode codec with depth/size limits
  crypto/       SHA-1/256/512, Ed25519, ChaCha20, MD4, base58/32/64, CSPRNG
  host_std.rs   [std] OS-backed Host implementation
  host_std/ranges.rs   [std] bounded HTTP range workers for web seeds
  ffi.rs        [ffi] extern "C" bridge
```

## The tick pipeline

The application drives `Engine::tick()` and consumes events with `take_events()`.

1. Poll the optional libp2p swarm, accept inbound TCP connections and release stale connections.
2. Update port mappings and rate budgets. Process UDP datagrams, µTP connections, TCP peers, SOCKS5 handshakes and BEP-5 maintenance.
3. Route completed HTTP jobs to their sessions. Rotate the starting session, process peer candidates and issue metadata, block and web seed requests. Flush outgoing peer messages.
4. Collect verification results for the current run of each task. Submit newly assembled pieces to the bounded worker pool. Verify inline on `no_std` builds or when the pool rejects a job.
5. Periodically flush the disk cache and announce eligible torrents on the LAN. Report the initial DHT node count and subsequent changes.

`StdHost` runs tracker requests, web seed ranges and DNS queries on background workers. Synchronous host callbacks, disk operations and inline verification can extend a tick. See [resource limits](../../README.md#resource-limits) for the queue and memory budgets.

## Piece lifecycle

`Picker` uses file priorities, availability, scheduler scores and the peer bitfield. Global and per-session token buckets limit requests and outgoing traffic. The web seed scheduler reserves download credit once a request is accepted.

Each outstanding block has one request record. During endgame, duplicates share the block coordinates and length and keep individual issue times. Delivery or a priority change resolves the block's requests together. A timeout, rejection or disconnect releases the corresponding peer's slot. The block becomes requestable when its last outstanding request is released.

Before requesting a peer block or a Web Seed range, the session reserves space for the piece in the engine's shared budget. It holds that reservation until the result is applied or the work is cancelled. When the budget is full, a peer can continue an admitted piece it has. The engine reserves a separate slot for one piece larger than the budget. Pausing releases partial data, and two minutes without new bytes expires a stalled reservation.

`Assembly` stores incoming blocks by index and tracks byte ranges. Duplicate data cannot replace bytes already received. Pieces at least 1 MiB long consolidate once block capacity reaches one eighth of the piece length. They pass that allocation to `verify_piece` or `VerifyPool` when complete. Each run has a separate identifier. Pausing or removing the task invalidates outstanding worker results.

The session writes a verified piece before sending `Have`. A piece contained in one file can transfer its buffer to the write cache and then to the clean read cache. A v1 piece spanning files is written in separate ranges. A write failure withholds `Have` and fails the session. Call `flush_cache` before persisting a snapshot to synchronize the files with storage.

If `udp_open` fails, the engine emits `EngineEvent::Error` with code 0. TCP and HTTP trackers remain available. Provider discovery over libp2p uses a separate TCP listener.
