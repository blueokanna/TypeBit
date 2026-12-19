# Getting Started

This guide covers loading a torrent or link, selecting files, verifying data and restoring a transfer after restart. The snippets assume an application function returning `Result<(), Box<dyn std::error::Error>>`. The application supplies `torrent_bytes`, `piece_data`, `uri` and `save_dir`.

## 1. Add the dependency

```toml
[dependencies]
typebit = { path = "../TypeBit", features = ["std"] }
```

| Feature | Use it when |
|---|---|
| `simd` (default) | SHA-1 acceleration on supported CPUs. The core uses `no_std` and an application-supplied `Host`. |
| `std` | Sockets, storage, HTTP, DNS and verification workers through `StdHost` and `Engine` |
| `libp2p` | [Distributed provider discovery](../../README.md#distributed-discovery) in a Tokio runtime |
| `ffi` | exposing the engine to Kotlin / Swift / C# / Go |

## 2. Parse links and torrent files

`parse_link` works in every feature configuration. `Engine::add_link` accepts `typebit://` and `magnet:?` links, including supported wrappers. A TypeBit link omits the built-in trackers.

```rust
use typebit::links::parse_link;

let link = parse_link(uri)?;
match link {
    typebit::links::DownloadLink::BitTorrent(m) => {
        println!("torrent: {}", m.name.as_deref().unwrap_or("<unnamed>"));
        println!("{} trackers, {} peers", m.trackers.len(), m.peers.len());
    }
    _ => println!("Use the appropriate direct transfer or Kubo adapter"),
}
```

`Torrent::from_bytes` parses a `.torrent` independently of the engine. `piece_data` must hold the entire first piece.

```rust
use typebit::metainfo::Torrent;

let t = Torrent::from_bytes(&torrent_bytes)?;
println!(
    "{}: {} pieces of {} KiB, {} bytes total, kind={:?}",
    t.name,
    t.piece_count(),
    t.piece_length / 1024,
    t.total_size,
    t.kind, // TorrentKind::V1 | V2 | Hybrid
);
// Verify a piece you already have:
t.verify_piece(0, &piece_data)?; // Ok(()) or Err(Error::HashMismatch)
```

## 3. Run an engine with the std host

`listen_tcp` returns the actual bound port. Pass that port to the engine so peers can connect. This loop stops when all selected pieces verify. Continue polling to seed.

```rust,no_run
use typebit::host_std::StdHost;
use typebit::{Engine, EngineConfig, EngineEvent};

fn open_engine() -> std::io::Result<Engine<StdHost>> {
    let mut host = StdHost::new();
    let listen_port = host.listen_tcp(([0, 0, 0, 0], 0).into())?.port();
    Ok(Engine::new(host, EngineConfig { listen_port, ..Default::default() }))
}

let mut engine = open_engine()?;
// For a TypeBit link or magnet, use engine.add_link(uri, save_dir).
let hash = engine.add_torrent(&torrent_bytes, save_dir)?;
engine.recheck(&hash)?;
engine.start(&hash)?;

// A short polling interval keeps requests moving on fast connections.
while !engine.is_complete(&hash) {
    let result = engine.tick();
    for ev in engine.take_events() {
        match ev {
            EngineEvent::PieceVerified { piece, .. } => println!("piece {piece} verified"),
            EngineEvent::TorrentComplete { .. } => println!("download complete!"),
            EngineEvent::MetadataComplete { .. } => println!("magnet metadata arrived"),
            EngineEvent::MetadataFailed { .. } => return Err(typebit::Error::MetaInfo.into()),
            EngineEvent::PeerConnected { addr, .. } => println!("peer {addr} connected"),
            EngineEvent::HashFailure { piece, .. } => println!("piece {piece} failed hash"),
            EngineEvent::PeerBanned { addr, reason, .. } => {
                println!("peer {addr} banned: {reason:?}")
            }
            EngineEvent::DhtNodeCount(n) => println!("DHT nodes: {n}"),
            EngineEvent::Error { code, detail } => {
                eprintln!("{detail} (code {code})")
            }
            _ => {}
        }
    }
    result?;
    std::thread::sleep(std::time::Duration::from_millis(5));
}
engine.flush_cache()?;
```

For a link, use `add_link` and wait for `MetadataComplete` before calling `recheck`. Only scan existing files. For a fresh destination, omit `recheck`. In proxy mode, skip the listener. The engine rejects inbound connections and disables DHT, UDP trackers, port mapping and libp2p discovery.

## 4. Selective download & rate limits

For `.torrent` input, set priorities before `start`. For a link, call `engine.set_hold_data(&hash, true)?` before `start` and apply the selection on `MetadataComplete`. `set_file_priorities` releases the hold and defaults any trailing files to `Normal`.

```rust
use typebit::session::FilePriority;

// Two files in metadata order.
engine.set_file_priorities(&hash, &[
    FilePriority::Skip,   // file 0: don't download
    FilePriority::High,   // file 1: download first
])?;

// Rate limits (bytes/s; 0 = unlimited):
engine.set_global_limits(2 * 1024 * 1024, 512 * 1024);   // global
engine.set_session_limits(&hash, 1 * 1024 * 1024, 256 * 1024)?; // per-task
```

## 5. Observe and persist

```rust
println!("progress: {:.1}%", engine.progress(&hash) * 100.0);
println!("downloaded: {} bytes", engine.downloaded(&hash));
println!("uploaded: {} bytes", engine.uploaded(&hash));
println!("complete: {}", engine.is_complete(&hash));

let stats = engine.stats();
println!("connected peers: {}", stats.connected_peers);
println!("cache dirty entries: {}", stats.cache_dirty_entries);

// Peer snapshot for a peer list UI:
for p in engine.peer_snapshot(&hash) {
    println!("{} phase={:?} seed={} down={}B/s", p.addr, p.phase, p.is_seed, p.down_rate);
}

// Store the bytes securely. They contain the receipt signing seed.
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

This snapshot contains one task. For multiple tasks, match each saved hash to its original source. `load_state` restores the DHT contacts and receipt identity. Re-add each source and call `restore_torrent` before starting it. If files may have changed, run `recheck` after restoring the task.

## 6. Manage trackers for a public torrent

```rust
engine.add_tracker(&hash, "udp://tracker.opentrackr.org:1337/announce")?;
engine.remove_tracker(&hash, "udp://tracker.opentrackr.org:1337/announce")?;
for url in engine.trackers(&hash).unwrap_or_default() {
    println!("active tracker: {url}");
}
```

## 7. The full example programs

```sh
cargo run --example parse_links -- 'ipns://docs.ipfs.tech/'
cargo run --example minimal_host             # in-memory Host driving a real engine
cargo run --example ffi_demo --features ffi  # C ABI with in-memory callbacks
```

`minimal_host.rs` uses an in-memory test host. See [Implementing a Host](Implementing-a-Host.md) for socket, storage and HTTP requirements.
