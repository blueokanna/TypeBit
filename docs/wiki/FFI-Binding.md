# C ABI

[简体中文](FFI-Binding-zh-CN.md) · [C and C++ header](../../include/typebit.h) · [Rust implementation](../../src/ffi.rs)

Build a dynamic library from this checkout and include `typebit.h` in the host project.

```sh
cargo rustc --locked --release --features ffi --lib --crate-type cdylib
```

The default output directory is `target/release`. Windows produces `typebit.dll` and an import library, Linux produces `libtypebit.so`, and macOS produces `libtypebit.dylib`.

## Host callbacks

`typebit_engine_new` copies the `HostCbs` table. It returns `NULL` for a null table or a missing required callback. All 18 callbacks preceding `resolve_host` are required. Keep `ctx` and the callback code valid until `typebit_engine_free`. Serialize access to each engine and avoid re-entering it from a callback.

- `now_ms` returns monotonic milliseconds. `fill_random` must fill the entire output buffer from a secure random source.
- Socket callbacks use four IPv4 octets and host-order ports. `tcp_connect` returns `FFI_OK` with a connection ID when a connection starts. `tcp_connect_done`, `tcp_send`, `tcp_recv` and `udp_recv` can return `FFI_WOULD_BLOCK` while waiting for readiness.
- `resolve_host` is optional and resolves DHT routers and UDP trackers. `http_get` handles its own DNS and runs synchronously with up to 4 MiB of output space.
- `disk_open` returns a nonnegative handle or a negative error. `disk_write` must write the entire range before reporting success. Byte counts from all callbacks must fit the supplied buffers. Initialize every byte reported as written.

The header defines `FFI_OK` (0), `FFI_ERR` (−1), `FFI_WOULD_BLOCK` (−2), `FFI_NOT_FOUND` (−3), `FFI_INVALID` (−4) and `FFI_BUFFER_TOO_SMALL` (−5).

## Engine lifecycle

1. Create an engine with `typebit_engine_new`. Supply the listen port, cache budget in bytes and a DHT flag of 0 or 1.
2. Use `typebit_engine_add_torrent` for `.torrent` bytes or `typebit_engine_add_magnet` for `magnet:?` and `typebit://` links. Strings are NUL-terminated UTF-8. Supply 32 writable bytes for `out_hash` and a writable `size_t *out_hash_len`, or pass `NULL` for both. Keep the returned length of 20 or 32 for subsequent calls.
3. Call `typebit_engine_start`, then call `typebit_engine_tick` regularly. Drain `typebit_engine_take_event` after each tick. A positive result is the encoded length, 0 means the queue is empty, and `FFI_BUFFER_TOO_SMALL` leaves the event queued for a larger buffer.
4. `typebit_engine_progress` returns the selected fraction in `*out`. Use `typebit_engine_pause` and `typebit_engine_resume` to suspend and restart a transfer. `typebit_engine_remove` stops the task and synchronizes its files. Handle write errors before freeing the engine with `typebit_engine_free`.

`typebit_engine_resume` returns `FFI_NOT_FOUND` for an unknown hash and `FFI_ERR` for a failed session. Drain events even when `typebit_engine_tick` or `typebit_engine_resume` fails. Error code 2 identifies a failed piece write and 3 a failed file open. Correct the storage problem and call `typebit_engine_start` again.

## Event format

The first byte identifies the event. Integers use big-endian order. Each hash occupies 32 bytes, with 12 trailing zero bytes for v1.

| Byte | Event | Remaining fields |
|---|---|---|
| 1 | `PeerConnected` | Hash, IPv4, port (2 bytes) |
| 2 | `PieceVerified` | Hash, piece index (4 bytes) |
| 3 | `HashFailure` | Hash, piece index (4 bytes) |
| 4 | `TorrentComplete` | Hash |
| 5 | `MetadataComplete` | Hash |
| 6 | `MetadataFailed` | Hash |
| 7 | `TrackerAnnounced` | Hash, peer count (4 bytes) |
| 8 | `DhtNodeCount` | Initial node count and subsequent changes (4 bytes) |
| 9 | `PeerBanned` | Hash, IPv4, port (2 bytes), reason (1 byte) |
| 10 | `PortMapping` | Phase (1 byte), external port (2 bytes, 0 if unknown) |
| 11 | `Error` | Code (1 byte), NUL-terminated detail |

`cargo run --locked --example ffi_demo --features ffi` exercises the ABI with an in-memory host. The [interoperability tests](Supported-Formats.md#reproduction) use live clients.
