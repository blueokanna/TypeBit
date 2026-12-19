# Implementing a Host

[简体中文](Implementing-a-Host-zh-CN.md) · [Trait definition](../../src/platform.rs) · [Native implementation](../../src/host_std.rs) · [C ABI](FFI-Binding.md)

`Engine<H>` calls `H: Host` on the thread driving the engine. A blocking operation delays every session on that engine. The Rust interface works with `no_std + alloc`. The `std` feature supplies `StdHost` for native sockets, files, HTTP and DNS. The optional libp2p swarm uses its own TCP sockets and a Tokio runtime.

## Required methods

| Service | Methods | Contract |
|---|---|---|
| Time, entropy and diagnostics | `now_ms`, `fill_random`, `log` | Use a monotonic millisecond clock for deadlines and rate limits. Fill the entire random buffer from a cryptographically secure source. |
| Tracker HTTP | `http_get` | Append the response body to the supplied buffer. Bound the response size while reading and enforce the request deadline. |
| TCP | `tcp_connect`, `tcp_connect_done`, `tcp_send`, `tcp_recv`, `tcp_close` | Start a nonblocking connection and return its handle. Report readiness separately. Return the actual byte count on partial reads and writes. |
| UDP | `udp_open`, `udp_send`, `udp_recv` | Preserve datagram boundaries. Return the source address and received length for each datagram. |
| Storage | `disk_open`, `disk_read`, `disk_write`, `disk_prealloc`, `disk_flush`, `disk_close` | Use absolute offsets within each file. Create missing files on open and preserve existing data. Report write success only after accepting the full range. |

## Connection handles

Give each open TCP connection a unique `u32` handle with the high bit clear. The engine reserves that bit for µTP. Return `Err(Error::WouldBlock)` when a connection is pending or a socket is temporarily unavailable. A TCP read of `Ok(0)` into a nonempty buffer signals end of stream. Normalize IPv4-mapped IPv6 addresses to `NetAddr::V4` before returning them.

For inbound connections, implement `tcp_accept` or register accepted handles through `Engine::on_inbound_connection`. Submit each connection once. With `StdHost`, call `listen_tcp` before creating the engine and pass its assigned port to `EngineConfig::listen_port`.

If `udp_open` fails, the engine reports `udp_open_failed` with code 0. TCP and HTTP trackers remain available. Receiving BEP-14 announcements requires a separate socket on UDP port 6771. Implement `udp_open_lsd`, `udp_join_multicast_lsd`, `udp_recv_lsd` and `udp_close_lsd` for this socket. `udp_multicast_send_lsd` controls the source port for outgoing announcements.

## HTTP requests and backpressure

`submit_tracker_get` and `submit_range_get` share the same job ID space across sessions. Their default implementations call `http_get_async` and `http_get_range_async` respectively.

| Return value | Engine action |
|---|---|
| `Ok(id)` with `id > 0` | Wait for one `(id, result)` from `http_take_done`. Keep the ID unique until the result is collected. |
| `Ok(0)` | Call `http_get` or `http_get_range` synchronously on the engine thread. |
| `Err(Error::WouldBlock)` | Defer submission. The pending Web Seed block retains its download credit. |
| Other error | Apply the source's failure and retry policy. |

Include queued, running and completed requests in the capacity limit. Each accepted job must return its body or an error, including on timeout. `StdHost` allows eight outstanding tracker jobs with a 4 MiB response limit each. Its [Web Seed workers](../../src/host_std/ranges.rs) share 16 outstanding jobs across up to four threads.

Web Seed offsets are inclusive and relative to the source file. Require exactly `end - start + 1` bytes. For HTTP 206, verify the unit and both offsets in `Content-Range`. `StdHost` accepts HTTP 200 only for a range starting at zero with the exact requested body length. The default `http_get_range` returns `Error::NotSupported`.

## DNS and storage

`poll_resolve` supplies addresses for DHT routers and UDP trackers. Return `Error::WouldBlock` during a lookup or when the resolver is at capacity. The default calls `resolve_host_all`, which falls back to `resolve_host`. DHT bootstrap also supports `resolve_host_async` paired with `take_resolved_hosts`. `StdHost::with_resolver` uses a shared RecurseX resolver exclusively for these lookups. HTTP clients resolve their own destinations.

Implement `disk_open_read` for `Engine::recheck`. Return `Error::NotFound` for missing files. `disk_set_alloc` supplies an optional allocation hint before preallocation. `disk_flush` must synchronize writes to stable storage. Call `Engine::flush_cache` successfully before saving a resume snapshot. The [integration guide](Getting-Started.md) covers startup, file selection and restoration.
