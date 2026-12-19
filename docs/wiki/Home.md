# TypeBit documentation

[简体中文](Home-zh-CN.md) · [README](../../README.md) · [PolyForm Perimeter License 1.0.0](../../LICENSE)

Applications drive `Engine<H>` by calling `tick` and draining `take_events`. `Host` supplies BitTorrent I/O, storage, time and entropy. Desktop and server applications can use `StdHost`. Embedded targets can implement `Host` with `no_std + alloc`.

| Guide | Topics |
|---|---|
| [Getting started](Getting-Started.md) | Bind a listener, load a source, select files and resume a transfer |
| [Transfer formats](Supported-Formats.md) | TypeBit links, magnets, `.torrent`, direct downloads, Kubo and interoperability tests |
| [Engine API](Engine-API.md) | Session control, provider discovery, storage errors, statistics and events |
| [Architecture](Architecture.md) | Event loop, scheduling, verification and caching |
| [Implementing a host](Implementing-a-Host.md) | Network, DNS, HTTP and file I/O contracts |
| [C ABI](FFI-Binding.md) | Header, callback ownership, return values and binary event format |
| [Performance](../performance.md) | Measured results, raw samples and reproduction commands |
| [Publishing](Publishing.md) | Package verification, documentation and release procedure |

For provider discovery over libp2p, see [distributed discovery](../../README.md#distributed-discovery). The application supplies the bootstrap peers and a running Tokio runtime. A `typebit://` link can also use ordinary BitTorrent discovery or an explicit peer.
