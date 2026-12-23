# Performance

## TypeBit 0.1.12

The baseline is `b98cdeb` with the 0.1.12 manifest, lockfile and identical fixtures. The comparison alternates build order in each pair. The harness records process peak working set, verified throughput where available, and the time of the longest receiver tick. Each transfer fixture checks the flushed destination against the source byte for byte.

`coalesced_have_frames` decodes 262,144 `Have` frames fed in 16 KiB batches. Its timed interval covers parsing and frame checks. The other two fixtures exercise the standard 32 MiB tracker transfer and the four concurrent 16 MiB pieces described below.

### Build with reduced compiler memory

On December 23, 2026, both builds used Windows x86-64, an Intel Core i7-11850H and Rust 1.100.1. Windows ran out of commit memory when compiling with the default release profile. The first comparison used `opt-level=1`, LTO off and eight codegen units for both builds. Each fixture ran in 12 alternating pairs. The candidate predates the final adjustment to enforce the peer ban threshold after a runtime configuration change. All measured transfers finished in under 1.2 s, below the request timeout. [Raw samples](loopback-0.1.12.csv)

| Workload and metric | `b98cdeb` | 0.1.12 |
|---|---:|---:|
| Control frames, decode time, ms | 50.45 (41.40–56.75) | 5.29 (4.60–8.13) |
| Tracker, completion, ms | 550.12 (538.88–564.80) | 540.16 (531.53–661.72) |
| Tracker, verified payload after first piece, MiB/s | 135.26 (129.89–140.57) | 139.03 (91.33–144.98) |
| Tracker, peak working set, MiB | 75.54 (75.47–75.71) | 75.56 (75.43–75.78) |
| Tracker, longest receiver tick per run, ms | 12.56 (0.93–25.27) | 13.20 (0.92–25.53) |
| Concurrent, completion, ms | 1150.36 (1115.22–1180.84) | 1155.57 (1122.72–1187.69) |
| Concurrent, peak working set, MiB | 27.95 (27.87–28.04) | 27.95 (27.91–28.02) |
| Concurrent, longest receiver tick per run, ms | 20.34 (17.34–30.03) | 20.42 (15.90–44.52) |

Values are medians with the observed minimum and maximum. Frame decoding took less time in all 12 pairs. The shortest decoder processes can exit between Windows working-set samples, so the decoder comparison uses elapsed time only. The tracker transfer finished sooner in 9 of 12 pairs, and its slowest run was 96.93 ms longer than the slowest baseline run. The concurrent workload finished sooner in 6 pairs. Both concurrent builds sampled 16.00 MiB of receiver assembly and verifier capacity in every run. The transfer comparisons use local TCP between two TypeBit engines.

```powershell
git worktree add --detach ../TypeBit-b98cdeb b98cdeb
git diff b98cdeb -- Cargo.toml Cargo.lock src/engine/loopback_tests.rs | git -C ../TypeBit-b98cdeb apply -
$env:CARGO_BUILD_JOBS = '1'
$env:CARGO_PROFILE_RELEASE_OPT_LEVEL = '1'
$env:CARGO_PROFILE_RELEASE_LTO = 'off'
$env:CARGO_PROFILE_RELEASE_CODEGEN_UNITS = '8'
foreach ($fixture in 'coalesced_have_frames', 'tracker_to_verified_tcp_transfer', 'concurrent_large_pieces') {
    python tests/loopback_comparison.py ../TypeBit-b98cdeb --case $fixture --pairs 12
}
```

## Shared piece memory, 2026-12-23

The baseline was `3d449c0`. Both checkouts used Rust 1.100.1, the release profile, default `simd` and `std` on Windows x86-64 with an Intel Core i7-11850H. The same [loopback fixtures](../src/engine/loopback_tests.rs) ran in alternating order.

- `concurrent_large_pieces` starts four transfers into one receiver, each with a 16 MiB piece. It sets `cache_bytes` to 4 MiB and uses a 64-block request pipeline per connection. The listener supplies each transfer over TCP. Timing begins after setup and stops when all four pieces verify. The test then synchronizes the files and compares every byte.
- `tracker_to_verified_tcp_transfer` transfers 32 MiB in 256 KiB pieces through the ordinary tracker and TCP path. Its setup and timing are described in the December 19 measurements below.

The process peak working set includes both engines, allocator overhead, fixture setup and final file reads. The receiver also samples its assembly and verifier payload capacities after each tick in the concurrent test. This sample can miss temporary allocations inside a tick. The largest tick is recorded separately.

Each fixture ran in two batches of six pairs. All 48 runs passed the final byte comparison. Values are medians with the observed minimum and maximum in parentheses. [Raw samples in execution order](loopback-2026-12-23.csv)

| Fixture and metric | `3d449c0` | Updated engine |
|---|---:|---:|
| Concurrent, peak working set, MiB | 32.21 (30.47–33.88) | 27.78 (27.72–27.85) |
| Concurrent, sampled receiver payload capacity, MiB | 15.90 (15.75–16.98) | 16.00 (16.00–16.00) |
| Concurrent, completion, ms | 1159.10 (1136.81–1472.73) | 1155.29 (1125.64–1662.62) |
| Concurrent, longest receiver tick per run, ms | 31.42 (26.00–73.26) | 27.22 (19.69–97.54) |
| Tracker, peak working set, MiB | 75.49 (75.30–75.59) | 75.50 (75.38–75.59) |
| Tracker, completion, ms | 576.82 (547.15–727.76) | 568.39 (542.29–720.66) |
| Tracker, verified payload after first piece, MiB/s | 120.61 (79.11–134.58) | 125.39 (86.72–135.96) |
| Tracker, longest receiver tick per run, ms | 2.05 (0.95–11.66) | 1.27 (0.98–22.97) |

The concurrent fixture's process peak fell by 13.75% at the median and in all 12 pairs. Both builds sampled about 16 MiB in the receiver, and the baseline never sampled four full pieces at once. The shared-budget regression separately verifies that a second task cannot reserve bytes already admitted to the first. The concurrent fixture's completion medians varied from 1155.34 → 1292.51 ms in the first batch to 1196.19 → 1147.00 ms in the second. The updated build finished sooner in six pairs in each fixture across both batches. The slowest observed receiver tick increased in both fixtures. These measurements cover local TCP with libp2p disabled.

Run each comparison command twice to reproduce the two batches.

```sh
git worktree add --detach ../TypeBit-3d449c0 3d449c0
git diff 3d449c0 -- src/engine/loopback_tests.rs | git -C ../TypeBit-3d449c0 apply -
python tests/loopback_comparison.py ../TypeBit-3d449c0 --case concurrent_large_pieces --pairs 6
python tests/loopback_comparison.py ../TypeBit-3d449c0 --pairs 6
```

## Paired loopback measurements, 2026-12-19

The baseline was commit `e231d5e`. The working tree included sparse peer assembly, bounded verification and buffer reuse in the disk cache. Both checkouts used their own lockfiles, Rust 1.100.1, the release profile, default `simd` and `std` on Windows x86-64 with an Intel Core i7-11850H. The [transfer fixture](../src/engine/loopback_tests.rs) was identical in both checkouts. It started from a `.torrent` file with libp2p disabled, so the timings exclude metadata exchange and libp2p discovery.

Each run transferred 32 MiB in 128 pieces over IPv4 loopback, with one verification worker per engine. One HTTP tracker waited 750 ms before failing. The other reported the same TCP peer twice. The seed's UDP port stayed silent. The test required one admitted candidate, one successful handshake and one seeder. All 84 runs passed the byte-for-byte file comparison after flushing the cache.

The [comparison script](../tests/loopback_comparison.py) alternates the order of the binaries after each pair. The [raw measurements](loopback-2026-12-19.csv) preserve execution order within each batch. Values are medians with the observed minimum and maximum in parentheses.

### Final build, batch 4

The build with the metadata retry changes finished sooner in 9 of 12 pairs. Median completion time fell by 2.41% and the median verified payload rate rose by 9.56%. The median peak working set increased by 0.25 MiB. The slowest receiver tick took 23.35 ms, up from 22.30 ms. These results describe the local TCP workload only.

| Measurement | `e231d5e` | Final build |
|---|---:|---:|
| First candidate, ms | 3.91 (3.51–19.98) | 3.82 (3.23–26.35) |
| First handshake, ms | 270.48 (256.41–287.73) | 262.51 (257.05–292.29) |
| First verified piece, ms | 312.40 (309.44–333.32) | 314.14 (310.37–329.38) |
| All pieces verified, ms | 565.78 (542.59–607.58) | 552.12 (524.86–611.27) |
| Verified payload after first piece, MiB/s | 125.75 (107.39–135.10) | 137.77 (105.70–148.02) |
| Longest receiver tick per run, ms | 12.74 (1.96–22.30) | 7.28 (0.99–23.35) |
| Process peak working set, MiB | 75.20 (75.16–75.45) | 75.45 (75.22–75.51) |

### Earlier builds

The source changed between batches 2 and 3 and again before batch 4. The baseline timings also varied. Each row compares the medians of runs in the same batch, with the baseline first. The last column counts pairs in which the working tree finished sooner.

| Batch | Working tree | Completion, ms | Verified payload, MiB/s | Peak working set, MiB | Faster pairs |
|---|---|---:|---:|---:|---:|
| 1 | Buffer reuse | 679.11 → 604.46 | 87.40 → 108.02 | 75.21 → 75.39 | 5/6 |
| 2 | Buffer reuse | 584.42 → 574.57 | 116.30 → 124.51 | 75.23 → 75.45 | 7/12 |
| 3 | Storage error handling | 546.17 → 534.43 | 134.40 → 141.94 | 75.19 → 75.36 | 10/12 |

### Measurement and reproduction

Timing begins immediately before `start` and ends when the receiver observes completion. The rate excludes the bytes already verified at the first successful observation. Final cache synchronization and file comparison occur outside the timed interval. Windows `PeakWorkingSetSize` was sampled at approximately 10 ms intervals over the life of the test process, including the seed, receiver, trackers, reference payload and final file read.

The [sparse assembly test](../src/piece.rs) measures a different quantity. Receiving one aligned 16 KiB block at the end of a 64 MiB piece retains 16 KiB of payload capacity. The baseline allocated the full 64 MiB at the first block. This comparison excludes bookkeeping and allocator overhead. Completing a piece can temporarily require both a contiguous buffer and the remaining blocks.

```sh
git worktree add --detach ../TypeBit-e231d5e e231d5e
python tests/loopback_comparison.py ../TypeBit-e231d5e --pairs 12
cargo test --locked --no-default-features --lib sparse_tail_only_owns_one_wire_block
cargo test --locked --features std --lib verified_page_survives_write_failure_and_is_reused_for_seeding
```

## Historical measurements

The following sections describe earlier builds and network conditions. The client comparisons and public swarm observations were recorded separately from the December measurements.

```bash
cargo bench --features std      # prints backend + MiB/s for every scale
cargo test  --features std      # includes the SHA-NI vs scalar differential test
```

## Time from tracker discovery to verified data, 2026-11-20

Measured on Windows, Intel Core i7-11850H, Rust 1.99.1, release build, on 2026-11-20. The public-torrent fixture uses 32 MiB of deterministic content split into 128 pieces, one verification worker and IPv4 loopback. One tracker takes 750 ms to fail. The other advertises the same reachable TCP seed twice and reports `complete=100`. The seed's UDP port stays silent. The report must contain one tracker candidate, one accepted handshake and one seeder. Each run flushes the cache and compares the complete file byte for byte.

| Time since task start | Earlier build, three runs | November build, three runs |
|---|---:|---:|
| First candidate | 753–778 ms | 3.11–4.13 ms |
| First accepted peer handshake | 1,520–1,549 ms | 255.59–258.60 ms |
| First verified piece | 1,585–1,612 ms | 315.05–318.43 ms |
| All pieces verified | 2,025–2,057 ms | 576.67–622.27 ms |
| Verified payload rate after first piece | 69.00–71.46 MiB/s | 102.00–120.04 MiB/s |

The rate divides the remaining bytes by the time between the first observed verified pieces and completion. The November rates were 115.85, 120.04 and 102.00 MiB/s. Cache flush and final comparison follow the timed interval. The earlier measurements used a locally saved build of the same fixture.

```powershell
1..3 | ForEach-Object { cargo test --release --locked --features std --lib tracker_to_verified_tcp_transfer -- --ignored --nocapture }
```

## Windows client comparison

A local tracker returned two TypeBit TCP seed ports on the same private IPv4 address assigned to the test machine. Both seeds had the complete, rechecked file. Each downloader started with empty storage and used the same private v1 `.torrent` layout, 32 MiB in 1,024 pieces. DHT, PEX discovery and LSD were disabled for the swarm. The external clients used TCP and TypeBit used its default uTP-first dial with TCP fallback. The order rotated over three rounds.

| Downloader | Seed endpoints that accepted a handshake, out of 2 | First handshake | First announce to completed announce | Payload divided by announce interval |
|---|---:|---:|---:|---:|
| TypeBit 0.1.10 working tree | 2 each run | 255–257 ms | 0.502–0.529 s | 60.46–63.79 MiB/s |
| qBittorrent 5.1.4 / libtorrent 2.0.11 | 1 each run | 4.056–4.069 s | 4.330–4.362 s | 7.34–7.39 MiB/s |
| Transmission 4.0.6 (38c164933e) | 1 each run | 847–864 ms | 76.458–76.561 s | 0.42 MiB/s |

The tracker timestamped the first announce and `event=completed`. The seeds timestamped peer handshakes. All nine destination files matched the source byte for byte. These intervals include client scheduling and completion reporting. Both seeds ran TypeBit, and both ports shared an IP, so the measurements describe this specific peer-selection and transfer workload. The [interoperability instructions](wiki/Supported-Formats.md#reproduction) list the client paths and IPv4 loopback cases.

The BitComet 2.23 installer was obtained from FileCroco. It was 38,008,856 bytes, had a valid Authenticode signature and matched the official SHA-256 `21ffa859f9f60592c82e94e4738bcbb255704678387c7b58c08503b92fa2386a`. [Official BitComet archive and checksums](https://www.bitcomet.com/en/archive)

With the same two passive seed ports used above, BitComet announced but neither seed observed a handshake within 180 seconds. Both seeds reported zero bytes uploaded. In a separate test, the tracker returned BitComet's announced port to both seeds, and the seeds initiated connections. BitComet downloaded the full 32 MiB in each of three runs. All three destination files matched the source byte for byte. The timing below starts at BitComet's first announce and ends at its completed announce.

| BitComet 2.23 run, seeds dial the downloader | Seed endpoints handshaken | First handshake | Completion | Payload divided by announce interval |
|---|---:|---:|---:|---:|
| 1 | 2 | 293.96 ms | 6.002 s | 5.33 MiB/s |
| 2 | 2 | 281.99 ms | 6.014 s | 5.32 MiB/s |
| 3 | 2 | 278.46 ms | 3.596 s | 8.90 MiB/s |

```powershell
# Set TYPEBIT_QBITTORRENT and TYPEBIT_TRANSMISSION as in Supported-Formats.md.
$env:TYPEBIT_TEST_IPV4 = (Get-NetIPConfiguration | Where-Object IPv4DefaultGateway | Select-Object -First 1).IPv4Address.IPAddress
cargo test --release --locked --features std --test qbittorrent tracker_to_completed_comparison -- --ignored --nocapture
$env:TYPEBIT_BITCOMET = 'C:\Program Files\BitComet\BitComet.exe'
cargo test --release --locked --features std --test qbittorrent bitcomet_seed_dial_comparison -- --ignored --nocapture
# Set TYPEBIT_PASSIVE_SEEDS=1 to repeat the BitComet attempt with passive seeds.
```

## Public Debian swarm

On 2026-11-20 the three Windows clients joined the Debian 13.7.0 amd64 netinst swarm, infohash `7acf8fb590b2060dd9c3146ef770169d593433b0`. The original `.torrent` had SHA-256 `690700ed8de8d0987fcf8c136507471b1588b996696ca34f9cf972ee09b849e0`. The harness removes the two top-level web-seed fields if present, preserving the `info` bytes and the original Debian HTTP tracker. Each process uses empty storage and a fresh profile. DHT and PEX are enabled, LSD and additional trackers are disabled. Each client runs for 90 seconds. The external client timer starts immediately after task submission. TypeBit starts timing at task start. [Debian CD torrents](https://cdimage.debian.org/debian-cd/current/amd64/bt-cd/)

The harness samples peer tables once a second and counts distinct endpoint addresses and ports. TypeBit includes peers that completed the BitTorrent handshake. qBittorrent and Transmission expose their own peer tables over their local APIs. A peer that disconnects between samples can be missed. Download counters come from each client. Rate caps were set to 262,144 B/s down and 65,536 B/s up for TypeBit and qBittorrent, and 256 and 64 in Transmission's RPC speed-limit units. The public swarm membership can change between windows.

In the initial release observation TypeBit and qBittorrent reported zero endpoints and zero payload. TypeBit's tracker reported two HTTP errors and its DHT routing table ended empty. Transmission reported 91 endpoints and 20,512,768 downloaded bytes, with its first nonempty sample at 6.01 s. An intervening TypeBit debug run reached 11 sampled endpoints and 20,168,704 bytes. Its DHT `discovered` counter reached 24,799 by repeatedly admitting cached endpoints after disconnect. The revised engine retains history for up to 1,024 candidates per session. It counts each retained endpoint once across discovery sources and waits at least 60 seconds from admission or disconnect before retrying it. Eviction or starting a new task window permits a new admission to count again.

| Client, original tracker only | Distinct sampled endpoints | First handshake (TypeBit) or first nonempty API sample | Downloaded bytes at 90 s |
|---|---:|---:|---:|
| TypeBit, release | 15 | 1.211 s | 23,298,048 |
| qBittorrent 5.1.4 / libtorrent 2.0.11 | 417 | 1.01 s | 21,370,562 |
| Transmission 4.0.6 | 0 | No peer observed | 0 |

TypeBit's first candidate arrived at 1.166 s and its first verified piece at 5.040 s. The engine recorded 285 DHT candidates, 16 PEX candidates and 15 completed handshakes, all attributed to DHT. The routing table ended with 50 contacts and the Debian tracker reported two HTTP errors. After pausing and flushing, the harness read all 88 completed pieces from disk and matched their SHA-1 hashes against the torrent, verifying 23,068,672 bytes (22 MiB). The qBittorrent and Transmission results changed substantially between the two observations. These samples measure the behavior of one public swarm and one network over short windows.

A further set of windows used the same infohash with three extra UDP tracker tiers for all clients. TypeBit received 104 candidates via tracker and 17 via PEX. It completed nine tracker-sourced handshakes, eight of which appeared in one-second samples. The first candidate arrived at 0.814 s, the first handshake at 1.036 s and the first verified piece at 1.442 s. The DHT routing table ended empty. The Debian HTTP tracker reported two failures, the torrent.eu.org UDP tracker timed out twice, and the other two trackers showed zero failures at the end. The check on disk matched 89 pieces (23,330,816 bytes).

| Client, four configured trackers | Distinct sampled endpoints | First handshake or first nonempty API sample | Downloaded bytes at 90 s |
|---|---:|---:|---:|
| TypeBit, release | 8 | 1.036 s | 23,478,272 |
| qBittorrent 5.1.4 / libtorrent 2.0.11 | 415 | 2.02 s | 20,859,456 |
| Transmission 4.0.6 | 33 | 4.00 s | 20,447,232 |

At the end of their respective windows, the qBittorrent and Transmission APIs each reported success for two of four configured trackers.

A new run with the same four trackers removed the download cap and retained the upload caps. The following rates divide each client's download counter by the full 90 seconds, including startup. The torrent file describes a 792,723,456-byte ISO. Client byte counters can include discarded or duplicate data and can exceed the file size.

| Client, no download cap | Distinct sampled endpoints | First handshake or first nonempty API sample | Downloaded bytes | 90-second mean (Mbit/s) |
|---|---:|---:|---:|---:|
| TypeBit, release | 20 | 0.857 s | 84,787,200 | 7.54 |
| qBittorrent 5.1.4 / libtorrent 2.0.11 | 525 | 1.01 s | 800,559,933 | 71.16 |
| Transmission 4.0.6 | 89 | 5.01 s | 391,282,688 | 34.78 |

TypeBit's first candidate arrived at 0.518 s and its first verified piece at 3.211 s. It counted 152 tracker, 224 DHT and 18 PEX candidates. Tracker and DHT each supplied ten completed handshakes. The disk recheck matched 320 pieces totaling 83,886,080 bytes (80 MiB), or 7.46 Mbit/s over the window. The Debian HTTP tracker still failed twice. qBittorrent and Transmission each reported three working trackers. These runs preceded the addition of BEP-5 peer-wire `PORT` exchange in TypeBit.

```powershell
# Set both client paths as in Supported-Formats.md and use a single-file public v1 torrent.
$env:TYPEBIT_PUBLIC_TORRENT = 'C:\Downloads\debian-13.7.0-amd64-netinst.iso.torrent'
python tests/public_swarm.py
python tests/public_swarm.py --tracker udp://tracker.opentrackr.org:1337/announce --tracker udp://open.stealth.si:80/announce --tracker udp://tracker.torrent.eu.org:451/announce
# Add --unlimited-download for the third comparison.
```

## Public Ubuntu swarm

The same three clients ran for 90 seconds each with the download cap removed, using Ubuntu 26.04.1 live server amd64 and its two original HTTPS trackers. The `.torrent` SHA-256 was `6487c84e88f05ac802d72251213ec0e619df1c806c0303c4fa6e8780251b8640`, with infohash `e4f19cf636409b72571766c2ae89c98fc21a109d`. The harness preserved the raw `info` dictionary and removed web seeds. [Ubuntu release torrent](https://releases.ubuntu.com/26.04/ubuntu-26.04.1-live-server-amd64.iso.torrent)

| Client | Distinct sampled endpoints | First handshake or first nonempty API sample | Downloaded bytes | 90-second mean (Mbit/s) |
|---|---:|---:|---:|---:|
| TypeBit, release before peer-wire `PORT` exchange | 11 | 6.479 s | 31,096,832 | 2.76 |
| qBittorrent 5.1.4 / libtorrent 2.0.11 | 416 | 2.02 s | 1,414,589,168 | 125.74 |
| Transmission 4.0.6 | 1 | 27.00 s | 1,048,576 | 0.09 |

TypeBit observed its first candidate at 1.053 s and verified its first piece at 8.823 s. The engine recorded one tracker candidate, 153 DHT candidates and 35 PEX candidates. All 11 handshakes came from DHT. On disk, 115 pieces matched their hashes, totaling 30,146,560 bytes. Both external clients reported success for both trackers. To repeat this comparison, set `TYPEBIT_PUBLIC_TORRENT` to the Ubuntu `.torrent` and run `python tests/public_swarm.py --unlimited-download`.

### TypeBit with BEP-5 peer-wire port exchange

For public torrents, TypeBit now sends its DHT port to peers advertising DHT support and pings the first valid DHT port received on each such connection. The remote address enters the routing table after a matching reply. A further 90-second release run per swarm used the same trackers and caps as the preceding uncapped comparisons.

| Swarm | First candidate / handshake / verified piece | Distinct sampled handshaken endpoints | Completed handshakes by source | Download counter | Hash-matched on disk | Verified mean over 90 s |
|---|---|---:|---|---:|---:|---:|
| Debian, four trackers | 0.752 / 1.159 / 3.350 s | 15 | 8 tracker, 6 DHT, 1 PEX | 49,889,280 B | 49,283,072 B (188 pieces) | 4.38 Mbit/s |
| Ubuntu, two trackers | 0.795 / 1.587 / 4.457 s | 28 | 30 DHT | 68,927,488 B | 66,322,432 B (253 pieces) | 5.90 Mbit/s |

Debian supplied 119 tracker, 227 DHT and 19 PEX candidates. Ubuntu supplied one tracker, 395 DHT and six PEX candidates. The verified byte count fell for Debian and rose for Ubuntu across the two windows. Public peers and tracker responses varied, so the size of the performance effect attributable to `PORT` exchange remains unknown.

### TypeBit after the peer retention change

When waiting candidates fill the queue, the engine now waits until the session reaches its connection limit before evicting a ready peer. It gives new connections a grace period and retains peers currently supplying verified data. Corrupt suppliers and snubbed peers remain eligible for eviction. On restart, saved DHT state now preserves IPv6 contacts in their native address family and can restore several contacts per bucket while favoring bucket diversity. The public runs started with empty state.

| Swarm, 90 seconds, no download cap | Tracker / DHT / PEX candidates | Handshakes | Distinct sampled ready endpoints | First candidate / handshake / verified piece | Download counter | Bytes matched on disk |
|---|---:|---:|---:|---|---:|---:|
| Debian, four trackers | 179 / 208 / 6 | 22 (6 tracker, 16 DHT) | 19 | 0.751 / 0.818 / 2.831 s | 51,298,304 | 50,593,792 (193 pieces) |
| Ubuntu, two trackers | 1 / 0 / 0 | 0 | 0 | 0.977 s / none / none | 0 | 0 |

The Debian run ended with 39 routing contacts. Its HTTP tracker failed twice. The Ubuntu run resolved 11 bootstrap endpoints and ended with an empty routing table. Its sole tracker candidate did not complete a handshake. The earlier Ubuntu run with 28 sampled endpoints illustrates the variation in a fresh start on the same network.

### Four-client public disk checks

Each client had its own 90-second uncapped download window and empty storage. The table pairs TypeBit's peer-retention run above with independent qBittorrent, Transmission and BitComet runs. The external clients were terminated at the deadline and their payload files were read back. TypeBit paused, flushed its cache and rechecked the pieces its engine had marked complete. Disk byte counts measure complete pieces whose SHA-1 matched. They exclude partial pieces and can differ from the last live API reading. Endpoint counts use each client's peer table as described above.

| Client | Debian sampled endpoints | Debian hash-matched MiB | Ubuntu sampled endpoints | Ubuntu hash-matched MiB |
|---|---:|---:|---:|---:|
| TypeBit | 19 | 48.25 | 0 | 0 |
| qBittorrent 5.1.4 / libtorrent 2.0.11 | 558 | 756 (full ISO) | 428 | 1,941.25 |
| Transmission 4.0.6 | 110 | 379 | 1 | 0 |
| BitComet 2.23 | Unmeasured | 112.50 | Unmeasured | 1.00 |

qBittorrent's first nonempty samples were at 1.01 s for Debian and 1.02 s for Ubuntu. At the last sample it reported 797,636,769 and 2,024,312,258 downloaded bytes and one of four and zero of two trackers working, respectively. Transmission's first samples were at 4.00 s and 28.00 s. It reported 470,319,104 and 1,048,576 downloaded bytes with two of four and two of two trackers successful. The Ubuntu Transmission payload had no complete piece matching on disk at shutdown.

BitComet's window began at process launch. Its profile set the upload limit to 64 KiB/s. The fixture did not sample its live peers or tracker successes. Its saved XML reported zero downloaded bytes in both windows, while the disk scan found 450 matching pieces for Debian and four for Ubuntu. A sparse or preallocated extent can match an all-zero piece without receiving its contents. Debian has two such 256 KiB pieces and Ubuntu has four. The original scan did not record which indices matched, so its Ubuntu result alone establishes no positive lower bound on BitComet's received bytes.

BitComet's XML tracker lists had nine and seven entries respectively. The task XML format also lists discovery mechanisms such as DHT and PEX. Loading the Debian fixture into a paused profile confirmed four announce URLs and five named discovery mechanisms. To repeat the disk checks, set `TYPEBIT_BITCOMET` to `BitComet.exe` and add `--client BitComet` to each swarm's uncapped command above.

In a second pair of BitComet windows the harness counted matched pieces containing nonzero data separately. On Ubuntu all four matched pieces consisted entirely of zeros. On Debian 348 pieces matched (87 MiB), of which 346 contained nonzero data (86.5 MiB). The saved profiles listed exactly two and four tracker URLs respectively. The Ubuntu repeat therefore verified zero bytes in nonzero pieces during its window.

### TypeBit with its default public trackers

These release windows started from each original `.torrent`, with web seeds removed, fresh storage, no saved DHT contacts and TypeBit's built-in public tracker fallback enabled. HTTP and UDP successes both emit an announce event. A tracker can succeed more than once. Candidate counts use the first source to admit an endpoint while it remains in the session's bounded history. Handshake counts can include reconnections.

| Swarm | Configured URLs / successful announce events | Candidates from tracker / DHT / PEX | Handshakes from tracker / DHT / PEX | Distinct sampled handshaken endpoints | First candidate / handshake / verified piece | Hash-matched on disk in 90 s |
|---|---|---|---|---:|---|---:|
| Debian | 15 / 6 | 287 / 390 / 161 | 9 / 13 / 19 | 41 | 0.702 / 1.054 / 3.075 s | 97.5 MiB (390 pieces) |
| Ubuntu | 16 / 7 | 251 / 256 / 2 | 3 / 18 / 0 | 20 | 0.844 / 2.249 / 4.605 s | 44 MiB (176 pieces) |

The Debian DHT ended with 50 routing contacts. Its original HTTP tracker failed twice. The Ubuntu DHT ended with 64 routing contacts, compared with zero in the earlier original-tracker window. The change in tracker settings and variation in DHT reachability both matter when interpreting these samples. The Debian run also included stricter port and IP parsing for dictionary-form HTTP tracker peers, added after the Ubuntu run. To reproduce a window, set `TYPEBIT_PUBLIC_TORRENT` to the original `.torrent` and run `python tests/public_swarm.py --client TypeBit --typebit-default-trackers --unlimited-download`.

## Outbound uTP through endpoint-dependent NAT

A deterministic simulation assigns the downloader a different external UDP port for each destination IP and port. It accepts replies only from the destination that created the mapping. A tracker mapping cannot receive the seed's datagrams. The downloader opens a fresh mapping by connecting to a reachable seed. Both endpoints run the TypeBit uTP transport, the base RTT is 40 ms, and each test compares all received bytes with the source.

| Scenario | Earlier transport | With selective ACK and fast retransmit | With ACK-driven startup growth |
|---|---:|---:|---:|
| 2 MiB, every 128th outbound seed DATA packet dropped | 11.510 s, 13 drops | 6.640 s, 12 drops | 4.040 s, 12 drops |
| 32 MiB, 100 Mbit/s serialized downlink, zero injected loss | Unmeasured | 6.030 s | 3.175 s |

The last result corresponds to 84.55 Mbit/s of application payload over simulated time, including connection setup. Serialization includes IPv4 and UDP headers. The reverse path has propagation delay only. Startup growth ends on a detected loss or when the smoothed queuing delay reaches half the delay target. Endpoint-dependent mappings on **both** sides, NAT filtering on the user's network and public throughput require a separate trial with two controlled peers.

```sh
cargo test --locked --features std --lib endpoint_dependent_nat -- --include-ignored --nocapture
```

### UDP mapping on the test machine

Against `stun.miwifi.com`, three fresh IPv4 UDP sockets each received a valid RFC 5780 binding response from two different destination IPs. Within each round both servers observed the same public endpoint. Neither the change-IP-and-port request nor the change-port request elicited a reply from the requested alternate source. Lost or filtered replies leave the filtering behavior unresolved. In separate checks using Cloudflare and Nextcloud, one socket showed two different mappings and a new socket showed the same mapping for both services across three rounds. These observations do not establish a single NAT classification for this network. A real transfer between two peers behind independently verified endpoint-dependent NATs remains unmeasured.

```sh
python tests/stun_behavior.py --server stun.miwifi.com --port 3478
```

## Reciprocity and peer turnover

In the single-block transfer test, a peer completed its handshake, advertised all pieces and unchoked the downloader. Those control messages earned zero bytes of reciprocity credit. A corrupt block failed verification and increased the supplier's corruption penalty. The subsequent valid block arrived twice and earned exactly 16,384 bytes after verification and a successful cache write. A separate saturated-upload test checked the bytes actually sent to competing connections.

The monitoring test kept one seed connected while 8,640 other connections joined and departed at ten-second intervals of simulated time. At the 24-hour mark the monitor retained the live seed, 1,024 endpoint records and the full cumulative connection count. This exercises monitoring under churn. Public anti-leech effectiveness and residential uptime over days remain unmeasured.

```sh
cargo test --locked --all-features --lib full_download_from_have_all_seed
cargo test --locked --all-features --lib saturated_upload_rotates_between_ready_connections
cargo test --locked --all-features --lib day_of_peer_churn_keeps_live_peer_and_cumulative_source_totals
```

## Historical SHA-1 microbenchmarks

These figures were recorded on one x86-64 machine with Intel SHA extensions (`sha_ni`), WSL2, `--release`, best of 40 runs.

| Buffer | Earlier implementation | Portable path | SHA-NI path | SHA-NI speed-up |
| --- | --- | --- | --- | --- |
| 16 KiB block (BEP-52) | 288 MiB/s | 305-426 MiB/s | 1200-1621 MiB/s | **4.2-5.6×** |
| 256 KiB piece | 320 MiB/s | 335-410 MiB/s | 1296-1506 MiB/s | **4.1-4.7×** |
| 1 MiB piece | 328 MiB/s | 337-406 MiB/s | 1279-1654 MiB/s | **3.9-5.0×** |
| 4 MiB piece | 300 MiB/s | 334-402 MiB/s | 1418-1507 MiB/s | **4.7-5.0×** |
| 64 MiB as 256 KiB pieces | 270 MiB/s | — | 856-1240 MiB/s | **3.2-4.6×** |

The benchmark covered two implementations.

* **portable path** — the message schedule now lives in a rolling 16-word
  window instead of an 80-word array rebuilt per block, full blocks are
  compressed straight out of the caller's buffer (no 64-byte copy per block),
  the four 20-round phases are separate loops so the `f` function and the
  constant stay out of the inner loop, and finalisation compresses the padded
  block once instead of calling `update` byte by byte.
* **SHA-NI path** (`simd` feature, on by default) — four SHA-1 rounds per
  instruction plus the `sha1msg1`/`sha1msg2` schedule pipeline. Selected at
  runtime from CPUID and cached; every CPU without the instructions runs the
  portable path, and the two are cross-checked against each other on the
  machine that will actually run them
  (`crypto::sha1::tests::accelerated_matches_scalar`).

`typebit::crypto::sha1_backend_name()` reports which path a process picked —
`"sha-ni"` or `"scalar"` — so a NAS build can show it in its statistics.

`Engine::recheck` scans files synchronously with a 64 KiB buffer. Its elapsed time includes disk reads and file traversal. The table covers in-memory SHA-1 throughput only. The ARM64 checks under QEMU established correctness against the scalar reference. Throughput on physical ARM64 hardware remains unmeasured.
