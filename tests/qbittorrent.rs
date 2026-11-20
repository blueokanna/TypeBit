//! Opt-in transfer tests with real Windows BitTorrent clients.
#![cfg(all(windows, feature = "std"))]

use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use typebit::bencode::{bytes, dict, encode_to_vec, int};
use typebit::crypto::{Sha1, Sha256};
use typebit::{host_std::StdHost, Engine, EngineConfig, InfoHash};

struct Profile(PathBuf);

impl Drop for Profile {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("Transfer diagnostics retained at {}", self.0.display());
            return;
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Client(Child);

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// qBittorrent dials TypeBit. TypeBit dials Transmission. Both directions
// have exactly one possible data source per torrent.
fn serve_tracker(
    listener: TcpListener,
    stop: mpsc::Receiver<()>,
    mut endpoints: impl FnMut(&str) -> Vec<u8>,
) {
    listener.set_nonblocking(true).unwrap();
    while matches!(stop.try_recv(), Err(mpsc::TryRecvError::Empty)) {
        let mut conn = match listener.accept() {
            Ok((conn, _)) => conn,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
                continue;
            }
            Err(e) => panic!("tracker accept failed: {e}"),
        };
        conn.set_nonblocking(false).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut reader = BufReader::new(&conn);
        let mut line = String::new();
        if !matches!(reader.read_line(&mut line), Ok(n) if n > 0) {
            continue;
        }
        let peers = endpoints(line.split_whitespace().nth(1).unwrap_or_default());
        while !line.trim().is_empty() {
            line.clear();
            reader.read_line(&mut line).unwrap();
        }
        let body = encode_to_vec(&dict(vec![
            (b"interval", int(10)),
            (b"peers", bytes(peers)),
        ]));
        write!(
            conn,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .unwrap();
        conn.write_all(&body).unwrap();
    }
}

#[derive(Clone, Copy)]
enum Input {
    V1,
    Magnet,
    V2,
    V2Magnet,
    Hybrid,
    HybridBtih,
}

fn metainfo(name: &str, url: &str, data: &[u8], input: Input) -> Vec<u8> {
    const PIECE_LEN: usize = 32768;
    let mut fields = vec![
        (b"name".as_slice(), bytes(name)),
        (b"piece length", int(PIECE_LEN as i64)),
    ];
    let mut top = vec![(b"announce".as_slice(), bytes(url))];
    if matches!(
        input,
        Input::V2 | Input::V2Magnet | Input::Hybrid | Input::HybridBtih
    ) {
        let mut layer: Vec<_> = data.chunks(PIECE_LEN / 2).map(Sha256::digest).collect();
        layer.resize(layer.len().next_power_of_two(), [0; 32]);
        let parents = |hashes: &[[u8; 32]]| -> Vec<_> {
            hashes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[a, b]| Sha256::digest2(a, b))
                .collect()
        };
        layer = parents(&layer);
        let hashes: Vec<_> = layer[..data.len().div_ceil(PIECE_LEN)].concat();
        while layer.len() > 1 {
            layer = parents(&layer);
        }
        let root = layer[0];
        let file = dict(vec![
            (b"length", int(data.len() as i64)),
            (b"pieces root", bytes(root)),
        ]);
        fields.extend([
            (b"meta version".as_slice(), int(2)),
            (
                b"file tree",
                dict(vec![(name.as_bytes(), dict(vec![(b"", file)]))]),
            ),
        ]);
        top.push((b"piece layers", dict(vec![(&root, bytes(hashes))])));
    }
    if !matches!(input, Input::V2 | Input::V2Magnet) {
        let hashes: Vec<_> = data.chunks(PIECE_LEN).flat_map(Sha1::digest).collect();
        fields.extend([
            (b"length".as_slice(), int(data.len() as i64)),
            (b"pieces", bytes(hashes)),
        ]);
    }
    if !matches!(input, Input::Magnet | Input::V2Magnet | Input::HybridBtih) {
        fields.push((b"private", int(1)));
    }
    top.push((b"info", dict(fields)));
    encode_to_vec(&dict(top))
}

#[test]
#[ignore = "set TYPEBIT_QBITTORRENT to the Windows qBittorrent executable"]
fn v1_bidirectional_and_magnet() {
    transfers(
        "TYPEBIT_QBITTORRENT",
        &[
            ("from-typebit.bin", Input::V1, true, 7),
            ("from-qbit.bin", Input::V1, false, 0),
            ("from-magnet.bin", Input::Magnet, false, 1),
        ],
    );
}

#[test]
#[ignore = "set TYPEBIT_QBITTORRENT to a Windows qBittorrent build with libtorrent 2.0"]
fn v2_bidirectional_with_piece_layers() {
    transfers(
        "TYPEBIT_QBITTORRENT",
        &[
            ("from-v2.bin", Input::V2, false, 2),
            ("seed-v2.bin", Input::V2, true, 3),
            ("v2-magnet-down.bin", Input::V2Magnet, false, 10),
            ("v2-magnet-seed.bin", Input::V2Magnet, true, 11),
        ],
    );
}

#[test]
#[ignore = "set TYPEBIT_QBITTORRENT to a Windows qBittorrent build with libtorrent 2.0"]
fn hybrid_bidirectional_with_piece_layers() {
    transfers(
        "TYPEBIT_QBITTORRENT",
        &[
            ("from-hybrid.bin", Input::Hybrid, false, 4),
            ("seed-hybrid.bin", Input::Hybrid, true, 5),
            ("btih-hybrid.bin", Input::HybridBtih, false, 14),
        ],
    );
}

#[test]
#[ignore = "set TYPEBIT_TRANSMISSION to the Windows transmission-daemon executable"]
fn transmission_v1_transfers() {
    transfers(
        "TYPEBIT_TRANSMISSION",
        &[
            ("from-typebit.bin", Input::V1, true, 7),
            ("from-qbit.bin", Input::V1, false, 0),
            ("from-magnet.bin", Input::Magnet, false, 1),
        ],
    );
}

#[test]
#[ignore = "set TYPEBIT_QBITTORRENT to the Windows qBittorrent executable"]
fn utp_only_v1_transfers() {
    transfers(
        "QBITTORRENT_UTP",
        &[
            ("utp-seed.bin", Input::V1, true, 7),
            ("utp-down.bin", Input::V1, false, 0),
        ],
    );
}

#[test]
#[ignore = "set TYPEBIT_BITCOMET to the Windows BitComet.exe executable"]
fn bitcomet_v1_transfers() {
    for case in [
        ("from-typebit.bin", Input::V1, true, 32),
        ("magnet-from-bitcomet.bin", Input::Magnet, true, 34),
    ] {
        transfers("TYPEBIT_BITCOMET", &[case]);
    }
}

fn transfers(client_env: &str, cases: &[(&str, Input, bool, u32)]) {
    let utp_only = client_env == "QBITTORRENT_UTP";
    let bitcomet = client_env == "TYPEBIT_BITCOMET";
    let bind_ip = if bitcomet {
        comparison_ip()
    } else {
        std::net::Ipv4Addr::LOCALHOST
    };
    let exe = std::env::var_os(if utp_only {
        "TYPEBIT_QBITTORRENT"
    } else {
        client_env
    })
    .expect(client_env);
    let mut host = StdHost::new();
    let bound = host.listen_tcp((bind_ip, 0).into()).unwrap();
    let return_host = bitcomet.then(|| {
        let mut host = StdHost::new();
        let addr = host.listen_tcp((bind_ip, 0).into()).unwrap();
        (host, addr.port())
    });
    let return_port = return_host.as_ref().map(|(_, port)| format!("port={port}"));
    // Hold the TCP port outside the engine so only UDP can carry peer data.
    let _tcp_reservation = utp_only.then(|| std::mem::take(&mut host));
    let tracker = TcpListener::bind((bind_ip, 0)).unwrap();
    let url = format!("http://{}/announce", tracker.local_addr().unwrap());
    let (stop, rx) = mpsc::channel();
    let transmission = client_env == "TYPEBIT_TRANSMISSION";
    let external_port = (transmission || bitcomet).then(|| {
        TcpListener::bind((bind_ip, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    });
    let root = std::env::temp_dir().join(format!(
        "typebit-qbit-{}-{}",
        std::process::id(),
        bound.port()
    ));
    fs::create_dir(&root).unwrap();
    let _profile = Profile(root.clone());
    let tb_dir = root.join("typebit");
    let qb_dir = root.join("qbit");
    fs::create_dir(&qb_dir).unwrap();
    fs::create_dir(&tb_dir).unwrap();
    let watch = root.join("watch");
    let mut cmd = Command::new(exe);
    if bitcomet {
        configure_bitcomet(&mut cmd, &root, external_port);
    } else {
        configure_client(
            &mut cmd,
            &root,
            external_port,
            utp_only,
            std::net::Ipv4Addr::LOCALHOST,
        );
    }
    let mut cfg = EngineConfig {
        listen_port: bound.port(),
        dht_enabled: false,
        lsd_enabled: false,
        verify_workers: 1,
        ..Default::default()
    };
    cfg.session.use_default_trackers = false;
    cfg.session.leech.rechoke_interval_ms = 200;
    let mut engine = Engine::new(host, cfg.clone());
    let mut transfers = Vec::new();
    for &(name, input, seeding, salt) in cases {
        let (source, dest) = if seeding {
            (&tb_dir, &qb_dir)
        } else {
            (&qb_dir, &tb_dir)
        };
        let data: Vec<_> = (0..196731).map(|i| ((i * 17 + salt) % 251) as u8).collect();
        fs::write(source.join(name), &data).unwrap();
        let torrent = metainfo(name, &url, &data, input);
        let metainfo = if transmission { &watch } else { &root }.join(format!("{name}.torrent"));
        fs::write(&metainfo, &torrent).unwrap();
        let parsed = typebit::metainfo::Torrent::from_bytes(&torrent).unwrap();
        let info_hash = if matches!(input, Input::HybridBtih) {
            InfoHash::v1(Sha1::digest(&parsed.info_raw))
        } else {
            parsed.info_hash
        };
        let prefix = if info_hash.is_v2() {
            "btmh:1220"
        } else {
            "btih:"
        };
        let magnet = format!(
            "magnet:?xt=urn:{prefix}{}&dn={name}&tr={url}",
            info_hash.to_hex()
        );
        if !transmission {
            if matches!(input, Input::V2Magnet) && seeding {
                cmd.arg(&magnet);
            } else {
                cmd.arg(metainfo);
            }
        }
        let hash =
            if matches!(input, Input::Magnet | Input::V2Magnet | Input::HybridBtih) && !seeding {
                engine
                    .add_magnet(&magnet, tb_dir.to_str().unwrap())
                    .unwrap()
            } else {
                let hash = engine
                    .add_torrent(&torrent, tb_dir.to_str().unwrap())
                    .unwrap();
                assert_eq!(engine.recheck(&hash).unwrap(), if seeding { 7 } else { 0 });
                hash
            };
        engine.start(&hash).unwrap();
        transfers.push((hash, dest.join(name), data, seeding));
    }
    let wire_hashes: Vec<_> = transfers
        .iter()
        .map(|(hash, _, _, _)| typebit::session::tracker_hash_of(hash))
        .collect();
    let (announce_tx, announce_rx) = mpsc::channel();
    let tracker_thread = thread::spawn(move || {
        let own_port = format!("port={}", bound.port());
        serve_tracker(tracker, rx, |query| {
            let mut fields = query.split(['?', '&']);
            let hash = fields
                .clone()
                .find_map(|p| p.strip_prefix("info_hash="))
                .map(typebit::magnet::percent_decode);
            let Some(hash) = hash.filter(|h| wire_hashes.iter().any(|ours| ours.as_slice() == h))
            else {
                return Vec::new();
            };
            let own = fields.any(|p| p == own_port || return_port.as_deref() == Some(p));
            let port = if own {
                external_port
            } else {
                let _ = announce_tx.send(hash);
                external_port.is_none().then_some(bound.port())
            };
            let mut peers = Vec::new();
            if let Some(port) = port {
                peers.extend_from_slice(&bind_ip.octets());
                peers.extend_from_slice(&port.to_be_bytes());
            }
            peers
        })
    });
    let mut client = Client(cmd.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(90);
    if external_port.is_some() {
        let mut loaded = std::collections::BTreeSet::new();
        while loaded.len() < cases.len() {
            loaded.insert(
                announce_rx
                    .recv_timeout(Duration::from_secs(25))
                    .expect("waiting for the external client to announce the fixture torrents"),
            );
        }
    }
    loop {
        engine.tick().unwrap();
        for event in engine.take_events() {
            if transmission {
                eprintln!("{event:?}");
            }
        }
        if transfers.iter().all(|(hash, path, data, _)| {
            engine.is_complete(hash) && fs::read(path).is_ok_and(|b| b == *data)
        }) {
            break;
        }
        assert!(
            client.0.try_wait().unwrap().is_none(),
            "{client_env} exited before completing the transfers"
        );
        if Instant::now() >= deadline {
            for (hash, path, _, _) in &transfers {
                eprintln!("report {:?}", engine.swarm_report(hash));
                eprintln!(
                    "{} progress={} up={} down={} peers={:?}",
                    path.display(),
                    engine.progress(hash),
                    engine.uploaded(hash),
                    engine.downloaded(hash),
                    engine.peer_snapshot(hash)
                );
            }
            panic!("{client_env} transfer timed out");
        }
        thread::sleep(Duration::from_millis(10));
    }
    engine.flush_cache().unwrap();
    if cases
        .iter()
        .any(|(_, input, seeding, _)| matches!(input, Input::V2Magnet) && !seeding)
    {
        let encoded = engine.save_state().to_binary().unwrap();
        let saved = typebit::state::SessionState::from_binary(&encoded).unwrap();
        let mut restored = Engine::new(StdHost::new(), cfg.clone());
        for (hash, _, _, seeding) in &transfers {
            if *seeding || !hash.is_v2() {
                continue;
            }
            let state = saved
                .torrents
                .iter()
                .find(|s| s.info_hash == hash.as_bytes())
                .unwrap();
            let magnet = format!("magnet:?xt=urn:btmh:1220{}", hash.to_hex());
            restored.add_magnet(&magnet, &state.save_path).unwrap();
            restored.restore_torrent(hash, state).unwrap();
            assert_eq!(restored.recheck(hash).unwrap(), 7);
        }
    }
    for (hash, path, expected, seeding) in transfers {
        let transferred = if seeding {
            engine.uploaded(&hash)
        } else {
            engine.downloaded(&hash)
        };
        assert!(transferred >= expected.len() as u64);
        assert_eq!(engine.recheck(&hash).unwrap(), 7);
        let digest = Sha256::digest(&fs::read(&path).unwrap());
        assert_eq!(digest, Sha256::digest(&expected));
        println!(
            "{} {} bytes SHA-256 {}",
            path.file_name().unwrap().to_string_lossy(),
            expected.len(),
            InfoHash::v2(digest).to_hex()
        );
    }
    if let Some((host, port)) = return_host {
        // BitComet auto-renames an existing destination in silent mode. Let it
        // actually finish the first download, then use that live task as our seed.
        drop(engine);
        let (name, input, _, _) = cases[0];
        let expected = fs::read(qb_dir.join(name)).unwrap();
        let output = root.join("return");
        fs::create_dir(&output).unwrap();
        let torrent = fs::read(root.join(format!("{name}.torrent"))).unwrap();
        let hash = typebit::metainfo::Torrent::from_bytes(&torrent)
            .unwrap()
            .info_hash;
        let mut receiver = Engine::new(
            host,
            EngineConfig {
                listen_port: port,
                ..cfg
            },
        );
        if matches!(input, Input::Magnet) {
            receiver
                .add_magnet(
                    &format!("magnet:?xt=urn:btih:{}&tr={url}", hash.to_hex()),
                    output.to_str().unwrap(),
                )
                .unwrap();
        } else {
            receiver
                .add_torrent(&torrent, output.to_str().unwrap())
                .unwrap();
        }
        receiver.start(&hash).unwrap();
        let deadline = Instant::now() + Duration::from_secs(90);
        while !receiver.is_complete(&hash) {
            receiver.tick().unwrap();
            assert!(
                Instant::now() < deadline,
                "BitComet return transfer timed out: {:?}",
                receiver.swarm_report(&hash)
            );
            thread::sleep(Duration::from_millis(10));
        }
        receiver.flush_cache().unwrap();
        let received = fs::read(output.join(name)).unwrap();
        assert!(received == expected);
        assert_eq!(Sha256::digest(&received), Sha256::digest(&expected));
        assert_eq!(receiver.recheck(&hash).unwrap(), 7);
        println!(
            "BitComet returned {} bytes from {name}, all seven pieces rechecked",
            received.len()
        );
    }
    drop(client);
    drop(stop);
    tracker_thread.join().unwrap();
}

fn configure_client(
    cmd: &mut Command,
    root: &std::path::Path,
    transmission_port: Option<u16>,
    utp_only: bool,
    bind_ip: std::net::Ipv4Addr,
) {
    let profile = root.join("profile");
    let config = profile.join("qBittorrent/config");
    fs::create_dir_all(&config).unwrap();
    if let Some(port) = transmission_port {
        let watch = root.join("watch");
        fs::create_dir(&watch).unwrap();
        fs::write(profile.join("settings.json"), r#"{"rpc-enabled":false,"pex-enabled":false,"blocklist-enabled":false,"peer-port-random-on-start":false}"#).unwrap();
        cmd.arg("--peerport")
            .arg(port.to_string())
            .args([
                "--log-level",
                "error",
                "--foreground",
                "--no-dht",
                "--no-lpd",
                "--no-utp",
                "--no-portmap",
                "--encryption-tolerated",
                "--bind-address-ipv4",
            ])
            .arg(bind_ip.to_string())
            .args(["--bind-address-ipv6", "::1", "--config-dir"])
            .arg(&profile)
            .arg("--watch-dir")
            .arg(watch)
            .arg("--download-dir")
            .arg(root.join("qbit"))
            .arg("--logfile")
            .arg(root.join("transmission.log"));
    } else {
        let protocol = if utp_only { 2 } else { 1 };
        fs::write(config.join("qBittorrent.ini"), format!(concat!(
            "[BitTorrent]\nSession\\InterfaceAddress={}\nSession\\DHTEnabled=false\n",
            "Session\\LSDEnabled=false\nSession\\PeXEnabled=false\nSession\\BTProtocol={}\n",
            "Session\\Encryption=2\nSession\\UseRandomPort=true\n[Network]\nPortForwardingEnabled=false\n",
            "[Preferences]\nGeneral\\CheckForUpdates=false\n"), bind_ip, protocol)).unwrap();
        cmd.arg(format!("--profile={}", profile.display()))
            .args(["--confirm-legal-notice", "--no-splash", "--skip-dialog"])
            .arg(format!("--save-path={}", root.join("qbit").display()));
    }
}

fn configure_bitcomet(cmd: &mut Command, root: &std::path::Path, port: Option<u16>) {
    let profile = root.join("profile");
    let listen_port = port
        .map(|n| format!("<ListenPort>{n}</ListenPort>"))
        .unwrap_or_default();
    fs::create_dir(&profile).unwrap();
    let path = root
        .join("qbit")
        .to_str()
        .unwrap()
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    fs::write(
        profile.join("BitComet.xml"),
        format!(
            concat!(
                "<BitComet><Settings>{}<DefaultDownloadPath>{}</DefaultDownloadPath>",
                "<EnableDHT>false</EnableDHT><EnableDhtAlways>false</EnableDhtAlways>",
                "<bittorrent.use_utp>false</bittorrent.use_utp></Settings></BitComet>"
            ),
            listen_port, path
        ),
    )
    .unwrap();
    cmd.args([
        "--runtime_test",
        "--non_singleton",
        "--tray",
        "--silent",
        "--profile",
    ])
    .arg(profile);
    cmd.arg("--file");
}

#[test]
#[ignore = "release comparison with TYPEBIT_QBITTORRENT and TYPEBIT_TRANSMISSION"]
fn tracker_to_completed_comparison() {
    compare_downloaders(&["TYPEBIT_TRANSMISSION", "TypeBit", "TYPEBIT_QBITTORRENT"]);
}

#[test]
#[ignore = "release comparison with TYPEBIT_BITCOMET pointing to BitComet.exe"]
fn bitcomet_seed_dial_comparison() {
    compare_downloaders(&["TYPEBIT_BITCOMET"]);
}

fn comparison_ip() -> std::net::Ipv4Addr {
    let ip: std::net::Ipv4Addr = std::env::var("TYPEBIT_TEST_IPV4")
        .expect("set TYPEBIT_TEST_IPV4 to a private IPv4 address assigned to this machine")
        .parse()
        .unwrap();
    assert!(ip.is_private());
    ip
}

fn compare_downloaders(clients: &[&str]) {
    let ip = comparison_ip();
    let data: Vec<_> = (0..32 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    for round in 0..3 {
        for offset in 0..clients.len() {
            measure_download(
                clients[(round + offset) % clients.len()],
                round + 1,
                &data,
                ip,
            );
        }
    }
}

fn measure_download(client: &str, round: usize, data: &[u8], ip: std::net::Ipv4Addr) {
    let tracker = TcpListener::bind((ip, 0)).unwrap();
    let addr = tracker.local_addr().unwrap();
    let root = std::env::temp_dir().join(format!(
        "typebit-compare-{}-{}",
        std::process::id(),
        addr.port()
    ));
    fs::create_dir(&root).unwrap();
    let _profile = Profile(root.clone());
    let dest = root.join("qbit");
    fs::create_dir(&dest).unwrap();
    let torrent = metainfo(
        "data.bin",
        &format!("http://{addr}/announce"),
        data,
        Input::V1,
    );
    let mut meta = typebit::metainfo::Torrent::from_bytes(&torrent).unwrap();
    let hash = meta.info_hash;
    let seeds_dial =
        client == "TYPEBIT_BITCOMET" && std::env::var_os("TYPEBIT_PASSIVE_SEEDS").is_none();
    if !seeds_dial {
        meta.announce = None;
        meta.announce_list.clear();
    }
    let mut cfg = EngineConfig {
        listen_port: 0,
        port_mapping: false,
        dht_enabled: false,
        lsd_enabled: false,
        verify_workers: 1,
        ..EngineConfig::default()
    };
    cfg.session.use_default_trackers = false;
    cfg.session.leech.rechoke_interval_ms = 50;
    let mut seeds = Vec::new();
    let mut peers = Vec::new();
    let mut seed_ports = Vec::new();
    for index in 0..2 {
        let mut host = StdHost::new();
        let addr = host.listen_tcp((ip, 0).into()).unwrap();
        let silent_udp = std::net::UdpSocket::bind(addr).unwrap();
        peers.extend(ip.octets());
        peers.extend(addr.port().to_be_bytes());
        seed_ports.push(addr.port());
        let dir = root.join(format!("seed-{index}"));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("data.bin"), data).unwrap();
        let mut engine = Engine::new(
            host,
            EngineConfig {
                listen_port: addr.port(),
                ..cfg.clone()
            },
        );
        engine
            .add_torrent_obj(meta.clone(), dir.to_str().unwrap())
            .unwrap();
        assert_eq!(engine.recheck(&hash).unwrap(), meta.piece_count());
        if !seeds_dial {
            engine.start(&hash).unwrap();
        }
        seeds.push((engine, silent_udp, false));
    }
    let (stop, rx) = mpsc::channel();
    let (announces, observed) = mpsc::channel();
    let server = thread::spawn(move || {
        let mut downloader = Vec::new();
        serve_tracker(tracker, rx, |query| {
            if !query.starts_with("/announce?") {
                return Vec::new();
            }
            if seeds_dial {
                let Some(port) = query.split(['?', '&']).find_map(|field| {
                    field
                        .strip_prefix("port=")
                        .and_then(|s| s.parse::<u16>().ok())
                }) else {
                    return Vec::new();
                };
                if seed_ports.contains(&port) {
                    return downloader.clone();
                }
                downloader = ip.octets().to_vec();
                downloader.extend(port.to_be_bytes());
            }
            let completed = query
                .split(['?', '&'])
                .any(|part| part == "event=completed");
            let _ = announces.send((Instant::now(), completed));
            if seeds_dial {
                Vec::new()
            } else {
                peers.clone()
            }
        })
    });
    let mut local = Engine::new(StdHost::new(), cfg);
    let mut external = None;
    if client == "TypeBit" {
        local.add_torrent(&torrent, dest.to_str().unwrap()).unwrap();
        local.start(&hash).unwrap();
    } else if client == "TYPEBIT_BITCOMET" {
        let file = root.join("data.torrent");
        fs::write(&file, &torrent).unwrap();
        let mut cmd = Command::new(std::env::var_os(client).expect(client));
        configure_bitcomet(&mut cmd, &root, None);
        external = Some(Client(cmd.arg(file).spawn().unwrap()));
    } else {
        let mut cmd = Command::new(std::env::var_os(client).expect(client));
        let transmission_port = (client == "TYPEBIT_TRANSMISSION").then(|| {
            TcpListener::bind((ip, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        });
        configure_client(&mut cmd, &root, transmission_port, false, ip);
        let file = if transmission_port.is_some() {
            root.join("watch/data.torrent")
        } else {
            root.join("data.torrent")
        };
        fs::write(&file, &torrent).unwrap();
        if transmission_port.is_none() {
            cmd.arg(file);
        }
        external = Some(Client(cmd.spawn().unwrap()));
    }
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut first_announce = None;
    let mut first_handshake = None;
    let complete = 'transfer: loop {
        for (seed, _, connected) in &mut seeds {
            seed.tick().unwrap();
            for event in seed.take_events() {
                if matches!(event, typebit::EngineEvent::PeerConnected { .. }) {
                    *connected = true;
                    first_handshake.get_or_insert_with(Instant::now);
                }
            }
        }
        if external.is_none() {
            local.tick().unwrap();
            local.take_events();
        }
        for (time, completed) in observed.try_iter() {
            if seeds_dial && first_announce.is_none() {
                for (seed, _, _) in &mut seeds {
                    seed.start(&hash).unwrap();
                }
            }
            first_announce.get_or_insert(time);
            if completed {
                break 'transfer time;
            }
        }
        assert!(Instant::now() < deadline, "{client} timed out: first announce {first_announce:?}, handshake {first_handshake:?}, seed uploads {:?}", seeds.iter().map(|(s,_,_)|s.uploaded(&hash)).collect::<Vec<_>>());
        thread::sleep(Duration::from_millis(2));
    };
    local.flush_cache().unwrap();
    let verification_deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if fs::read(dest.join("data.bin")).is_ok_and(|bytes| bytes == data) {
            break;
        }
        assert!(
            Instant::now() < verification_deadline,
            "{client} file differs after completed announce"
        );
        thread::sleep(Duration::from_millis(100));
    }
    let start = first_announce.unwrap();
    let elapsed = complete.duration_since(start);
    println!("round={round} client={client} seeds={} first_handshake_ms={:.2} completed_ms={:.2} payload_MiB_per_s={:.2}", seeds.iter().filter(|(_,_,connected)| *connected).count(), first_handshake.unwrap().duration_since(start).as_secs_f64()*1000.0, elapsed.as_secs_f64()*1000.0, data.len() as f64 / 1048576.0 / elapsed.as_secs_f64());
    drop(external);
    drop(stop);
    server.join().unwrap();
}
