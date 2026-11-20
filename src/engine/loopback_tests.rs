use super::{Engine, EngineConfig, EngineEvent};
use crate::bencode::{bytes, dict, encode_to_vec, int, list};
use crate::consts::BLOCK_LEN;
use crate::crypto::Sha1;
use crate::host_std::StdHost;
use crate::wire::{ExtHandshake, Handshake, Message, MetadataMsg, HANDSHAKE_LEN};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

fn connect(addr: SocketAddr, hash: [u8; 20], id: u8, first: &[Message]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reserved = [0; 8];
    reserved[crate::wire::reserved::EXTENSION.0] |= crate::wire::reserved::EXTENSION.1;
    let mut packet = Handshake {
        reserved,
        info_hash: hash,
        peer_id: [id; 20],
    }
    .encode();
    for msg in first {
        packet.extend(msg.encode());
    }
    stream.write_all(&packet).unwrap();
    let mut handshake = [0; HANDSHAKE_LEN];
    stream.read_exact(&mut handshake).unwrap();
    assert_eq!(Handshake::parse(&handshake).unwrap().info_hash, hash);
    stream
}

struct TestDir(std::path::PathBuf);

impl TestDir {
    fn new(port: u16) -> Self {
        let path =
            std::env::temp_dir().join(format!("typebit-transfer-{}-{port}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn receive(stream: &mut TcpStream) -> Message {
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 {
        return Message::KeepAlive;
    }
    assert!(length <= BLOCK_LEN as usize + 9);
    let mut bytes = vec![0; length];
    stream.read_exact(&mut bytes).unwrap();
    Message::decode(bytes[0], &bytes[1..]).unwrap()
}

/// One reachable TCP seed, two identical compact endpoints, a slow failing
/// tracker and a silent UDP endpoint. All traffic stays on IPv4 loopback.
#[test]
#[ignore = "wall-clock discovery and verified transfer measurement; run in release mode"]
fn tracker_to_verified_tcp_transfer() {
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, UdpSocket};

    let mut seed_host = StdHost::new();
    let addr = seed_host
        .listen_tcp("127.0.0.1:0".parse().unwrap())
        .unwrap();
    let _silent_udp = UdpSocket::bind(addr).unwrap();
    let temp = TestDir::new(addr.port());
    let seed_dir = temp.0.join("seed");
    std::fs::create_dir(&seed_dir).unwrap();
    let data: Vec<_> = (0..32 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    let hashes: Vec<_> = data.chunks(256 * 1024).flat_map(Sha1::digest).collect();
    let info = dict(vec![
        (b"name", bytes("data.bin")),
        (b"length", int(data.len() as i64)),
        (b"pieces", bytes(hashes)),
        (b"piece length", int(256 * 1024)),
    ]);
    let mut cfg = EngineConfig {
        listen_port: 0,
        port_mapping: false,
        dht_enabled: false,
        lsd_enabled: false,
        verify_workers: 1,
        ..Default::default()
    };
    cfg.session.use_default_trackers = false;
    cfg.session.leech.rechoke_interval_ms = 50;
    let mut seed = Engine::new(seed_host, cfg.clone());
    let hash = seed
        .add_torrent(
            &encode_to_vec(&dict(vec![(b"info", info.clone())])),
            seed_dir.to_str().unwrap(),
        )
        .unwrap();
    std::fs::write(seed_dir.join("data.bin"), &data).unwrap();
    assert_eq!(seed.recheck(&hash).unwrap(), 128);
    seed.start(&hash).unwrap();

    let mut trackers = Vec::new();
    let mut servers = Vec::new();
    for slow in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        trackers.push(bytes(format!(
            "http://{}/announce",
            listener.local_addr().unwrap()
        )));
        servers.push(std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(&stream);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                    break;
                }
            }
            let body = if slow {
                std::thread::sleep(Duration::from_millis(750));
                dict(vec![(b"failure reason", bytes("busy"))])
            } else {
                let mut peer = vec![127, 0, 0, 1];
                peer.extend(addr.port().to_be_bytes());
                dict(vec![
                    (b"interval", int(1800)),
                    (b"complete", int(100)),
                    (b"peers", bytes(peer.repeat(2))),
                ])
            };
            let body = encode_to_vec(&body);
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
        }));
    }
    let torrent = encode_to_vec(&dict(vec![
        (b"info", info),
        (b"announce-list", list(vec![list(trackers)])),
    ]));
    let mut engine = Engine::new(StdHost::new(), cfg);
    engine
        .add_torrent(&torrent, temp.0.to_str().unwrap())
        .unwrap();
    let start = Instant::now();
    engine.start(&hash).unwrap();
    let (mut candidate, mut handshake, mut first_verified) = (None, None, None);
    let mut peak_tick = Duration::ZERO;
    while !engine.is_complete(&hash) {
        assert!(
            start.elapsed() < Duration::from_secs(90),
            "transfer timed out"
        );
        seed.tick().unwrap();
        let tick = Instant::now();
        engine.tick().unwrap();
        peak_tick = peak_tick.max(tick.elapsed());
        let elapsed = start.elapsed();
        let s = &engine.sessions[&hash];
        if !s.connect_queue.is_empty() || !s.peers.is_empty() {
            candidate.get_or_insert(elapsed);
        }
        if s.peers
            .values()
            .any(|p| p.phase == crate::swarm::PeerPhase::Ready)
        {
            handshake.get_or_insert(elapsed);
        }
        if s.pieces.have_count() > 0 {
            first_verified.get_or_insert((elapsed, u64::from(s.pieces.have_count()) * 256 * 1024));
        }
        engine.take_events();
        seed.take_events();
        std::thread::sleep(Duration::from_millis(2));
    }
    let complete = start.elapsed();
    engine.flush_cache().unwrap();
    assert_eq!(std::fs::read(temp.0.join("data.bin")).unwrap(), data);
    let report = engine.swarm_report(&hash).unwrap();
    assert_eq!(
        (
            report.tracker.discovered,
            report.tracker.connected,
            report.seeders,
            report.peers.len()
        ),
        (1, 1, 1, 1)
    );
    assert!(report.first_candidate_ms.unwrap() <= report.first_handshake_ms.unwrap());
    assert!(report.first_handshake_ms.unwrap() <= report.first_verified_ms.unwrap());
    let (first, verified) = first_verified.unwrap();
    println!("candidate={:?} handshake={:?} first_verified={first:?} complete={complete:?} max_download_tick={peak_tick:?} verified_MiB_per_s={:.2}", candidate.unwrap(), handshake.unwrap(), (data.len() as u64 - verified) as f64 / 1048576.0 / (complete-first).as_secs_f64());
    for server in servers {
        server.join().unwrap();
    }
}

#[test]
#[ignore = "90-second public swarm observation with TYPEBIT_PUBLIC_TORRENT"]
fn observe_public_swarm() {
    use std::io::{Seek, SeekFrom};
    let data = std::fs::read(std::env::var_os("TYPEBIT_PUBLIC_TORRENT").unwrap()).unwrap();
    let mut host = StdHost::new();
    let port = host
        .listen_tcp("0.0.0.0:0".parse().unwrap())
        .unwrap()
        .port();
    let dir = TestDir::new(port);
    let mut cfg = EngineConfig {
        listen_port: port,
        lsd_enabled: false,
        global_download_limit_bps: if std::env::var("TYPEBIT_PUBLIC_UNLIMITED_DOWNLOAD").as_deref()
            == Ok("1")
        {
            0
        } else {
            256 * 1024
        },
        global_upload_limit_bps: 64 * 1024,
        ..Default::default()
    };
    cfg.session.use_default_trackers =
        std::env::var("TYPEBIT_PUBLIC_DEFAULT_TRACKERS").as_deref() == Ok("1");
    cfg.session.preallocation = crate::session::Preallocation::Off;
    let mut engine = Engine::new(host, cfg);
    let hash = engine.add_torrent(&data, dir.0.to_str().unwrap()).unwrap();
    let torrent = engine.sessions[&hash].torrent.as_ref().unwrap();
    assert!(torrent.web_seeds.is_empty() && !torrent.private);
    assert!(torrent.v1_hashes.is_some() && torrent.files.len() == 1);
    let start = Instant::now();
    engine.start(&hash).unwrap();
    let mut seen = std::collections::BTreeSet::new();
    let mut tracker_replies = 0;
    let mut sample = Duration::ZERO;
    while start.elapsed() < Duration::from_secs(90) {
        engine.tick().unwrap();
        if start.elapsed() >= sample {
            seen.extend(
                engine
                    .peer_snapshot(&hash)
                    .into_iter()
                    .filter(|p| p.phase == 2)
                    .map(|p| p.addr),
            );
            sample += Duration::from_secs(1);
        }
        tracker_replies += engine
            .take_events()
            .iter()
            .filter(|e| matches!(e, EngineEvent::TrackerAnnounced { .. }))
            .count();
        std::thread::sleep(Duration::from_millis(10));
    }
    let report = engine.swarm_report(&hash).unwrap();
    println!(
        "configured_trackers={} successful_announce_events={tracker_replies}",
        engine.sessions[&hash].trackers.len()
    );
    let elapsed = |stamp: Option<u64>| stamp.map(|t| t.saturating_sub(report.window_start));
    println!(
        "hash={} sampled_ready={} downloaded_bytes={} tracker={:?} dht={:?} pex={:?}",
        hash.to_hex(),
        seen.len(),
        report.downloaded,
        report.tracker,
        report.dht,
        report.pex
    );
    println!("bootstrap_endpoints={} routing_nodes={} first_candidate_ms={:?} first_handshake_ms={:?} first_verified_ms={:?}", engine.dht_seeds.len(), engine.dht().unwrap().table().real_size(), elapsed(report.first_candidate_ms), elapsed(report.first_handshake_ms), elapsed(report.first_verified_ms));
    for tracker in &engine.sessions[&hash].trackers {
        println!(
            "tracker={} failures={} last_error={:?}",
            String::from_utf8_lossy(&tracker.url),
            tracker.fails,
            tracker.failure
        );
    }
    engine.pause(&hash);
    engine.flush_cache().unwrap();
    let s = &engine.sessions[&hash];
    let t = s.torrent.as_ref().unwrap();
    let mut file = std::fs::File::open(s.file_path(&t.files[0])).unwrap();
    let mut piece = vec![0; t.piece_length as usize];
    let mut verified_bytes = 0u64;
    for (index, digest) in t.v1_hashes.as_ref().unwrap().iter().enumerate() {
        if s.pieces.have_bitfield().get(index as u32) {
            let info = t.piece_info(index as u32).unwrap();
            let buf = &mut piece[..info.len as usize];
            file.seek(SeekFrom::Start(info.offset)).unwrap();
            file.read_exact(buf).unwrap();
            assert_eq!(&Sha1::digest(buf), digest);
            verified_bytes += u64::from(info.len);
        }
    }
    println!(
        "disk_rechecked_pieces={} disk_rechecked_bytes={verified_bytes}",
        s.pieces.have_count()
    );
}

#[test]
fn tcp_download_seed_and_recheck_across_files() {
    let data: Vec<_> = (0..20000).map(|i| (i % 251) as u8).collect();
    let paths = list(vec![
        dict(vec![
            (b"length", int(6000)),
            (b"path", list(vec![bytes("sub"), bytes("first")])),
        ]),
        dict(vec![
            (b"length", int(14000)),
            (b"path", list(vec![bytes("second")])),
        ]),
    ]);
    let hashes: Vec<_> = data
        .chunks(BLOCK_LEN as usize)
        .flat_map(Sha1::digest)
        .collect();
    let torrent = encode_to_vec(&dict(vec![(
        b"info",
        dict(vec![
            (b"name", bytes("transfer")),
            (b"files", paths),
            (b"piece length", int(BLOCK_LEN.into())),
            (b"pieces", bytes(hashes)),
            (b"private", int(1)),
        ]),
    )]));
    let mut host = StdHost::new();
    let addr = host.listen_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
    let temp = TestDir::new(addr.port());
    let dir = &temp.0;
    let mut cfg = EngineConfig {
        listen_port: addr.port(),
        dht_enabled: false,
        port_mapping: false,
        lsd_enabled: false,
        verify_workers: 1,
        ..Default::default()
    };
    cfg.session.leech.rechoke_interval_ms = 10;
    let mut engine = Engine::new(host, cfg);
    let hash = engine.add_torrent(&torrent, dir.to_str().unwrap()).unwrap();
    assert_eq!(engine.recheck(&hash).unwrap(), 0);
    assert!(!dir.join("sub").exists());
    engine.start(&hash).unwrap();

    let expected = data.clone();
    let client = std::thread::spawn(move || {
        let wire_hash = hash.as_bytes().try_into().unwrap();
        let mut seed = connect(
            addr,
            wire_hash,
            1,
            &[Message::Bitfield(vec![0xc0]), Message::Unchoke],
        );
        let mut have = [false; 2];
        while have != [true, true] {
            match receive(&mut seed) {
                Message::Request {
                    index,
                    begin,
                    length,
                } => {
                    let start = (index * BLOCK_LEN + begin) as usize;
                    let block = expected[start..start + length as usize].to_vec();
                    seed.write_all(
                        &Message::Piece {
                            index,
                            begin,
                            data: block,
                        }
                        .encode(),
                    )
                    .unwrap();
                }
                Message::Have(index) => have[index as usize] = true,
                _ => {}
            }
        }
        drop(seed);
        let mut downloader = connect(addr, wire_hash, 2, &[Message::Interested]);
        while receive(&mut downloader) != Message::Unchoke {}
        downloader
            .write_all(
                &Message::Request {
                    index: 0,
                    begin: 0,
                    length: BLOCK_LEN,
                }
                .encode(),
            )
            .unwrap();
        loop {
            if let Message::Piece { index, begin, data } = receive(&mut downloader) {
                assert_eq!((index, begin), (0, 0));
                assert_eq!(data, expected[..BLOCK_LEN as usize]);
                break;
            }
        }
    });
    let deadline = Instant::now() + Duration::from_secs(12);
    while !client.is_finished() {
        assert!(Instant::now() < deadline, "loopback transfer timed out");
        engine.tick().unwrap();
        std::thread::sleep(Duration::from_millis(2));
    }
    client.join().unwrap();
    assert!(engine.is_complete(&hash));
    assert_eq!(std::fs::read(dir.join("sub/first")).unwrap(), data[..6000]);
    assert_eq!(std::fs::read(dir.join("second")).unwrap(), data[6000..]);
    assert_eq!(engine.recheck(&hash).unwrap(), 2);
    engine.pause(&hash);
    assert!(engine.is_complete(&hash));
    engine.resume(&hash);
    let mut damaged = data[6000..].to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    std::fs::write(dir.join("second"), damaged).unwrap();
    assert_eq!(engine.recheck(&hash).unwrap(), 1);
    assert_eq!(engine.progress(&hash), 0.5);
    assert_eq!(engine.save_state().torrents[0].have, [0x80]);
    engine.pause(&hash);
    engine.flush_cache().unwrap();
    let state =
        crate::state::SessionState::from_binary(&engine.save_state().to_binary().unwrap()).unwrap();
    engine.remove_torrent(&hash).unwrap();
    engine
        .add_magnet(
            &format!("magnet:?xt=urn:btih:{}", hash.to_hex()),
            dir.to_str().unwrap(),
        )
        .unwrap();
    engine.restore_torrent(&hash, &state.torrents[0]).unwrap();
    assert!(engine.save_state().torrents[0].paused);
    assert_eq!(engine.progress(&hash), 0.5);
    std::fs::OpenOptions::new()
        .write(true)
        .open(dir.join("second"))
        .unwrap()
        .set_len(1)
        .unwrap();
    assert_eq!(engine.recheck(&hash).unwrap(), 0);
    assert_eq!(engine.save_state().torrents[0].have, [0]);
}

#[test]
fn magnet_uses_availability_received_before_metadata() {
    for first in [Message::Bitfield(vec![0x80]), Message::Have(0)] {
        let data = b"payload supplied after metadata";
        let info = encode_to_vec(&dict(vec![
            (b"name", bytes("payload")),
            (b"length", int(data.len() as i64)),
            (b"piece length", int(BLOCK_LEN.into())),
            (b"pieces", bytes(Sha1::digest(data))),
        ]));
        let hash = crate::InfoHash::v1(Sha1::digest(&info));
        let mut host = StdHost::new();
        let addr = host.listen_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let temp = TestDir::new(addr.port());
        let mut cfg = EngineConfig {
            listen_port: addr.port(),
            dht_enabled: false,
            lsd_enabled: false,
            ..Default::default()
        };
        cfg.session.use_default_trackers = false;
        let mut engine = Engine::new(host, cfg);
        engine
            .add_magnet(
                &format!("magnet:?xt=urn:btih:{}", hash.to_hex()),
                temp.0.to_str().unwrap(),
            )
            .unwrap();
        engine.start(&hash).unwrap();
        let seed = std::thread::spawn(move || {
            let mut ext = ExtHandshake::default();
            ext.m.insert("ut_metadata".into(), 7);
            let mut stream = connect(
                addr,
                hash.as_bytes().try_into().unwrap(),
                1,
                &[
                    first,
                    Message::Extended {
                        id: 0,
                        payload: ext.encode(),
                    },
                ],
            );
            let mut local_id = None;
            loop {
                match receive(&mut stream) {
                    Message::Extended { id: 0, payload } => {
                        local_id = ExtHandshake::parse(&payload)
                            .unwrap()
                            .m
                            .get("ut_metadata")
                            .copied()
                    }
                    Message::Extended { id: 7, payload } => {
                        assert_eq!(
                            MetadataMsg::parse(&payload).unwrap(),
                            MetadataMsg::Request { piece: 0 }
                        );
                        stream
                            .write_all(
                                &Message::Extended {
                                    id: local_id.unwrap(),
                                    payload: MetadataMsg::Data {
                                        piece: 0,
                                        total_size: info.len() as u32,
                                        data: info.clone(),
                                    }
                                    .encode(),
                                }
                                .encode(),
                            )
                            .unwrap();
                    }
                    Message::Interested => stream.write_all(&Message::Unchoke.encode()).unwrap(),
                    Message::Request {
                        index,
                        begin,
                        length,
                    } => {
                        assert_eq!((index, begin, length), (0, 0, data.len() as u32));
                        stream
                            .write_all(
                                &Message::Piece {
                                    index,
                                    begin,
                                    data: data.to_vec(),
                                }
                                .encode(),
                            )
                            .unwrap();
                    }
                    Message::Have(0) => break,
                    _ => {}
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !seed.is_finished() {
            assert!(Instant::now() < deadline, "magnet transfer timed out");
            engine.tick().unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
        seed.join().unwrap();
        assert!(engine.is_complete(&hash));
        let report = engine.swarm_report(&hash).unwrap();
        assert_eq!(report.manual.connected, 1);
        assert_eq!(report.total_size, data.len() as u64);
        assert!(report.first_handshake_ms.unwrap() <= report.first_verified_ms.unwrap());
        assert_eq!(std::fs::read(temp.0.join("payload")).unwrap(), data);
    }
}
