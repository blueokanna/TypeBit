#![cfg(feature = "std")]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use typebit::links::{parse_link, ContentFamily, ContentId, DownloadLink};
use typebit::transfer::Kubo;

#[test]
#[ignore = "run python tests/kubo_network.py with TYPEBIT_KUBO set"]
fn kubo_dht_unixfs() {
    let env = |key| std::env::var(key).unwrap();
    let binary = PathBuf::from(env("TYPEBIT_KUBO"));
    let node =
        |key| Kubo::new(&binary, env(key).parse().unwrap(), Duration::from_secs(20)).unwrap();
    let seed = node("TYPEBIT_SEED_RPC");
    let reader = node("TYPEBIT_READER_RPC");
    let seed_id = env("TYPEBIT_SEED_ID");
    let root = PathBuf::from(env("TYPEBIT_KUBO_TEST_DIR"));
    let tree = root.join("tree");
    fs::create_dir_all(tree.join("nested")).unwrap();
    let mut state = 1997u32;
    let payload: Vec<u8> = (0..2_000_003)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as u8
        })
        .collect();
    fs::write(tree.join("nested/a #%.bin"), &payload).unwrap();
    fs::write(tree.join(".hidden"), b"nested directory fixture").unwrap();
    fs::create_dir(tree.join("empty")).unwrap();
    let dag = seed.add(&tree).unwrap();
    assert_eq!(seed.add(&tree).unwrap(), dag);
    seed.provide(&dag).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if reader.find_providers(&dag, 1).unwrap().contains(&seed_id) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "seed missing from independent DHT lookup"
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    let DownloadLink::Ipfs(file) =
        parse_link(&format!("ipfs://{}/nested/a%20%23%25.bin", dag.cid)).unwrap()
    else {
        unreachable!()
    };
    let mut received = Vec::new();
    assert_eq!(
        reader.read_file(&file, &mut received).unwrap(),
        payload.len() as u64
    );
    assert_eq!(received, payload);
    let file_root = reader.resolve(&file).unwrap();
    assert_ne!(file_root.cid, dag.cid);
    let block = std::process::Command::new(&binary)
        .args([
            &format!(
                "--api=/ip4/127.0.0.1/tcp/{}",
                env("TYPEBIT_READER_RPC").split(':').next_back().unwrap()
            ),
            "block",
            "get",
            &file_root.cid,
        ])
        .output()
        .unwrap();
    assert!(block.status.success());
    file_root.verify_root_block(&block.stdout).unwrap();
    assert!(file_root.verify_root_block(&payload).is_err());
    assert_eq!(reader.pin(&dag).unwrap(), dag);
    reader.provide(&dag).unwrap();
    let extracted = reader.get(&dag, &root.join("copy")).unwrap();
    assert_eq!(
        fs::read(extracted.join("nested/a #%.bin")).unwrap(),
        payload
    );
    assert_eq!(
        fs::read(extracted.join(".hidden")).unwrap(),
        b"nested directory fixture"
    );
    assert!(extracted.join("empty").is_dir());
    assert!(reader.get(&dag, &root.join("copy")).is_err());
    let mut car = fs::File::create_new(root.join("export.car")).unwrap();
    let car_bytes = reader.export_car(&dag, &mut car).unwrap();
    let name = seed.publish_name(&dag, "self").unwrap();
    let DownloadLink::Ipfs(named) =
        parse_link(&format!("ipns://{}/nested/a%20%23%25.bin", name.cid)).unwrap()
    else {
        unreachable!()
    };
    assert_eq!(reader.resolve(&named).unwrap(), file_root);
    fs::write(root.join("verified-cid"), &dag.cid).unwrap();
    eprintln!(
        "Kubo root {}. DHT provider {seed_id}. UnixFS payload {} bytes. CAR {} bytes. IPNS {}.",
        dag.cid,
        received.len(),
        car_bytes,
        named.cid
    );
}

#[test]
#[ignore = "run python tests/kubo_network.py --public-read"]
fn kubo_public_read() {
    let exe = PathBuf::from(std::env::var_os("TYPEBIT_KUBO").unwrap());
    let api = std::env::var("TYPEBIT_READER_RPC")
        .unwrap()
        .parse()
        .unwrap();
    let node = Kubo::new(&exe, api, Duration::from_secs(60)).unwrap();
    let name = typebit::links::IpfsLink::from_name("docs.ipfs.tech").unwrap();
    let root = node.resolve(&name).unwrap();
    let providers = node.find_providers(&root, 1).unwrap();
    assert!(!providers.is_empty());
    let mut file = root.clone();
    file.sub_path = Some("index.html".into());
    let mut html = Vec::new();
    let count = node.read_file(&file, &mut html).unwrap();
    assert!(html.windows(5).any(|w| w.eq_ignore_ascii_case(b"<html")));
    eprintln!(
        "docs.ipfs.tech root {}, provider {}, index.html {count} bytes, SHA-256 {:02x?}",
        root.cid,
        providers[0],
        typebit::crypto::Sha256::digest(&html)
    );
}

#[test]
#[ignore = "requires TYPEBIT_CURL"]
fn direct_wrapped_http_checks_payload_and_digest() {
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use typebit::crypto::{base64_encode, Variant};
    let curl = std::env::var("TYPEBIT_CURL").unwrap();
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/file", server.local_addr().unwrap());
    let uri = format!(
        "thunder://{}",
        base64_encode(format!("AA{url}ZZ").as_bytes(), Variant::Standard)
    );
    let DownloadLink::Thunder(mut source) = parse_link(&uri).unwrap() else {
        unreachable!()
    };
    let thread = std::thread::spawn(move || {
        for _ in 0..2 {
            let (mut sock, _) = server.accept().unwrap();
            let mut line = String::new();
            BufReader::new(&sock).read_line(&mut line).unwrap();
            assert!(line.starts_with("GET /file "));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc")
                .unwrap();
        }
    });
    source.expected = Some(ContentId::digest_of(ContentFamily::Sha256, b"abc"));
    let mut received = Vec::new();
    source
        .download_to(Path::new(&curl), Duration::from_secs(5), &mut received)
        .unwrap();
    assert_eq!(received, b"abc");
    source.expected = Some(ContentId::digest_of(ContentFamily::Sha256, b"bad"));
    assert!(source
        .download_to(Path::new(&curl), Duration::from_secs(5), &mut Vec::new())
        .is_err());
    thread.join().unwrap();
}

#[test]
#[ignore = "run python tests/direct_sources.py"]
fn direct_https_ftp_and_wrappers() {
    use typebit::crypto::{base64_encode, Variant};
    let curl = PathBuf::from(std::env::var("TYPEBIT_CURL").unwrap());
    let https = std::env::var("TYPEBIT_HTTPS").unwrap();
    let ftp = std::env::var("TYPEBIT_FTP").unwrap();
    let expected: Vec<_> = (0..251u8).cycle().take(251 * 2501).collect();
    let base = https.strip_suffix("/dir/data.bin").unwrap();
    for path in ["/missing", "/redirect-without-location", "/partial"] {
        let link = parse_link(&format!("{base}{path}")).unwrap();
        assert!(
            link.url_source()
                .unwrap()
                .download_to(&curl, Duration::from_secs(10), &mut Vec::new())
                .is_err(),
            "{path}"
        );
    }
    let mut wrong_size = parse_link(&format!("{base}/oversized"))
        .unwrap()
        .url_source()
        .unwrap()
        .clone();
    wrong_size.expected = Some(ContentId::Sha256([0; 32], 1));
    let mut rejected = Vec::new();
    assert!(wrong_size
        .download_to(&curl, Duration::from_secs(10), &mut rejected)
        .is_err());
    assert!(rejected.len() <= 1);
    let wrap = |text: &str| base64_encode(text.as_bytes(), Variant::Standard);
    for uri in [
        format!("{base}/redirect"),
        format!("qqdl://{}", wrap(&https)),
        format!(
            "flashget://{}&1926",
            wrap(&format!("[FLASHGET]{ftp}[FLASHGET]"))
        ),
        https,
        ftp,
    ] {
        let link = parse_link(&uri).unwrap();
        let mut source = link.url_source().unwrap().clone();
        source.expected = Some(ContentId::digest_of(ContentFamily::Sha256, &expected));
        let mut body = Vec::new();
        assert_eq!(
            source
                .download_to(&curl, Duration::from_secs(10), &mut body)
                .unwrap(),
            expected.len() as u64
        );
        assert_eq!(body, expected);
    }
}
