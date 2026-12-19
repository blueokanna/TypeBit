//! Torrent metainfo: v1 (BEP-3), v2 (BEP-52) and hybrid parsing.
//!
//! Also provides the canonical per-piece layout (v1 pieces may cross file
//! boundaries; v2 pieces never do) and per-piece hash verification.

use crate::bencode::{bytes, dict, int};
use crate::bencode::{BVal, Parser};
use crate::consts::BLOCK_LEN;
use crate::crypto::{Sha1, Sha256};
use crate::error::{Error, Result};
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Upper bound on the number of pieces in one torrent. Keeps the in-memory
/// piece-hash table and the piece bitfield bounded against hostile
/// metainfo (≈4M pieces ≈ 80 MiB of v1 hashes).
pub const MAX_PIECES: u32 = 4_000_000;
/// Upper bound on the total declared size of one torrent (1 TiB). Prevents
/// absurd preallocation / disk-cache growth from hostile metainfo.
pub const MAX_TOTAL_SIZE: u64 = 1 << 40;
/// Upper bound on the number of files in one torrent (prevents a hostile
/// file tree of countless empty files from exhausting memory).
pub const MAX_FILES: usize = 100_000;

/// A torrent identity: 20 bytes for v1, 32 bytes for v2/hybrid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct InfoHash {
    bytes: [u8; 32],
    len: u8,
}

impl InfoHash {
    /// v1 infohash (20 bytes).
    pub fn v1(h: [u8; 20]) -> Self {
        let mut bytes = [0u8; 32];
        bytes[..20].copy_from_slice(&h);
        InfoHash { bytes, len: 20 }
    }
    /// v2 infohash (32 bytes).
    pub fn v2(h: [u8; 32]) -> Self {
        InfoHash { bytes: h, len: 32 }
    }
    /// Raw bytes (20 or 32).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    /// Byte length.
    pub fn len(&self) -> usize {
        self.len as usize
    }
    /// True when the hash is all-zero (unset placeholder).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// True for v1 (20-byte) hashes.
    pub fn is_v1(&self) -> bool {
        self.len == 20
    }
    /// True for v2 (32-byte) hashes.
    pub fn is_v2(&self) -> bool {
        self.len == 32
    }
    /// Full 32-byte backing array (zero-padded for v1).
    pub fn full(&self) -> [u8; 32] {
        self.bytes
    }
    /// Hex encoding (allocating).
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(self.len as usize * 2);
        for &b in self.as_bytes() {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 15) as usize] as char);
        }
        s
    }
    /// A tracker-free TypeBit URI containing the full swarm identity.
    pub fn to_typebit_uri(&self) -> String {
        format!("typebit://{}", self.to_hex())
    }
    /// Parse 40-hex (v1) or 64-hex (v2) string.
    pub fn from_hex(s: &str) -> Result<InfoHash> {
        match s.len() {
            40 => {
                let mut h = [0u8; 20];
                hex_decode_into(s, &mut h)?;
                Ok(InfoHash::v1(h))
            }
            64 => {
                let mut h = [0u8; 32];
                hex_decode_into(s, &mut h)?;
                Ok(InfoHash::v2(h))
            }
            _ => Err(Error::Magnet),
        }
    }
    /// Parse a `btmh` multihash (`1220` + 64 hex) as used in magnet links.
    pub fn from_multihash(s: &str) -> Result<InfoHash> {
        match s.len() {
            68 => Self::from_hex(s.strip_prefix("1220").ok_or(Error::Magnet)?),
            64 => Self::from_hex(s),
            _ => Err(Error::Magnet),
        }
    }
}

fn hex_decode_into(s: &str, out: &mut [u8]) -> Result<()> {
    let bytes = s.as_bytes();
    if bytes.len() != out.len() * 2 {
        return Err(Error::Magnet);
    }
    for (i, o) in out.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or(Error::Magnet)?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or(Error::Magnet)?;
        *o = (hi << 4) | lo;
    }
    Ok(())
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Torrent version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorrentKind {
    /// v1 only.
    V1,
    /// v2 only.
    V2,
    /// Hybrid (v1 + v2).
    Hybrid,
}

/// A single file inside a torrent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Path components (bytes; directories then file name).
    pub path: Vec<Vec<u8>>,
    /// Size in bytes.
    pub length: u64,
    /// v2 per-file Merkle root over 16 KiB blocks (BEP-52).
    pub root: Option<[u8; 32]>,
}

impl FileEntry {
    /// Lossy UTF-8 display path joined with '/'.
    pub fn display_path(&self) -> String {
        let mut s = String::new();
        for (i, c) in self.path.iter().enumerate() {
            if i > 0 {
                s.push('/');
            }
            s.push_str(&String::from_utf8_lossy(c));
        }
        s
    }
}

/// A fully parsed torrent.
#[derive(Debug, Clone)]
pub struct Torrent {
    /// Display name.
    pub name: String,
    /// Piece size in bytes (power of two for v2).
    pub piece_length: u32,
    /// Total payload size.
    pub total_size: u64,
    /// File list (single-file torrents have one entry).
    pub files: Vec<FileEntry>,
    /// Kind.
    pub kind: TorrentKind,
    /// The infohash used on the wire (v1: 20B, v2/hybrid: 32B).
    pub info_hash: InfoHash,
    /// v1 per-piece SHA-1 (only for V1/Hybrid).
    pub v1_hashes: Option<Vec<[u8; 20]>>,
    /// v2 per-piece SHA-256 (only for V2/Hybrid), from the piece layer.
    pub v2_hashes: Option<Vec<[u8; 32]>>,
    /// Single announce URL (may be empty).
    pub announce: Option<Vec<u8>>,
    /// Tracker tiers (`announce-list`).
    pub announce_list: Vec<Vec<Vec<u8>>>,
    /// Web seeds (`url-list` / `httpseeds`).
    pub web_seeds: Vec<Vec<u8>>,
    /// DHT enabled (`nodes` in torrent or default).
    pub private: bool,
    /// BEP-52 piece layers: file pieces-root → per-piece hashes.
    pub piece_layers: Vec<(InfoHash, Vec<[u8; 32]>)>,
    /// Raw bencoded `info` dictionary (infohash source).
    pub info_raw: Vec<u8>,
    /// Comment.
    pub comment: Option<Vec<u8>>,
    /// `created by` string.
    pub created_by: Option<Vec<u8>>,
    /// Creation epoch seconds.
    pub creation_date: Option<i64>,
}

/// One piece's placement in the file layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PieceInfo {
    /// File index.
    pub file: u32,
    /// Offset inside that file.
    pub offset: u64,
    /// Piece length in bytes.
    pub len: u32,
}

impl Torrent {
    pub(crate) fn validate_layout(&self) -> Result<()> {
        if !(1..=1 << 26).contains(&self.piece_length)
            || self.files.len() > MAX_FILES
            || payload_size(&self.files)? != self.total_size
        {
            return Err(Error::MetaInfo);
        }
        let count = match self.kind {
            TorrentKind::V1 => self.total_size.div_ceil(self.piece_length.into()),
            _ => {
                if !self.piece_length.is_power_of_two() || self.piece_length < BLOCK_LEN {
                    return Err(Error::MetaInfo);
                }
                self.files
                    .iter()
                    .map(|f| f.length.div_ceil(self.piece_length.into()))
                    .sum()
            }
        };
        if count > MAX_PIECES.into()
            || (self.kind != TorrentKind::V2
                && self.v1_hashes.as_ref().map(Vec::len) != Some(count as usize))
            || (self.kind != TorrentKind::V1
                && self.v2_hashes.as_ref().map(Vec::len) != Some(count as usize))
        {
            return Err(Error::MetaInfo);
        }
        let mut paths = alloc::collections::BTreeSet::new();
        for f in &self.files {
            if f.path.is_empty() || f.path.iter().any(|part| sanitize_component(part) != *part) {
                return Err(Error::MetaInfo);
            }
            if !paths.insert(f.display_path().to_lowercase()) {
                return Err(Error::MetaInfo);
            }
        }
        for path in &paths {
            if path
                .match_indices('/')
                .any(|(i, _)| paths.contains(&path[..i]))
            {
                return Err(Error::MetaInfo);
            }
        }
        Ok(())
    }

    /// Parse a `.torrent` file from bytes.
    pub fn from_bytes(data: &[u8]) -> Result<Torrent> {
        Self::parse_with_layers(data, Vec::new(), None)
    }

    fn parse_with_layers(
        data: &[u8],
        supplied: Vec<(InfoHash, Vec<[u8; 32]>)>,
        swarm: Option<InfoHash>,
    ) -> Result<Torrent> {
        let root = BVal::parse(data)?;
        let dict = root.as_dict().ok_or(Error::MetaInfo)?;

        let info = dict.get(&b"info"[..]).ok_or(Error::MetaInfo)?;
        // capture raw info bytes for infohash
        let info_raw = capture_info_raw(data)?;

        let info_dict = info.as_dict().ok_or(Error::MetaInfo)?;

        let meta_version = info_dict
            .get(&b"meta version"[..])
            .and_then(|v| v.as_int())
            .unwrap_or(1);

        // A btih-only hybrid magnet uses the v1 layout and SHA-1 pieces
        // from the same authenticated info dictionary.
        let meta_version = if meta_version == 2 && swarm.is_some_and(|h| h.is_v1()) {
            1
        } else {
            meta_version
        };

        let name = info_dict
            .get(&b"name"[..])
            .and_then(|v| v.as_bytes())
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();

        let piece_length = u32::try_from(
            info_dict
                .get(&b"piece length"[..])
                .and_then(|v| v.as_int())
                .ok_or(Error::MetaInfo)?,
        )
        .map_err(|_| Error::MetaInfo)?;
        if !(1..=1 << 26).contains(&piece_length) || !matches!(meta_version, 1 | 2) {
            return Err(Error::MetaInfo);
        }

        // v2 piece length must be a power of two in [2^14, 2^26]
        if meta_version == 2
            && (!piece_length.is_power_of_two()
                || !(14..=26).contains(&piece_length.trailing_zeros()))
        {
            return Err(Error::MetaInfo);
        }

        // files
        let (files, v1_hashes, v2_hashes, piece_layers, total) = if meta_version == 1 {
            let single = info_dict.get(&b"length"[..]).and_then(|v| v.as_int());
            let files = if let Some(len) = single {
                if len < 0 {
                    return Err(Error::MetaInfo);
                }
                let path = vec![sanitize_component(
                    info_dict
                        .get(&b"name.utf-8"[..])
                        .or_else(|| info_dict.get(&b"name"[..]))
                        .and_then(|v| v.as_bytes())
                        .unwrap_or(&[]),
                )];
                vec![FileEntry {
                    path,
                    length: len as u64,
                    root: None,
                }]
            } else {
                let list = info_dict
                    .get(&b"files"[..])
                    .and_then(|v| v.as_list())
                    .ok_or(Error::MetaInfo)?;
                let mut out = Vec::new();
                for f in list {
                    let fd = f.as_dict().ok_or(Error::MetaInfo)?;
                    let len = fd
                        .get(&b"length"[..])
                        .and_then(|v| v.as_int())
                        .ok_or(Error::MetaInfo)?;
                    if len < 0 {
                        return Err(Error::MetaInfo);
                    }
                    let path = fd
                        .get(&b"path.utf-8"[..])
                        .or_else(|| fd.get(&b"path"[..]))
                        .and_then(|v| v.as_list())
                        .ok_or(Error::MetaInfo)?;
                    let mut comps = Vec::new();
                    for c in path {
                        comps.push(sanitize_component(c.as_bytes().ok_or(Error::MetaInfo)?));
                    }
                    if comps.is_empty() {
                        return Err(Error::MetaInfo);
                    }
                    if out.len() >= MAX_FILES {
                        return Err(Error::TooLarge);
                    }
                    out.push(FileEntry {
                        path: comps,
                        length: len as u64,
                        root: None,
                    });
                }
                out
            };
            let pieces = info_dict
                .get(&b"pieces"[..])
                .and_then(|v| v.as_bytes())
                .ok_or(Error::MetaInfo)?;
            if pieces.len() % 20 != 0 || pieces.len() / 20 > MAX_PIECES as usize {
                return Err(Error::MetaInfo);
            }
            let mut hashes = Vec::with_capacity(pieces.len() / 20);
            for c in pieces.as_chunks::<20>().0 {
                let mut h = [0u8; 20];
                h.copy_from_slice(c);
                hashes.push(h);
            }
            let total = payload_size(&files)?;
            if total.div_ceil(piece_length as u64) != hashes.len() as u64 {
                return Err(Error::MetaInfo);
            }
            (files, Some(hashes), None, Vec::new(), total)
        } else {
            // v2 / hybrid
            let tree = info_dict
                .get(&b"file tree"[..])
                .and_then(|v| v.as_dict())
                .ok_or(Error::MetaInfo)?;
            let mut files = Vec::new();
            parse_v2_tree(tree, &mut Vec::new(), &mut files)?;
            if files.len() > MAX_FILES {
                return Err(Error::TooLarge);
            }
            let total = payload_size(&files)?;
            // piece layers
            let mut piece_layers = supplied;
            if let Some(pl) = dict.get(&b"piece layers"[..]).and_then(|v| v.as_dict()) {
                for (root_bytes, hashes) in pl {
                    let mut root = [0u8; 32];
                    if root_bytes.len() != 32 {
                        return Err(Error::MetaInfo);
                    }
                    root.copy_from_slice(root_bytes);
                    let hb = hashes.as_bytes().ok_or(Error::MetaInfo)?;
                    if hb.len() % 32 != 0 || hb.len() / 32 > MAX_PIECES as usize {
                        return Err(Error::MetaInfo);
                    }
                    let mut hs = Vec::with_capacity(hb.len() / 32);
                    for c in hb.as_chunks::<32>().0 {
                        let mut h = [0u8; 32];
                        h.copy_from_slice(c);
                        hs.push(h);
                    }
                    piece_layers.push((InfoHash::v2(root), hs));
                }
            }
            // build per-file piece hash lists from the piece layer
            let v2_hashes = build_v2_piece_hashes(&files, piece_length, &piece_layers)?;
            // v1 pieces (hybrid)
            let v1_hashes =
                if let Some(pieces) = info_dict.get(&b"pieces"[..]).and_then(|v| v.as_bytes()) {
                    if pieces.len() != v2_hashes.len() * 20 {
                        return Err(Error::MetaInfo);
                    }
                    let mut hs = Vec::with_capacity(pieces.len() / 20);
                    for c in pieces.as_chunks::<20>().0 {
                        let mut h = [0u8; 20];
                        h.copy_from_slice(c);
                        hs.push(h);
                    }
                    Some(hs)
                } else {
                    None
                };
            (files, v1_hashes, Some(v2_hashes), piece_layers, total)
        };

        let kind = match (meta_version, v1_hashes.is_some()) {
            (1, _) => TorrentKind::V1,
            (2, true) => TorrentKind::Hybrid,
            (2, false) => TorrentKind::V2,
            _ => return Err(Error::MetaInfo),
        };

        let info_hash = if kind == TorrentKind::V1 {
            InfoHash::v1(Sha1::digest(&info_raw))
        } else {
            InfoHash::v2(Sha256::digest(&info_raw))
        };
        if swarm.is_some_and(|expected| expected != info_hash) {
            return Err(Error::HashMismatch);
        }

        let announce = dict
            .get(&b"announce"[..])
            .and_then(|v| v.as_bytes())
            .map(|b| b.to_vec());
        let mut announce_list = Vec::new();
        if let Some(tiers) = dict.get(&b"announce-list"[..]).and_then(|v| v.as_list()) {
            for t in tiers {
                if let Some(list) = t.as_list() {
                    let mut tier = Vec::new();
                    for u in list {
                        if let Some(b) = u.as_bytes() {
                            tier.push(b.to_vec());
                        }
                    }
                    if !tier.is_empty() {
                        announce_list.push(tier);
                    }
                }
            }
        }
        let mut web_seeds = Vec::new();
        if let Some(url) = dict.get(&b"url-list"[..]).and_then(|v| v.as_bytes()) {
            web_seeds.push(url.to_vec());
        } else if let Some(ul) = dict.get(&b"url-list"[..]).and_then(|v| v.as_list()) {
            for u in ul {
                if let Some(b) = u.as_bytes() {
                    web_seeds.push(b.to_vec());
                }
            }
        } else if let Some(hs) = dict.get(&b"httpseeds"[..]).and_then(|v| v.as_list()) {
            for u in hs {
                if let Some(b) = u.as_bytes() {
                    web_seeds.push(b.to_vec());
                }
            }
        }

        let private = info_dict
            .get(&b"private"[..])
            .and_then(|v| v.as_int())
            .unwrap_or(0)
            != 0;

        let torrent = Torrent {
            name,
            piece_length,
            total_size: total,
            files,
            kind,
            info_hash,
            v1_hashes,
            v2_hashes,
            announce,
            announce_list,
            web_seeds,
            private,
            piece_layers,
            info_raw,
            comment: dict
                .get(&b"comment"[..])
                .and_then(|v| v.as_bytes())
                .map(|b| b.to_vec()),
            created_by: dict
                .get(&b"created by"[..])
                .and_then(|v| v.as_bytes())
                .map(|b| b.to_vec()),
            creation_date: dict.get(&b"creation date"[..]).and_then(|v| v.as_int()),
        };
        torrent.validate_layout()?;
        Ok(torrent)
    }

    /// Number of pieces.
    pub fn piece_count(&self) -> u32 {
        match self.kind {
            TorrentKind::V1 => {
                let n = self.total_size.div_ceil(self.piece_length as u64);
                n as u32
            }
            _ => self.v2_hashes.as_ref().map(|h| h.len() as u32).unwrap_or(0),
        }
    }

    /// The hash expected for a piece (v1 or v2 depending on kind).
    pub fn piece_hash(&self, index: u32) -> Option<&[u8]> {
        let i = index as usize;
        match self.kind {
            TorrentKind::V1 => self
                .v1_hashes
                .as_ref()
                .and_then(|h| h.get(i))
                .map(|h| &h[..]),
            _ => self
                .v2_hashes
                .as_ref()
                .and_then(|h| h.get(i))
                .map(|h| &h[..]),
        }
    }

    /// Per-piece layout. v1: uniform except last; v2: never crosses files.
    pub fn piece_info(&self, index: u32) -> Result<PieceInfo> {
        let pl = self.piece_length as u64;
        match self.kind {
            TorrentKind::V1 => {
                let n = self.total_size.div_ceil(pl);
                if (index as u64) >= n {
                    return Err(Error::Range);
                }
                let start = (index as u64) * pl;
                let len = core::cmp::min(pl, self.total_size - start) as u32;
                // locate file
                let mut off = 0u64;
                for (fi, f) in self.files.iter().enumerate() {
                    if start < off + f.length {
                        return Ok(PieceInfo {
                            file: fi as u32,
                            offset: start - off,
                            len,
                        });
                    }
                    off += f.length;
                }
                Err(Error::Range)
            }
            _ => {
                let mut idx = 0u64;
                for (fi, f) in self.files.iter().enumerate() {
                    if f.length == 0 {
                        continue;
                    }
                    let np = f.length.div_ceil(pl);
                    if (index as u64) < idx + np {
                        let off = (index as u64 - idx) * pl;
                        let len = core::cmp::min(pl, f.length - off) as u32;
                        return Ok(PieceInfo {
                            file: fi as u32,
                            offset: off,
                            len,
                        });
                    }
                    idx += np;
                }
                Err(Error::Range)
            }
        }
    }

    /// Absolute payload offset of a piece's first byte.
    pub fn piece_abs_offset(&self, index: u32) -> Result<u64> {
        let pl = self.piece_length as u64;
        match self.kind {
            TorrentKind::V1 => Ok((index as u64) * pl),
            _ => {
                let mut idx = 0u64;
                for f in &self.files {
                    if f.length == 0 {
                        continue;
                    }
                    let np = f.length.div_ceil(pl);
                    if (index as u64) < idx + np {
                        let rel = index as u64 - idx;
                        return Ok(abs_file_offset(self, rel * pl, f));
                    }
                    idx += np;
                }
                Err(Error::Range)
            }
        }
    }

    /// Map an absolute payload offset to a (file index, file offset).
    pub fn locate_offset(&self, abs: u64) -> Result<(u32, u64)> {
        let mut off = 0u64;
        for (i, f) in self.files.iter().enumerate() {
            if abs < off + f.length {
                return Ok((i as u32, abs - off));
            }
            off += f.length;
        }
        Err(Error::Range)
    }

    /// Verify a piece's bytes against its expected hash.
    /// For v2, computes the piece's block Merkle root per BEP-52.
    pub fn verify_piece(&self, index: u32, data: &[u8]) -> Result<()> {
        let pi = self.piece_info(index)?;
        if data.len() != pi.len as usize {
            return Err(Error::Range);
        }
        let expect = self.piece_hash(index).ok_or(Error::Range)?;
        if !crate::verify::verify_piece(
            self.hash_kind_for_file(pi.file as usize),
            pi.len,
            data,
            expect,
        ) {
            return Err(Error::HashMismatch);
        }
        Ok(())
    }

    /// Piece indices touching each payload file in storage order.
    pub(crate) fn file_piece_ranges(&self) -> impl Iterator<Item = core::ops::Range<usize>> + '_ {
        let pl = self.piece_length as u64;
        self.files.iter().scan(0u64, move |offset, file| {
            let first = *offset / pl;
            *offset += file.length;
            let end = offset.div_ceil(pl);
            if self.kind != TorrentKind::V1 {
                *offset = end * pl;
            }
            Some(first as usize..if file.length == 0 { first } else { end } as usize)
        })
    }

    pub(crate) fn hash_kind_for_file(&self, file: usize) -> crate::verify::HashKind {
        if self.kind != TorrentKind::V1 && self.files[file].length > self.piece_length as u64 {
            crate::verify::HashKind::Sha256PieceLayer(self.piece_length / BLOCK_LEN)
        } else {
            self.kind.into()
        }
    }
}

fn payload_size(files: &[FileEntry]) -> Result<u64> {
    files.iter().try_fold(0u64, |sum, file| {
        sum.checked_add(file.length)
            .filter(|n| *n <= MAX_TOTAL_SIZE)
            .ok_or(Error::TooLarge)
    })
}

/// Absolute payload offset of a file-relative piece.
fn abs_file_offset(t: &Torrent, file_rel: u64, file: &FileEntry) -> u64 {
    let mut off = 0u64;
    for f in &t.files {
        if core::ptr::eq(f, file) {
            return off + file_rel;
        }
        off += f.length;
    }
    off
}

/// Walk the top-level dict of a raw `.torrent` and return the exact raw
/// bytes of the `info` value (the infohash preimage).
fn capture_info_raw(data: &[u8]) -> Result<Vec<u8>> {
    if data.first() != Some(&b'd') {
        return Err(Error::MetaInfo);
    }
    let mut p = Parser::new(data);
    p.pos = 1;
    loop {
        if *data.get(p.pos).ok_or(Error::MetaInfo)? == b'e' {
            return Err(Error::MetaInfo);
        }
        let key = match p.string() {
            Ok(BVal::Bytes(k)) => k,
            _ => return Err(Error::MetaInfo),
        };
        let val_start = p.pos;
        p.skip_value(0)?;
        let val_end = p.pos;
        if key == b"info" {
            return Ok(data[val_start..val_end].to_vec());
        }
    }
}

/// Sanitize one untrusted path component so a crafted torrent can never
/// write outside the save directory (CWE-22): neutralize path separators
/// (`/`, `\`) and Windows drive-letter / ADS colons (`:`) to `_`, and map
/// the empty, `.` and `..` components to a safe placeholder. Components are
/// rewritten, never dropped, so the file count and total size are preserved.
fn sanitize_component(c: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(c.len());
    for &b in c {
        out.push(match b {
            0..=31 | b'/' | b'\\' | b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*' => b'_',
            _ => b,
        });
    }
    while matches!(out.last(), Some(b'.' | b' ')) {
        out.pop();
    }
    if out.is_empty() {
        out.push(b'_');
    }
    let stem = out
        .split(|b| *b == b'.')
        .next()
        .unwrap_or_default()
        .trim_ascii_end();
    let upper = stem.to_ascii_uppercase();
    if matches!(
        upper.as_slice(),
        b"CON" | b"PRN" | b"AUX" | b"NUL" | b"CONIN$" | b"CONOUT$"
    ) || (upper.starts_with(b"COM") || upper.starts_with(b"LPT"))
        && matches!(&upper[3..], [b'0'..=b'9'] | [0xc2, 0xb9 | 0xb2 | 0xb3])
    {
        out.insert(0, b'_');
    }
    out
}

/// Recursively parse a v2 file tree dict.
pub(crate) fn parse_v2_tree(
    node: &BTreeMap<Vec<u8>, BVal>,
    prefix: &mut Vec<Vec<u8>>,
    out: &mut Vec<FileEntry>,
) -> Result<()> {
    for (name, v) in node {
        let d = v.as_dict().ok_or(Error::MetaInfo)?;
        let clean = sanitize_component(name);
        if let Some(file_meta) = d.get(&b""[..]) {
            if out.len() >= MAX_FILES || d.len() != 1 {
                return Err(Error::MetaInfo);
            }
            let meta = file_meta.as_dict().ok_or(Error::MetaInfo)?;
            let len = meta
                .get(&b"length"[..])
                .and_then(|x| x.as_int())
                .ok_or(Error::MetaInfo)?;
            if len < 0 {
                return Err(Error::MetaInfo);
            }
            let root = match meta.get(&b"pieces root"[..]).and_then(|x| x.as_bytes()) {
                Some(r) if r.len() == 32 => {
                    let mut rr = [0u8; 32];
                    rr.copy_from_slice(r);
                    Some(rr)
                }
                _ => None,
            };
            let mut path = prefix.clone();
            path.push(clean);
            out.push(FileEntry {
                path,
                length: len as u64,
                root,
            });
        } else {
            prefix.push(clean);
            parse_v2_tree(d, prefix, out)?;
            prefix.pop();
        }
    }
    Ok(())
}

/// Build the global v2 piece-hash list by concatenating each file's piece
/// hashes (from the piece layer) in file-tree order.
fn build_v2_piece_hashes(
    files: &[FileEntry],
    piece_length: u32,
    layers: &[(InfoHash, Vec<[u8; 32]>)],
) -> Result<Vec<[u8; 32]>> {
    let pl = piece_length as u64;
    let mut remaining: BTreeMap<_, _> = layers
        .iter()
        .map(|(root, hashes)| (root.full(), hashes))
        .collect();
    if remaining.len() != layers.len() {
        return Err(Error::MetaInfo);
    }
    let mut validated = BTreeMap::new();
    let mut pad = [0; 32];
    for _ in 0..(piece_length / BLOCK_LEN).trailing_zeros() {
        pad = Sha256::digest2(&pad, &pad);
    }
    let mut out = Vec::new();
    for f in files {
        if f.length == 0 {
            continue;
        }
        let root = f.root.ok_or(Error::MetaInfo)?;
        let count = f.length.div_ceil(pl);
        if count + out.len() as u64 > MAX_PIECES as u64 {
            return Err(Error::TooLarge);
        }
        if count == 1 {
            out.push(root);
            continue;
        }
        if let Some(hashes) = remaining.remove(&root) {
            if hashes.len() as u64 != count
                || padded_root(hashes.clone(), count.next_power_of_two() as usize, pad) != root
            {
                return Err(Error::MetaInfo);
            }
            validated.insert(root, hashes);
        }
        let hashes = validated
            .get(&root)
            .filter(|h| h.len() as u64 == count)
            .ok_or(Error::MetaInfo)?;
        out.extend_from_slice(hashes);
    }
    if !remaining.is_empty() {
        return Err(Error::MetaInfo);
    }
    Ok(out)
}

/// Reduce a BEP-52 tree at a given layer, padding missing subtrees at their own height.
pub(crate) fn padded_root(
    mut hashes: Vec<[u8; 32]>,
    mut width: usize,
    mut pad: [u8; 32],
) -> [u8; 32] {
    while width > 1 {
        if hashes.len() % 2 == 1 {
            hashes.push(pad);
        }
        for i in 0..hashes.len() / 2 {
            hashes[i] = Sha256::digest2(&hashes[i * 2], &hashes[i * 2 + 1]);
        }
        hashes.truncate(hashes.len() / 2);
        pad = Sha256::digest2(&pad, &pad);
        width /= 2;
    }
    hashes.first().copied().unwrap_or(pad)
}

/// Receipt batch Merkle root. A lone child is promoted unchanged.
pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    if leaves.is_empty() {
        return [0u8; 32];
    }
    let mut level: Vec<[u8; 32]> = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for c in level.chunks(2) {
            if c.len() == 2 {
                next.push(Sha256::digest2(&c[0], &c[1]));
            } else {
                next.push(c[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// Build a torrent from a metainfo-like info dict (used by tests/tools).
pub fn compute_v1_hashes(pieces: &[u8]) -> Result<Vec<[u8; 20]>> {
    if !pieces.len().is_multiple_of(20) {
        return Err(Error::MetaInfo);
    }
    let mut out = Vec::with_capacity(pieces.len() / 20);
    for c in pieces.as_chunks::<20>().0 {
        let mut h = [0u8; 20];
        h.copy_from_slice(c);
        out.push(h);
    }
    Ok(out)
}

impl Torrent {
    /// Construct a torrent from a raw bencoded `info` dictionary (fetched
    /// from peers via BEP-9 metadata exchange).
    pub fn from_info(info_raw: &[u8]) -> Result<Torrent> {
        Self::from_info_and_layers(info_raw, Vec::new(), None)
    }

    pub(crate) fn from_info_and_layers(
        info_raw: &[u8],
        layers: Vec<(InfoHash, Vec<[u8; 32]>)>,
        swarm: Option<InfoHash>,
    ) -> Result<Torrent> {
        let mut wrapper = Vec::with_capacity(info_raw.len() + 8);
        wrapper.extend_from_slice(b"d4:info");
        wrapper.extend_from_slice(info_raw);
        wrapper.push(b'e');
        Torrent::parse_with_layers(&wrapper, layers, swarm)
    }

    /// A zero-content placeholder used before metadata arrives (keeps the
    /// scheduler and monitors constructible).
    pub fn empty_placeholder() -> Torrent {
        let info = dict(vec![
            (b"name", bytes("metadata")),
            (b"piece length", int(16384)),
            (b"pieces", bytes(Vec::new())),
            (b"length", int(0)),
        ]);
        let t = dict(vec![(b"info", info)]);
        let mut data = Vec::new();
        t.encode(&mut data);
        Torrent::from_bytes(&data).unwrap_or_else(|_| panic!("placeholder torrent must parse"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::{bytes, dict, int, list};

    fn build_v1_torrent() -> Vec<u8> {
        let info = dict(vec![
            (b"name", bytes("hello.txt")),
            (b"piece length", int(16 * 1024)),
            (b"pieces", bytes(vec![0u8; 40])), // 2 pieces
            (b"length", int(32768)),
        ]);
        let t = dict(vec![
            (b"announce", bytes("http://t.example/announce")),
            (b"info", info),
        ]);
        let mut out = Vec::new();
        t.encode(&mut out);
        out
    }

    #[test]
    fn parse_v1_single_file() {
        let data = build_v1_torrent();
        let t = Torrent::from_bytes(&data).unwrap();
        assert_eq!(t.kind, TorrentKind::V1);
        assert_eq!(t.name, "hello.txt");
        assert_eq!(t.piece_count(), 2);
        assert_eq!(t.total_size, 32768);
        assert_eq!(t.files.len(), 1);
        assert!(t.info_hash.is_v1());
        let pi = t.piece_info(0).unwrap();
        assert_eq!(pi.file, 0);
        assert_eq!(pi.offset, 0);
        assert_eq!(pi.len, 16384);
        let pi = t.piece_info(1).unwrap();
        assert_eq!(pi.len, 16384);
    }

    #[test]
    fn path_components_are_sanitized_against_traversal() {
        // A crafted multi-file torrent whose paths try to escape the save
        // dir: parent traversal, drive letters and embedded separators/ADS.
        let info = dict(vec![
            (b"name", bytes("root")),
            (b"piece length", int(16 * 1024)),
            (b"pieces", bytes(vec![0u8; 20])),
            (
                b"files",
                list(vec![
                    dict(vec![
                        (b"length", int(1000)),
                        (
                            b"path",
                            list(vec![
                                bytes(".."),
                                bytes(".."),
                                bytes("Windows"),
                                bytes("evil.dll"),
                            ]),
                        ),
                    ]),
                    dict(vec![
                        (b"length", int(2000)),
                        (
                            b"path",
                            list(vec![bytes("C:"), bytes("Users"), bytes("a.txt")]),
                        ),
                    ]),
                    dict(vec![
                        (b"length", int(3000)),
                        (
                            b"path",
                            list(vec![bytes("dir/sub"), bytes("f:stream"), bytes("ok.bin")]),
                        ),
                    ]),
                ]),
            ),
        ]);
        let t = dict(vec![
            (b"announce", bytes("http://t.example/announce")),
            (b"info", info),
        ]);
        let mut data = Vec::new();
        t.encode(&mut data);
        let tor = Torrent::from_bytes(&data).expect("parse");
        assert_eq!(tor.files.len(), 3);

        // `..` / `.` are neutralized; nothing may climb above the save dir.
        assert_eq!(
            tor.files[0].path[0],
            b"_".to_vec(),
            "parent climb neutralized"
        );
        assert!(tor.files[0].path.iter().all(|c| c != b".." && c != b"."));

        // Drive-letter / ADS colons are neutralized on every platform.
        assert_eq!(
            tor.files[1].path[0],
            b"C_".to_vec(),
            "drive colon neutralized"
        );
        assert!(
            tor.files[1].path.iter().all(|c| !c.contains(&b':')),
            "no component contains a colon"
        );

        // Embedded separators are flattened into single safe components.
        assert_eq!(tor.files[2].path[0], b"dir_sub".to_vec());
        assert_eq!(tor.files[2].path[1], b"f_stream".to_vec());
        assert_eq!(tor.files[2].path[2], b"ok.bin".to_vec());
        assert!(
            tor.files[2]
                .path
                .iter()
                .all(|c| !c.contains(&b'/') && !c.contains(&b'\\') && !c.contains(&b':')),
            "no component carries a separator or colon"
        );
    }

    #[test]
    fn verify_piece_v1() {
        // build a torrent whose v1 piece hashes match real piece data
        let piece_data: Vec<u8> = (0..16384).map(|i| (i % 251) as u8).collect();
        let mut pieces = Vec::new();
        pieces.extend_from_slice(&crate::crypto::Sha1::digest(&piece_data));
        pieces.extend_from_slice(&crate::crypto::Sha1::digest(&piece_data));
        let info = dict(vec![
            (b"name", bytes("hello.txt")),
            (b"piece length", int(16 * 1024)),
            (b"pieces", bytes(pieces)),
            (b"length", int(32768)),
        ]);
        let t = dict(vec![
            (b"announce", bytes("http://t.example/announce")),
            (b"info", info),
        ]);
        let mut data = Vec::new();
        t.encode(&mut data);
        let tor = Torrent::from_bytes(&data).unwrap();
        assert!(tor.verify_piece(0, &piece_data).is_ok());
        let mut bad = piece_data.clone();
        bad[0] ^= 0xff;
        assert!(tor.verify_piece(0, &bad).is_err());
    }

    #[test]
    fn v2_layout_does_not_cross_files() {
        // two files: 10KiB and 30KiB, piece 16KiB → file0:1 piece(10KiB), file1:2 pieces(16+14KiB)
        let first = vec![3; 10240];
        let second = vec![4; 30720];
        let leaves: Vec<_> = second.chunks(16384).map(Sha256::digest).collect();
        let root = Sha256::digest2(&leaves[0], &leaves[1]);
        let info = dict(vec![
            (b"name", bytes("dir")),
            (b"meta version", int(2)),
            (b"piece length", int(16384)),
            (
                b"file tree",
                dict(vec![
                    (
                        b"a.bin",
                        dict(vec![(
                            b"",
                            dict(vec![
                                (b"length", int(10240)),
                                (b"pieces root", bytes(Sha256::digest(&first))),
                            ]),
                        )]),
                    ),
                    (
                        b"b.bin",
                        dict(vec![(
                            b"",
                            dict(vec![(b"length", int(30720)), (b"pieces root", bytes(root))]),
                        )]),
                    ),
                ]),
            ),
        ]);
        let mut piece_layers = alloc::collections::BTreeMap::new();
        piece_layers.insert(root.to_vec(), bytes(leaves.concat()));
        let t = dict(vec![
            (b"announce", bytes("http://t.example/announce")),
            (b"info", info),
            (b"piece layers", BVal::Dict(piece_layers)),
        ]);
        let mut data = Vec::new();
        t.encode(&mut data);
        let tor = Torrent::from_bytes(&data).unwrap();
        assert_eq!(tor.kind, TorrentKind::V2);
        assert!(tor.info_hash.is_v2());
        assert_eq!(tor.piece_count(), 3);
        let p0 = tor.piece_info(0).unwrap();
        assert_eq!((p0.file, p0.len), (0, 10240));
        let p1 = tor.piece_info(1).unwrap();
        assert_eq!((p1.file, p1.len), (1, 16384));
        let p2 = tor.piece_info(2).unwrap();
        assert_eq!((p2.file, p2.len), (1, 14336));
        tor.verify_piece(0, &first).unwrap();
        tor.verify_piece(1, &second[..16384]).unwrap();
        tor.verify_piece(2, &second[16384..]).unwrap();
        let pos = data.windows(64).position(|w| w == leaves.concat()).unwrap();
        data[pos] ^= 1;
        assert!(Torrent::from_bytes(&data).is_err());
    }
}
