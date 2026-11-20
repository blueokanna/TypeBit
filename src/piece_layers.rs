//! BEP-52 piece-layer acquisition for magnet sessions.

use crate::bencode::BVal;
use crate::consts::BLOCK_LEN;
use crate::crypto::Sha256;
use crate::metainfo::{parse_v2_tree, Torrent, MAX_PIECES};
use crate::wire::HashRequest;
use crate::{Error, InfoHash, Result};
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

type Hash = [u8; 32];

pub(crate) struct LayerFetch {
    info: Vec<u8>,
    base: u32,
    roots: Vec<(Hash, u32)>,
    // Only authenticated responses enter these buffers.
    current: Vec<Hash>,
    finished: Vec<(InfoHash, Vec<Hash>)>,
    pub private: bool,
    pub last_peer: Option<crate::platform::ConnId>,
    pub retry_at: u64,
}

impl LayerFetch {
    pub fn new(info: Vec<u8>) -> Result<Self> {
        let val = BVal::parse(&info)?;
        let d = val.as_dict().ok_or(Error::MetaInfo)?;
        if d.get(b"meta version".as_slice()).and_then(BVal::as_int) != Some(2) {
            return Err(Error::MetaInfo);
        }
        let pl = d
            .get(b"piece length".as_slice())
            .and_then(BVal::as_int)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or(Error::MetaInfo)?;
        if !(BLOCK_LEN..=1 << 26).contains(&pl) || !pl.is_power_of_two() {
            return Err(Error::MetaInfo);
        }
        let tree = d
            .get(b"file tree".as_slice())
            .and_then(BVal::as_dict)
            .ok_or(Error::MetaInfo)?;
        let mut files = Vec::new();
        parse_v2_tree(tree, &mut Vec::new(), &mut files)?;
        let mut roots = BTreeMap::new();
        let mut total = 0;
        for file in files {
            let count = file.length.div_ceil(u64::from(pl));
            if count + total > u64::from(MAX_PIECES) {
                return Err(Error::TooLarge);
            }
            total += count;
            if count > 1
                && roots
                    .insert(file.root.ok_or(Error::MetaInfo)?, count as u32)
                    .is_some_and(|old| old != count as u32)
            {
                return Err(Error::MetaInfo);
            }
        }
        if roots.is_empty() {
            return Err(Error::MetaInfo);
        }
        let private = d
            .get(b"private".as_slice())
            .and_then(BVal::as_int)
            .unwrap_or(0)
            != 0;
        Ok(Self {
            info,
            base: (pl / BLOCK_LEN).ilog2(),
            roots: roots.into_iter().collect(),
            private,
            current: Vec::new(),
            finished: Vec::new(),
            last_peer: None,
            retry_at: 0,
        })
    }

    pub fn request(&self) -> HashRequest {
        let &(root, count) = self.roots.last().expect("pending file");
        let index = self.current.len() as u32;
        let length = (count - index).next_power_of_two().clamp(2, 512);
        HashRequest {
            root,
            base: self.base,
            index,
            length,
            proof: count.next_power_of_two().ilog2() - 1,
        }
    }

    pub fn accept(&mut self, hashes: &[Hash]) -> Result<bool> {
        let r = self.request();
        let siblings = r.proof + 1 - r.length.ilog2();
        if hashes.len() != (r.length + siblings) as usize {
            return Err(Error::Protocol);
        }
        let (base, proof) = hashes.split_at(r.length as usize);
        let mut root = crate::metainfo::padded_root(base.to_vec(), base.len(), [0; 32]);
        let mut index = r.index / r.length;
        for uncle in proof {
            root = if index & 1 == 0 {
                Sha256::digest2(&root, uncle)
            } else {
                Sha256::digest2(uncle, &root)
            };
            index >>= 1;
        }
        if root != r.root {
            return Err(Error::HashMismatch);
        }
        let count = self.roots.last().unwrap().1 as usize;
        self.current
            .extend_from_slice(&base[..base.len().min(count - self.current.len())]);
        if self.current.len() == count {
            self.finished
                .push((InfoHash::v2(r.root), core::mem::take(&mut self.current)));
            self.roots.pop();
        }
        self.retry_at = 0;
        Ok(self.roots.is_empty())
    }

    pub fn finish(self) -> Result<Torrent> {
        Torrent::from_info_and_layers(&self.info, self.finished, None)
    }
}

/// Upper layers are constructed once per requested file and reused for proofs.
#[derive(Default)]
pub(crate) struct ProofCache(BTreeMap<Hash, Vec<Vec<Hash>>>);

impl ProofCache {
    pub fn reply(&mut self, t: &Torrent, r: HashRequest) -> Option<Vec<Hash>> {
        if r.base != (t.piece_length / BLOCK_LEN).checked_ilog2()?
            || !(1..=512).contains(&r.length)
            || !r.length.is_power_of_two()
            || !r.index.is_multiple_of(r.length)
        {
            return None;
        }
        let (_, layer) = t
            .piece_layers
            .iter()
            .find(|(root, _)| root.full() == r.root)?;
        let width = layer.len().next_power_of_two();
        if r.index as usize >= layer.len()
            || r.index.checked_add(r.length)? as usize > width
            || r.proof >= width.ilog2()
        {
            return None;
        }
        let mut pad = [0; 32];
        for _ in 0..r.base {
            pad = Sha256::digest2(&pad, &pad);
        }
        let hash = |i: usize| layer.get(i).copied().unwrap_or(pad);
        let mut out: Vec<_> = (r.index..r.index + r.length)
            .map(|i| hash(i as usize))
            .collect();
        let first = r.length.ilog2();
        if first <= r.proof {
            let upper = self.0.entry(r.root).or_insert_with(|| {
                let mut levels = Vec::new();
                let mut level: Vec<_> = (0..width)
                    .step_by(2)
                    .map(|i| Sha256::digest2(&hash(i), &hash(i + 1)))
                    .collect();
                while level.len() > 1 {
                    let next = level
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|[a, b]| Sha256::digest2(a, b))
                        .collect();
                    levels.push(level);
                    level = next;
                }
                levels
            });
            for height in first..=r.proof {
                let sibling = ((r.index >> height) ^ 1) as usize;
                out.push(if height == 0 {
                    hash(sibling)
                } else {
                    upper[height as usize - 1][sibling]
                });
            }
        }
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::{bytes, dict, encode_to_vec, int};

    #[test]
    fn multiple_ranges_authenticate_proofs_before_committing() {
        let hashes: Vec<_> = (0..513u32)
            .map(|i| Sha256::digest(&i.to_le_bytes()))
            .collect();
        let root = crate::metainfo::padded_root(hashes.clone(), 1024, [0; 32]);
        let file = dict(vec![
            (b"length", int(513 * i64::from(BLOCK_LEN))),
            (b"pieces root", bytes(root)),
        ]);
        let info = encode_to_vec(&dict(vec![
            (b"meta version", int(2)),
            (b"name", bytes("file")),
            (b"piece length", int(i64::from(BLOCK_LEN))),
            (b"file tree", dict(vec![(b"file", dict(vec![(b"", file)]))])),
        ]));
        let t =
            Torrent::from_info_and_layers(&info, vec![(InfoHash::v2(root), hashes)], None).unwrap();
        let mut fetch = LayerFetch::new(info).unwrap();
        let mut cache = ProofCache::default();
        for expected in [0, 512] {
            let req = fetch.request();
            assert_eq!(req.index, expected);
            let response = cache.reply(&t, req).unwrap();
            let mut bad = response.clone();
            bad.last_mut().unwrap()[0] ^= 1;
            assert_eq!(fetch.accept(&bad), Err(Error::HashMismatch));
            assert_eq!(fetch.request(), req);
            assert_eq!(fetch.accept(&response), Ok(expected == 512));
        }
        assert_eq!(fetch.finish().unwrap().v2_hashes, t.v2_hashes);
    }
}
