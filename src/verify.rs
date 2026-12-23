//! Piece verification with bounded ownership of payloads. Jobs that cannot
//! be queued stay with the caller for inline verification.

use crate::metainfo::{InfoHash, TorrentKind};
use alloc::vec::Vec;

/// Which hash to check a piece against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    /// v1: SHA-1 of the whole piece.
    Sha1,
    /// v2: Merkle root of the 16 KiB block SHA-256s (BEP-52).
    Sha256Merkle,
    /// v2 piece-layer node, padded to this many block leaves.
    Sha256PieceLayer(u32),
}

impl From<TorrentKind> for HashKind {
    fn from(k: TorrentKind) -> Self {
        match k {
            TorrentKind::V1 => HashKind::Sha1,
            TorrentKind::V2 | TorrentKind::Hybrid => HashKind::Sha256Merkle,
        }
    }
}

/// A verification task (all data owned, so it can cross threads freely).
#[derive(Debug)]
pub struct VerifyJob {
    /// Owning torrent (routes the result back to its session).
    pub torrent: InfoHash,
    /// Piece index.
    pub piece: u32,
    /// Expected piece length.
    pub len: u32,
    /// Hash kind.
    pub kind: HashKind,
    /// Expected hash bytes (20 for v1, 32 for v2).
    pub expect: Vec<u8>,
    /// Assembled piece bytes.
    pub data: Vec<u8>,
}

/// Outcome of a verification task. `data` travels back so the engine can
/// write the verified piece to disk.
pub struct VerifyResult {
    /// Owning torrent.
    pub torrent: InfoHash,
    /// Piece index.
    pub piece: u32,
    /// Whether the hash matched.
    pub ok: bool,
    /// The piece bytes.
    pub data: Vec<u8>,
}

/// Verify piece bytes against the expected hash. Pure and thread-safe;
/// shared by the inline path and the worker pool.
pub fn verify_piece(kind: HashKind, len: u32, data: &[u8], expect: &[u8]) -> bool {
    if data.len() != len as usize {
        return false;
    }
    match kind {
        HashKind::Sha1 => expect.len() == 20 && crate::crypto::Sha1::digest(data) == expect[..20],
        HashKind::Sha256Merkle | HashKind::Sha256PieceLayer(_) => {
            if expect.len() != 32 {
                return false;
            }
            let blocks = data
                .chunks(crate::consts::BLOCK_LEN as usize)
                .map(crate::crypto::Sha256::digest)
                .collect();
            matches_merkle(kind, blocks, expect)
        }
    }
}

pub(crate) fn matches_merkle(kind: HashKind, leaves: Vec<[u8; 32]>, expect: &[u8]) -> bool {
    let width = match kind {
        HashKind::Sha256PieceLayer(n) => n as usize,
        _ => leaves.len().next_power_of_two(),
    };
    width.is_power_of_two()
        && width >= leaves.len()
        && crate::metainfo::padded_root(leaves, width, [0; 32]) == expect
}

// ---------------------------------------------------------------------------
// Worker pool (real threads under `std`)
// ---------------------------------------------------------------------------

#[cfg(feature = "std")]
mod pool {
    use super::{VerifyJob, VerifyResult};
    use alloc::vec::Vec;
    use core::cell::Cell;
    use std::sync::mpsc;

    pub(crate) struct VerifyPoolInner {
        txs: Vec<mpsc::SyncSender<(u64, VerifyJob)>>,
        rx: mpsc::Receiver<(u64, VerifyResult)>,
        generation: Cell<u64>,
        cursor: Cell<usize>,
        outstanding: Cell<usize>,
        pub(super) bytes: Cell<u64>,
        budget: u64,
        workers: Vec<std::thread::JoinHandle<()>>,
    }

    impl VerifyPoolInner {
        pub(crate) fn spawn(workers: usize, budget: u64) -> Self {
            let n = workers.clamp(1, 32);
            let mut txs = Vec::with_capacity(n);
            // One result per accepted job. Credits include completed jobs
            // until poll consumes them, so workers never block during drop.
            let (results, rx) = mpsc::channel();
            let mut handles = Vec::with_capacity(n);
            for i in 0..n {
                let (job_tx, job_rx) = mpsc::sync_channel::<(u64, VerifyJob)>(2);
                let res_tx = results.clone();
                let worker = std::thread::Builder::new()
                    .name(format!("typebit-verify-{i}"))
                    .spawn(move || {
                        while let Ok((generation, job)) = job_rx.recv() {
                            let ok = super::verify_piece(job.kind, job.len, &job.data, &job.expect);
                            if res_tx
                                .send((
                                    generation,
                                    VerifyResult {
                                        torrent: job.torrent,
                                        piece: job.piece,
                                        ok,
                                        data: job.data,
                                    },
                                ))
                                .is_err()
                            {
                                break;
                            }
                        }
                    });
                let Ok(worker) = worker else { break };
                handles.push(worker);
                txs.push(job_tx);
            }
            VerifyPoolInner {
                txs,
                rx,
                generation: Cell::new(0),
                cursor: Cell::new(0),
                outstanding: Cell::new(0),
                bytes: Cell::new(0),
                budget,
                workers: handles,
            }
        }

        pub(crate) fn submit(
            &self,
            mut job: VerifyJob,
            generation: &mut u64,
        ) -> Result<(), VerifyJob> {
            let n = self.txs.len();
            let bytes = job.data.capacity() as u64;
            if self.outstanding.get() >= n * 2 || bytes > self.budget - self.bytes.get() {
                return Err(job);
            }
            if *generation == 0 {
                *generation = self.generation.get().wrapping_add(1).max(1);
                self.generation.set(*generation);
            }
            for i in 0..n {
                let idx = (self.cursor.get() + i) % n;
                match self.txs[idx].try_send((*generation, job)) {
                    Ok(()) => {
                        self.cursor.set((idx + 1) % n);
                        self.outstanding.set(self.outstanding.get() + 1);
                        self.bytes.set(self.bytes.get() + bytes);
                        return Ok(());
                    }
                    Err(
                        mpsc::TrySendError::Disconnected((_, j)) | mpsc::TrySendError::Full((_, j)),
                    ) => job = j,
                }
            }
            Err(job)
        }

        pub(crate) fn poll(&self) -> Option<(u64, VerifyResult)> {
            let (generation, res) = self.rx.try_recv().ok()?;
            self.outstanding.set(self.outstanding.get() - 1);
            self.bytes
                .set(self.bytes.get() - res.data.capacity() as u64);
            Some((generation, res))
        }
    }

    impl Drop for VerifyPoolInner {
        fn drop(&mut self) {
            // closing the senders lets the workers drain their queue and exit
            self.txs.clear();
            for w in self.workers.drain(..) {
                let _ = w.join();
            }
        }
    }
}

/// Worker pool. Under `std` this spawns real threads; under `no_std` it is
/// a no-op handle and verification stays inline.
pub struct VerifyPool {
    #[cfg(feature = "std")]
    inner: pool::VerifyPoolInner,
}

impl VerifyPool {
    /// Start up to 32 workers with a 64 MiB payload budget.
    pub fn spawn(workers: usize) -> Self {
        Self::with_budget(workers, 64 << 20)
    }

    /// Limit the total capacity of pieces waiting, hashing or awaiting pickup.
    pub fn with_budget(workers: usize, budget: u64) -> Self {
        #[cfg(feature = "std")]
        {
            VerifyPool {
                inner: pool::VerifyPoolInner::spawn(workers, budget),
            }
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = (workers, budget);
            VerifyPool {}
        }
    }

    /// Non-blocking admission. Returns the original job when full, when no
    /// worker could start, or when built without `std`.
    pub fn submit(&self, job: VerifyJob) -> Result<(), VerifyJob> {
        self.submit_for(job, &mut 0)
    }

    // Assign a fresh generation on the first submission after a session
    // starts. Late results cannot match a re-added torrent with the same hash.
    pub(crate) fn submit_for(&self, job: VerifyJob, generation: &mut u64) -> Result<(), VerifyJob> {
        #[cfg(feature = "std")]
        {
            self.inner.submit(job, generation)
        }
        #[cfg(not(feature = "std"))]
        {
            let _ = generation;
            Err(job)
        }
    }

    /// Payload capacity held by all outstanding jobs, including ready results.
    pub fn buffered_bytes(&self) -> u64 {
        #[cfg(feature = "std")]
        {
            self.inner.bytes.get()
        }
        #[cfg(not(feature = "std"))]
        {
            0
        }
    }

    /// Non-blocking poll for a completed result.
    pub fn poll(&self) -> Option<VerifyResult> {
        self.poll_tagged().map(|(_, result)| result)
    }

    pub(crate) fn poll_tagged(&self) -> Option<(u64, VerifyResult)> {
        #[cfg(feature = "std")]
        {
            self.inner.poll()
        }
        #[cfg(not(feature = "std"))]
        {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_verify_matches_and_rejects() {
        let data = b"the quick brown fox".to_vec();
        let mut expect = crate::crypto::Sha1::digest(&data).to_vec();
        assert!(verify_piece(
            HashKind::Sha1,
            data.len() as u32,
            &data,
            &expect
        ));
        expect[0] ^= 0xff;
        assert!(!verify_piece(
            HashKind::Sha1,
            data.len() as u32,
            &data,
            &expect
        ));
    }

    #[test]
    fn v2_merkle_verify_matches_reference() {
        let data: Vec<u8> = (0..(48 * 1024) as u32).map(|i| (i % 251) as u8).collect();
        let blocks: Vec<[u8; 32]> = data
            .chunks(crate::consts::BLOCK_LEN as usize)
            .map(crate::crypto::Sha256::digest)
            .collect();
        let left = crate::crypto::Sha256::digest2(&blocks[0], &blocks[1]);
        let right = crate::crypto::Sha256::digest2(&blocks[2], &[0; 32]);
        let root = crate::crypto::Sha256::digest2(&left, &right);
        assert!(verify_piece(
            HashKind::Sha256Merkle,
            data.len() as u32,
            &data,
            &root
        ));
        assert!(!verify_piece(
            HashKind::Sha256Merkle,
            (data.len() - 1) as u32,
            &data,
            &root
        ));
        let mut bad = root;
        bad[0] ^= 1;
        assert!(!verify_piece(
            HashKind::Sha256Merkle,
            data.len() as u32,
            &data,
            &bad
        ));
    }

    #[test]
    fn hash_kind_maps_torrent_kind() {
        assert_eq!(HashKind::from(TorrentKind::V1), HashKind::Sha1);
        assert_eq!(HashKind::from(TorrentKind::V2), HashKind::Sha256Merkle);
        assert_eq!(HashKind::from(TorrentKind::Hybrid), HashKind::Sha256Merkle);
    }

    #[cfg(feature = "std")]
    #[test]
    fn pool_verifies_across_workers() {
        let pool = VerifyPool::spawn(2);
        let torrent = InfoHash::v1([1u8; 20]);
        let data: Vec<u8> = (0..(16 * 1024) as u32).map(|i| (i % 251) as u8).collect();
        let expect = crate::crypto::Sha1::digest(&data).to_vec();
        for p in 0..4u32 {
            pool.submit(VerifyJob {
                torrent,
                piece: p,
                len: data.len() as u32,
                kind: HashKind::Sha1,
                expect: expect.clone(),
                data: data.clone(),
            })
            .unwrap();
        }
        let mut got = 0;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while got < 4 && std::time::Instant::now() < deadline {
            if let Some(res) = pool.poll() {
                assert!(res.ok, "piece {} should verify", res.piece);
                assert_eq!(res.torrent, torrent);
                assert_eq!(res.data, data);
                got += 1;
            } else {
                std::thread::yield_now();
            }
        }
        assert_eq!(got, 4, "all four jobs must complete");
        assert_eq!(pool.buffered_bytes(), 0);
    }

    #[cfg(feature = "std")]
    #[test]
    fn verification_budget_includes_uncollected_results() {
        let pool = VerifyPool::with_budget(2, 16_384);
        let job = || VerifyJob {
            torrent: InfoHash::v1([1; 20]),
            piece: 0,
            len: 16_384,
            kind: HashKind::Sha1,
            expect: vec![0; 20],
            data: vec![7; 16_384],
        };
        pool.submit(job()).unwrap();
        let returned = pool.submit(job()).unwrap_err();
        assert_eq!(returned.data, vec![7; 16_384]);
        assert_eq!(pool.buffered_bytes(), 16_384);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while pool.poll().is_none() {
            assert!(std::time::Instant::now() < deadline);
            std::thread::yield_now();
        }
        pool.submit(returned).unwrap();
    }
}
