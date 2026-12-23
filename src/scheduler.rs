//! Semantic, utility-driven piece scheduler:
//!
//! ```text
//! p* = argmax_p [ α·U_task(p) + β·U_availability(p) − γ·C_network(p) − δ·R_integrity(p) ]
//! ```
//!
//! `U_task` is content-aware (video: head+tail; archives: tail then head;
//! weights: head); `U_availability` rewards rarity; `C_network` penalizes
//! frontier distance; `R_integrity` penalizes pieces touched by suspicious
//! peers. Output: a per-piece utility vector for [`crate::picker::Picker`].

use crate::metainfo::Torrent;
use alloc::vec::Vec;

/// What the user primarily wants from the content (drives `U_task`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentGoal {
    /// Playback-first: head + tail, then sequential (video).
    Streaming,
    /// Extract/verify-first: tail (central dir) then head (archives).
    Extract,
    /// Verify/load-first: head metadata then sequential (model weights).
    Load,
    /// Just get the bytes (rarest-first).
    Generic,
}

/// Scheduler weights (integer, so the core stays allocation-free of floats).
#[derive(Debug, Clone, Copy)]
pub struct SchedulerConfig {
    /// Weight of task utility.
    pub alpha: i64,
    /// Weight of availability (rarity) utility.
    pub beta: i64,
    /// Weight of network cost.
    pub gamma: i64,
    /// Weight of integrity risk.
    pub delta: i64,
    /// Bytes reserved for the "edge" (head/tail) of streaming content.
    pub edge_bytes: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        SchedulerConfig {
            alpha: 8,
            beta: 2,
            gamma: 1,
            delta: 64,
            edge_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Detects the content goal from file names.
pub fn detect_goal(torrent: &Torrent) -> ContentGoal {
    let mut video = false;
    let mut archive = false;
    let mut model = false;
    for f in &torrent.files {
        let name = f.display_path().to_ascii_lowercase();
        for ext in [
            ".mp4", ".mkv", ".avi", ".webm", ".mov", ".m4v", ".ts", ".flv", ".wmv", ".mpg", ".mpeg",
        ] {
            if name.ends_with(ext) {
                video = true;
            }
        }
        for ext in [
            ".zip", ".tar", ".gz", ".7z", ".rar", ".xz", ".zst", ".bz2", ".tgz",
        ] {
            if name.ends_with(ext) {
                archive = true;
            }
        }
        for ext in [
            ".safetensors",
            ".pt",
            ".pth",
            ".onnx",
            ".gguf",
            ".ckpt",
            ".bin",
            ".pb",
            ".tflite",
            ".npy",
            ".npz",
            ".parquet",
            ".sqlite",
            ".sqlite3",
            ".zarr",
        ] {
            if name.ends_with(ext) {
                model = true;
            }
        }
    }
    if video {
        ContentGoal::Streaming
    } else if archive {
        ContentGoal::Extract
    } else if model {
        ContentGoal::Load
    } else {
        ContentGoal::Generic
    }
}

/// The scheduler: owns per-piece utility terms and combines them.
#[derive(Debug, Clone)]
pub struct Scheduler {
    piece_count: u32,
    cfg: SchedulerConfig,
    goal: ContentGoal,
    edge_pieces: u32,
    max_availability: u32,
    /// Rarity scores for the prefix initialized by update_availability.
    rarity: Vec<u32>,
    /// Allocated only if a hash failure sets a risk flag.
    risk: Option<crate::bitfield::Bitfield>,
    /// Combined utility per piece.
    utility: Vec<i64>,
    /// Download frontier (last piece index touched) for locality.
    frontier: i64,
}

impl Scheduler {
    /// Build a scheduler for a torrent, detecting the content goal.
    pub fn new(torrent: &Torrent, cfg: SchedulerConfig) -> Self {
        Self::with_goal(torrent, detect_goal(torrent), cfg)
    }

    /// Build with a forced goal.
    pub fn with_goal(torrent: &Torrent, goal: ContentGoal, cfg: SchedulerConfig) -> Self {
        let piece_count = torrent.piece_count();
        let mut s = Scheduler {
            piece_count,
            cfg,
            goal,
            edge_pieces: Self::edge_pieces(torrent, cfg, piece_count),
            max_availability: 0,
            rarity: Vec::new(),
            risk: None,
            utility: vec![0; piece_count as usize],
            frontier: -1,
        };
        s.recompute();
        s
    }

    /// Current goal.
    pub fn goal(&self) -> ContentGoal {
        self.goal
    }

    fn edge_pieces(torrent: &Torrent, cfg: SchedulerConfig, count: u32) -> u32 {
        let pl = u64::from(torrent.piece_length.max(1));
        let total = torrent.total_size.max(1);
        let edge = cfg.edge_bytes.min(total / 10).max(pl);
        (edge / pl).min(u64::from(count)) as u32
    }

    /// Update per-piece availability counts (number of peers holding the
    /// piece). Rarity utility = (max − avail).
    pub fn update_availability(&mut self, availability: &[u32]) {
        let n = (self.piece_count as usize).min(availability.len());
        let (min, max) = availability
            .iter()
            .fold((u32::MAX, 0), |(min, max), &a| (min.min(a), max.max(a)));
        self.max_availability = max;
        if n == self.piece_count as usize && min == max {
            self.rarity = Vec::new();
        } else {
            if n > self.rarity.len() {
                self.rarity.resize(n, 0);
            }
            for (dst, &a) in self.rarity[..n].iter_mut().zip(availability) {
                *dst = max - a;
            }
        }
        self.recompute();
    }

    /// A single peer announced one piece. Every rarity changes only if
    /// this updates the maximum across the swarm.
    pub(crate) fn piece_became_available(&mut self, piece: u32, availability: &[u32]) {
        let index = piece as usize;
        let count = availability[index];
        if count > self.max_availability || self.rarity.len() != self.utility.len() {
            self.update_availability(availability);
        } else {
            self.rarity[index] = self.max_availability - count;
            self.utility[index] = self.score(piece);
        }
    }

    /// Mark a piece as touched by a suspicious peer (raises risk).
    pub fn mark_suspicious(&mut self, piece: u32) {
        if piece < self.piece_count {
            self.risk
                .get_or_insert_with(|| crate::bitfield::Bitfield::new(self.piece_count))
                .set(piece);
            self.utility[piece as usize] = self.score(piece);
        }
    }

    /// Clear all risk flags.
    pub fn clear_risk(&mut self) {
        if self.risk.take().is_some() {
            self.recompute();
        }
    }

    /// Set the download frontier (used for locality cost).
    pub fn set_frontier(&mut self, piece: i64) {
        self.frontier = piece;
        self.recompute();
    }

    fn recompute(&mut self) {
        for piece in 0..self.piece_count {
            self.utility[piece as usize] = self.score(piece);
        }
    }

    fn score(&self, piece: u32) -> i64 {
        let head = piece < self.edge_pieces;
        let tail = piece >= self.piece_count - self.edge_pieces;
        let task = match self.goal {
            ContentGoal::Streaming if head => 3000,
            ContentGoal::Streaming if tail => 2000,
            ContentGoal::Streaming => 1000 - i64::from(piece),
            ContentGoal::Extract if tail => 2000,
            ContentGoal::Extract | ContentGoal::Load if head => 1500,
            _ => 0,
        };
        let cost = if self.goal == ContentGoal::Streaming && self.frontier >= 0 {
            self.frontier.abs_diff(i64::from(piece)).min(4096)
        } else {
            0
        };
        let rarity = self.rarity.get(piece as usize).copied().unwrap_or(0);
        let risk = self.risk.as_ref().is_some_and(|flags| flags.get(piece));
        let score = i128::from(self.cfg.alpha) * i128::from(task)
            + i128::from(self.cfg.beta) * i128::from(rarity)
            - i128::from(self.cfg.gamma) * i128::from(cost)
            - i128::from(self.cfg.delta) * i128::from(risk);
        score.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
    }

    /// Combined utility of a piece.
    pub fn utility(&self, piece: u32) -> i64 {
        self.utility
            .get(piece as usize)
            .copied()
            .unwrap_or(i64::MIN)
    }

    /// Whole utility vector.
    pub fn utilities(&self) -> &[i64] {
        &self.utility
    }

    /// Piece count.
    pub fn piece_count(&self) -> u32 {
        self.piece_count
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bencode::{bytes, dict, int};
    use crate::metainfo::Torrent;

    #[test]
    fn single_piece_update_matches_full_swarm_scores() {
        let torrent = make_torrent("data.bin", 4 * 16384, 16384, 4);
        let mut incremental = Scheduler::new(&torrent, SchedulerConfig::default());
        let mut full = incremental.clone();
        let mut availability = [0, 0, 0, 0];
        for index in [0, 1, 1, 3, 0, 2, 2, 3, 1] {
            availability[index] += 1;
            incremental.piece_became_available(index as u32, &availability);
            full.update_availability(&availability);
            assert_eq!(incremental.utilities(), full.utilities());
        }
        full.update_availability(&[3; 4]);
        assert!(full.rarity.is_empty());
    }

    fn make_torrent(name: &str, size: u64, piece: u32, n_pieces: usize) -> Torrent {
        // build a synthetic v1 torrent; hashes don't matter for scheduling
        let info = dict(vec![
            (b"name", bytes(name)),
            (b"piece length", int(piece as i64)),
            (b"pieces", bytes(vec![0u8; n_pieces * 20])),
            (b"length", int(size as i64)),
        ]);
        let t = dict(vec![(b"announce", bytes("http://t")), (b"info", info)]);
        let mut data = Vec::new();
        t.encode(&mut data);
        Torrent::from_bytes(&data).unwrap()
    }

    #[test]
    fn video_head_tail_priority() {
        let t = make_torrent("movie.mp4", 64 * 1024 * 1024, 256 * 1024, 256);
        let s = Scheduler::new(&t, SchedulerConfig::default());
        assert_eq!(s.goal(), ContentGoal::Streaming);
        // head pieces dominate
        assert!(s.utility(0) > s.utility(128));
        // tail pieces high too
        assert!(s.utility(255) > s.utility(128));
    }

    #[test]
    fn forced_goal_replaces_streaming_scores_even_when_edges_overlap() {
        let cfg = SchedulerConfig::default();
        let video = make_torrent("movie.mp4", 3 * 16384, 16384, 3);
        let extract = Scheduler::with_goal(&video, ContentGoal::Extract, cfg);
        assert_eq!(
            extract.utilities(),
            &[1500 * cfg.alpha, 0, 2000 * cfg.alpha]
        );
        let load = Scheduler::with_goal(&video, ContentGoal::Load, cfg);
        assert_eq!(load.utilities(), &[1500 * cfg.alpha, 0, 0]);

        let single = make_torrent("clip.mp4", 1024, 16384, 1);
        assert_eq!(Scheduler::new(&single, cfg).utility(0), 3000 * cfg.alpha);
        let extract = Scheduler::with_goal(&single, ContentGoal::Extract, cfg);
        assert_eq!(extract.utility(0), 2000 * cfg.alpha);
    }

    #[test]
    fn generic_uses_rarity() {
        let t = make_torrent("data.xyz", 16 * 1024 * 1024, 256 * 1024, 64);
        let mut s = Scheduler::new(&t, SchedulerConfig::default());
        let mut avail = vec![0u32; 64];
        // piece 10 is rare (1 peer), piece 0 is common (10 peers)
        avail[0] = 10;
        avail[10] = 1;
        s.update_availability(&avail);
        // rare piece should win (higher availability utility)
        assert!(s.utility(10) > s.utility(0));
    }

    #[test]
    fn risk_penalty() {
        let t = make_torrent("x.bin", 8 * 1024 * 1024, 256 * 1024, 32);
        let mut s = Scheduler::new(&t, SchedulerConfig::default());
        let avail = vec![1u32; 32];
        s.update_availability(&avail);
        let before = s.utility(5);
        s.mark_suspicious(5);
        assert!(s.utility(5) < before);
    }
}
