//! Per-torrent piece/block state tracking: pieces of `piece_length` bytes
//! (last possibly shorter), each split into 16 KiB blocks. Tracks verified,
//! partially-received, and in-flight block state.

use crate::bitfield::Bitfield;
use crate::consts::BLOCK_LEN;
use crate::error::Result;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Exact received-byte accounting for one assembling piece.
///
/// Standard block bitmaps cannot express partial or misaligned blocks: an
/// 8 KiB block would mark a 16 KiB slot "received", leaving the missing
/// half unrequestable (permanently stuck) or — worse — letting a zero-filled
/// hole reach the hasher, which then fails verification forever. This
/// tracker records the exact set of non-overlapping byte ranges actually
/// copied into the piece buffer, so a piece is "data-complete" iff every
/// byte is present. Real-world clients that send tail-remainder or
/// odd-sized blocks are absorbed safely instead of poisoning the piece.
#[derive(Debug, Clone, Default)]
pub struct PieceBytes {
    /// Sorted, non-overlapping received ranges `[start, end)`.
    ranges: Vec<(u32, u32)>,
    /// Total distinct bytes received.
    total: u64,
}

impl PieceBytes {
    /// Create an empty tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add the byte window `[start, end)`; returns the number of bytes that
    /// were previously missing (0 = fully duplicate). The window is merged
    /// into the sorted range list.
    pub fn add(&mut self, start: u32, end: u32) -> u64 {
        if end <= start {
            return 0;
        }
        let first = self.ranges.partition_point(|&(_, e)| e < start);
        let mut past = first;
        let (mut lo, mut hi) = (start, end);
        let mut covered = 0u32;
        while let Some(&(s, e)) = self.ranges.get(past) {
            if s > end {
                break;
            }
            lo = lo.min(s);
            hi = hi.max(e);
            covered += e - s;
            past += 1;
        }
        let new_bytes = u64::from(hi - lo - covered);
        if past == first {
            self.ranges.insert(first, (lo, hi));
        } else {
            self.ranges[first] = (lo, hi);
            self.ranges.drain(first + 1..past);
        }
        self.total += new_bytes;
        new_bytes
    }

    /// Distinct bytes present.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Whether the window `[start, end)` is fully covered by received bytes.
    pub fn covers(&self, start: u32, end: u32) -> bool {
        let i = self.ranges.partition_point(|&(s, _)| s <= start);
        i > 0 && self.ranges[i - 1].1 >= end
    }

    /// The sub-windows of `[start, end)` that are **not** yet covered.
    /// Used so an arriving block only ever writes previously-missing bytes —
    /// a hostile peer must not be able to rewrite bytes another peer already
    /// supplied (that would corrupt a good piece and frame an innocent
    /// supplier).
    pub fn new_ranges(&self, start: u32, end: u32) -> Vec<(u32, u32)> {
        let mut out: Vec<(u32, u32)> = Vec::new();
        self.for_missing(start, end, |s, e| out.push((s, e)));
        out
    }

    fn for_missing(&self, start: u32, end: u32, mut visit: impl FnMut(u32, u32)) {
        let mut cur = start;
        let first = self.ranges.partition_point(|&(_, e)| e <= start);
        for &(rs, re) in &self.ranges[first..] {
            if rs >= end {
                break;
            }
            if rs > cur {
                visit(cur, core::cmp::min(rs, end));
            }
            cur = core::cmp::max(cur, core::cmp::min(re, end));
            if cur >= end {
                break;
            }
        }
        if cur < end {
            visit(cur, end);
        }
    }
}

/// Keep only the blocks that have arrived. An isolated tail block must not
/// allocate a complete (up to 64 MiB) piece. Aligned blocks move directly
/// from the wire decoder. Partial replies never overwrite earlier bytes.
#[derive(Default)]
pub(crate) struct Assembly {
    pub(crate) received: PieceBytes,
    data: AssemblyData,
}

enum AssemblyData {
    Blocks {
        blocks: BTreeMap<u16, Vec<u8>>,
        bytes: usize,
    },
    Contiguous(Vec<u8>),
}

impl Default for AssemblyData {
    fn default() -> Self {
        Self::Blocks {
            blocks: BTreeMap::new(),
            bytes: 0,
        }
    }
}

impl Assembly {
    pub(crate) fn insert(&mut self, len: u32, start: u32, data: Vec<u8>) -> Result<u64> {
        let end = start + data.len() as u32;
        let index = (start / BLOCK_LEN) as u16;
        // Bound bookkeeping even if a peer supplies alternating single bytes.
        if self.received.ranges.len() >= usize::from(block_count_for(len)) + 64
            && !self
                .received
                .ranges
                .iter()
                .any(|&(s, e)| s <= end && e >= start)
        {
            return Err(crate::Error::Protocol);
        }
        match &mut self.data {
            AssemblyData::Contiguous(buf) => {
                self.received.for_missing(start, end, |s, e| {
                    buf[s as usize..e as usize]
                        .copy_from_slice(&data[(s - start) as usize..(e - start) as usize]);
                });
            }
            AssemblyData::Blocks { blocks, bytes } => {
                if start.is_multiple_of(BLOCK_LEN)
                    && end - start == BLOCK_LEN.min(len - start)
                    && !blocks.contains_key(&index)
                {
                    let data = data.into_boxed_slice().into_vec();
                    *bytes += data.capacity();
                    blocks.insert(index, data);
                } else {
                    self.received.for_missing(start, end, |mut pos, limit| {
                        while pos < limit {
                            let base = pos / BLOCK_LEN * BLOCK_LEN;
                            let block =
                                blocks.entry((base / BLOCK_LEN) as u16).or_insert_with(|| {
                                    let block = vec![0; BLOCK_LEN.min(len - base) as usize];
                                    *bytes += block.capacity();
                                    block
                                });
                            let next = limit.min(base + BLOCK_LEN);
                            block[(pos - base) as usize..(next - base) as usize].copy_from_slice(
                                &data[(pos - start) as usize..(next - start) as usize],
                            );
                            pos = next;
                        }
                    });
                }
                // Consolidate large pieces while the sparse footprint is still
                // small. This avoids a second piece-sized allocation at verification.
                if len >= 1 << 20 && *bytes >= len as usize / 8 {
                    let mut buf = vec![0; len as usize];
                    for (block, data) in core::mem::take(blocks) {
                        let start = usize::from(block) * BLOCK_LEN as usize;
                        buf[start..start + data.len()].copy_from_slice(&data);
                    }
                    self.data = AssemblyData::Contiguous(buf);
                }
            }
        }
        Ok(self.received.add(start, end))
    }

    pub(crate) fn buffered_bytes(&self) -> u64 {
        match &self.data {
            AssemblyData::Blocks { bytes, .. } => *bytes as u64,
            AssemblyData::Contiguous(buf) => buf.capacity() as u64,
        }
    }

    pub(crate) fn into_bytes(self) -> Vec<u8> {
        let blocks = match self.data {
            AssemblyData::Contiguous(buf) => return buf,
            AssemblyData::Blocks { blocks, .. } => blocks,
        };
        let mut blocks = blocks.into_values();
        let mut data = blocks.next().unwrap_or_default();
        data.reserve_exact(self.received.total() as usize - data.len());
        for block in blocks {
            data.extend_from_slice(&block);
        }
        data
    }
}

/// State of a single piece.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PieceState {
    /// Nothing received.
    Missing,
    /// Some blocks received, not yet verified.
    Partial,
    /// Fully received and hash-verified.
    Have,
}

/// Tracks pieces and their blocks for one torrent.
#[derive(Debug, Clone)]
pub struct PieceTracker {
    piece_count: u32,
    piece_length: u32,
    /// Verified-complete pieces.
    have: Bitfield,
    /// Pieces with at least one block requested or received (in-flight).
    in_flight: Bitfield,
    /// Received blocks per partial piece (bitmap).
    partial: BTreeMap<u32, Bitfield>,
    /// Blocks requested from peers but not yet received (in-flight).
    requested: BTreeMap<u32, Bitfield>,
    /// Total blocks received (for stats).
    blocks_received_total: u64,
}

impl PieceTracker {
    /// Create with `piece_count` pieces of `piece_length` bytes.
    pub fn new(piece_count: u32, piece_length: u32) -> Self {
        PieceTracker {
            piece_count,
            piece_length,
            have: Bitfield::new(piece_count),
            in_flight: Bitfield::new(piece_count),
            partial: BTreeMap::new(),
            requested: BTreeMap::new(),
            blocks_received_total: 0,
        }
    }

    /// Number of pieces.
    pub fn piece_count(&self) -> u32 {
        self.piece_count
    }

    /// Piece length (bytes).
    pub fn piece_length(&self) -> u32 {
        self.piece_length
    }

    /// Number of blocks in a given piece (last piece may be shorter).
    pub fn block_count(&self, piece: u32) -> u16 {
        if piece >= self.piece_count {
            return 0;
        }
        block_count_for(self.piece_length)
    }

    /// Whether a piece is fully verified.
    pub fn is_have(&self, piece: u32) -> bool {
        self.have.get(piece)
    }

    /// Whether a piece is in-flight (blocks requested).
    pub fn is_in_flight(&self, piece: u32) -> bool {
        self.in_flight.get(piece)
    }

    /// Set in-flight flag.
    pub fn set_in_flight(&mut self, piece: u32, on: bool) {
        if on {
            self.in_flight.set(piece);
        } else {
            self.in_flight.clear(piece);
        }
    }

    /// Per-piece state.
    pub fn state(&self, piece: u32) -> PieceState {
        if self.have.get(piece) {
            PieceState::Have
        } else if self.partial.contains_key(&piece) {
            PieceState::Partial
        } else {
            PieceState::Missing
        }
    }

    /// Number of received blocks in a piece.
    pub fn blocks_received(&self, piece: u32) -> u16 {
        self.partial
            .get(&piece)
            .map(|b| b.count() as u16)
            .unwrap_or(0)
    }

    /// Whether a block has been received.
    pub fn block_received(&self, piece: u32, block: u16) -> bool {
        self.partial
            .get(&piece)
            .map(|b| b.get(block as u32))
            .unwrap_or(false)
    }

    /// Whether a block is currently requested (in-flight).
    pub fn block_requested(&self, piece: u32, block: u16) -> bool {
        self.requested
            .get(&piece)
            .map(|b| b.get(block as u32))
            .unwrap_or(false)
    }

    pub(crate) fn first_requestable(&self, piece: u32, count: u16) -> Option<u16> {
        Bitfield::first_gap(self.partial.get(&piece), self.requested.get(&piece), count)
    }

    /// Mark a block as requested (in-flight).
    pub fn mark_block_requested(&mut self, piece: u32, block: u16, total_blocks: u16) {
        if piece >= self.piece_count || block >= total_blocks {
            return;
        }
        let entry = self
            .requested
            .entry(piece)
            .or_insert_with(|| Bitfield::new(total_blocks as u32));
        entry.set(block as u32);
        self.in_flight.set(piece);
    }

    /// Clear a block's in-flight flag (block arrived, was cancelled, or the
    /// request failed).
    pub fn clear_block_requested(&mut self, piece: u32, block: u16, total_blocks: u16) {
        if piece >= self.piece_count || block >= total_blocks {
            return;
        }
        self.clear_request(piece, block);
    }

    pub(crate) fn clear_request(&mut self, piece: u32, block: u16) {
        if let Some(entry) = self.requested.get_mut(&piece) {
            entry.clear(block as u32);
            if entry.count() == 0 {
                self.requested.remove(&piece);
                self.in_flight.clear(piece);
            }
        }
    }

    pub(crate) fn clear_peer_requests(&mut self) {
        for piece in core::mem::take(&mut self.requested).into_keys() {
            self.in_flight.clear(piece);
        }
    }

    /// Clear all in-flight flags for a piece (e.g. peer disconnected).
    pub fn clear_piece_requests(&mut self, piece: u32) {
        self.requested.remove(&piece);
        self.in_flight.clear(piece);
    }

    /// Mark a block as received. Returns true if it was newly received.
    pub fn mark_block_received(&mut self, piece: u32, block: u16, total_blocks: u16) -> bool {
        if piece >= self.piece_count || block >= total_blocks {
            return false;
        }
        let entry = self
            .partial
            .entry(piece)
            .or_insert_with(|| Bitfield::new(total_blocks as u32));
        if entry.get(block as u32) {
            return false;
        }
        entry.set(block as u32);
        self.blocks_received_total += 1;
        true
    }

    /// Whether all blocks of a piece have arrived (not yet hash-verified).
    pub fn piece_data_complete(&self, piece: u32, total_blocks: u16) -> bool {
        self.partial
            .get(&piece)
            .map(|b| b.count() == total_blocks as u32)
            .unwrap_or(false)
    }

    /// Mark a piece as verified-complete; clears partial bookkeeping.
    pub fn mark_piece_have(&mut self, piece: u32) {
        self.have.set(piece);
        self.in_flight.clear(piece);
        self.partial.remove(&piece);
        self.requested.remove(&piece);
    }

    /// Mark a piece as missing (e.g. after a hash failure reset).
    pub fn reset_piece(&mut self, piece: u32) {
        self.in_flight.clear(piece);
        self.partial.remove(&piece);
        self.requested.remove(&piece);
    }

    /// Count of verified pieces.
    pub fn have_count(&self) -> u32 {
        self.have.count()
    }

    /// Verified piece bitfield (network bytes).
    pub fn have_bitfield(&self) -> &Bitfield {
        &self.have
    }

    /// Total bytes downloaded (blocks received × block len).
    pub fn downloaded_bytes(&self) -> u64 {
        self.blocks_received_total * BLOCK_LEN as u64
    }

    /// Number of pieces that still need blocks (missing or partial).
    pub fn outstanding_pieces(&self) -> u32 {
        self.piece_count - self.have.count()
    }

    /// Restore `have` from network bytes.
    pub fn set_have_from_bytes(&mut self, bytes: &[u8], count: u32) -> Result<()> {
        if count != self.piece_count {
            return Err(crate::Error::InvalidInput);
        }
        let mut b = Bitfield::new(0);
        b.from_bytes(bytes, count)?;
        self.have = b;
        Ok(())
    }

    /// Iterate pieces that are neither have nor in-flight (candidates).
    pub fn candidates(&self) -> CandidateIter<'_> {
        CandidateIter {
            inner: self,
            next: 0,
        }
    }

    /// Serialize `have` + partial state for persistence.
    pub fn snapshot(&self) -> (Vec<u8>, Vec<(u32, Vec<u8>)>) {
        let have = self.have.to_bytes();
        let partial = self
            .partial
            .iter()
            .map(|(p, b)| (*p, b.to_bytes()))
            .collect();
        (have, partial)
    }

    /// Restore from a snapshot.
    pub fn restore(&mut self, have: &[u8], partial: &[(u32, Vec<u8>)]) -> Result<()> {
        let mut verified = Bitfield::new(0);
        verified.from_bytes(have, self.piece_count)?;
        let mut restored = BTreeMap::new();
        for (p, bytes) in partial {
            if *p >= self.piece_count || verified.get(*p) || restored.contains_key(p) {
                return Err(crate::Error::InvalidInput);
            }
            let total = self.block_count(*p);
            let mut b = Bitfield::new(0);
            b.from_bytes(bytes, total as u32)?;
            restored.insert(*p, b);
        }
        self.have = verified;
        self.partial = restored;
        self.requested.clear();
        self.in_flight.clear_all();
        self.blocks_received_total = self.partial.values().map(|b| b.count() as u64).sum();
        Ok(())
    }
}

/// Iterator over pieces that need downloading.
pub struct CandidateIter<'a> {
    inner: &'a PieceTracker,
    next: u32,
}

impl<'a> Iterator for CandidateIter<'a> {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        while self.next < self.inner.piece_count {
            let i = self.next;
            self.next += 1;
            if !self.inner.have.get(i) && !self.inner.in_flight.get(i) {
                return Some(i);
            }
        }
        None
    }
}

/// Compute the number of 16 KiB blocks in a piece of `piece_len` bytes.
pub fn block_count_for(piece_len: u32) -> u16 {
    (piece_len as u64).div_ceil(BLOCK_LEN as u64) as u16
}

/// Given a piece length and its data size, the block index containing
/// `offset` and its length.
pub fn block_at(piece_len: u32, offset: u32, block_len: u32) -> (u16, u32) {
    let idx = offset / block_len;
    let start = idx * block_len;
    let len = core::cmp::min(block_len, piece_len - start);
    (idx as u16, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_accounting() {
        let mut t = PieceTracker::new(4, 32 * 1024);
        assert_eq!(t.block_count(0), 2);
        assert!(t.mark_block_received(0, 0, 2)); // first time → new
        assert!(!t.mark_block_received(0, 0, 2)); // duplicate
        assert!(t.mark_block_received(0, 1, 2));
        assert!(t.piece_data_complete(0, 2));
        assert!(!t.piece_data_complete(1, 2));
        t.mark_piece_have(0);
        assert!(t.is_have(0));
        assert_eq!(t.state(1), PieceState::Missing);
        assert_eq!(t.have_count(), 1);
        assert_eq!(t.outstanding_pieces(), 3);
    }

    #[test]
    fn snapshot_roundtrip() {
        let mut t = PieceTracker::new(8, 16 * 1024);
        t.mark_block_received(2, 0, 1);
        t.mark_piece_have(5);
        let (have, partial) = t.snapshot();
        let mut t2 = PieceTracker::new(8, 16 * 1024);
        t2.restore(&have, &partial).unwrap();
        assert_eq!(t.have_bitfield(), t2.have_bitfield());
        assert_eq!(t.blocks_received(2), t2.blocks_received(2));
        assert_eq!(t.downloaded_bytes(), t2.downloaded_bytes());
    }

    #[test]
    fn invalid_snapshot_preserves_existing_requests_and_progress() {
        let mut t = PieceTracker::new(3, 2 * BLOCK_LEN);
        t.mark_piece_have(1);
        t.mark_block_received(2, 0, 2);
        t.mark_block_requested(2, 1, 2);
        let before = t.snapshot();
        for partial in [
            vec![(3, vec![0x80])],
            vec![(0, vec![0x80])],
            vec![(1, vec![0x80]), (1, vec![0x40])],
            vec![(1, vec![0x81])],
        ] {
            assert!(t.restore(&[0x80], &partial).is_err());
            assert_eq!(t.snapshot(), before);
            assert_eq!(t.downloaded_bytes(), u64::from(BLOCK_LEN));
            assert!(t.block_requested(2, 1));
        }
    }

    #[test]
    fn sparse_tail_only_owns_one_wire_block() {
        let mut a = Assembly::default();
        let len = 64 << 20;
        let data = vec![9; BLOCK_LEN as usize];
        a.insert(len, len - BLOCK_LEN, data).unwrap();
        assert_eq!(a.buffered_bytes(), u64::from(BLOCK_LEN));
    }

    #[test]
    fn dense_piece_reuses_its_buffer_at_completion() {
        let mut assembly = Assembly::default();
        let len = 2 << 20;
        for offset in (0..len).step_by(BLOCK_LEN as usize).rev() {
            assembly
                .insert(
                    len,
                    offset,
                    vec![(offset / BLOCK_LEN) as u8; BLOCK_LEN as usize],
                )
                .unwrap();
        }
        let AssemblyData::Contiguous(buf) = &assembly.data else {
            panic!("piece was never consolidated")
        };
        let address = buf.as_ptr();
        assert_eq!(assembly.buffered_bytes(), u64::from(len));
        let payload = assembly.into_bytes();
        assert_eq!(payload.as_ptr(), address);
        for (i, block) in payload.chunks(BLOCK_LEN as usize).enumerate() {
            assert!(block.iter().all(|&byte| byte == i as u8));
        }
    }

    #[test]
    fn sparse_overlap_keeps_first_supplier_and_short_tail() {
        let mut a = Assembly::default();
        let len = BLOCK_LEN * 2 + 7;
        a.insert(len, len - 7, vec![3; 7]).unwrap();
        a.insert(len, BLOCK_LEN - 4, vec![2; 8]).unwrap();
        assert_eq!(
            a.insert(len, 0, vec![1; BLOCK_LEN as usize]).unwrap(),
            u64::from(BLOCK_LEN - 4)
        );
        assert_eq!(
            a.insert(len, BLOCK_LEN, vec![5; BLOCK_LEN as usize])
                .unwrap(),
            u64::from(BLOCK_LEN - 4)
        );
        assert!(a.received.covers(0, len));
        assert_eq!(
            a.into_bytes(),
            [
                vec![1; BLOCK_LEN as usize - 4],
                vec![2; 8],
                vec![5; BLOCK_LEN as usize - 4],
                vec![3; 7]
            ]
            .concat()
        );
    }

    #[test]
    fn candidate_iteration() {
        let mut t = PieceTracker::new(5, 16 * 1024);
        t.mark_piece_have(0);
        t.set_in_flight(1, true);
        let cands: Vec<u32> = t.candidates().collect();
        assert_eq!(cands, vec![2, 3, 4]);
    }

    #[test]
    fn piece_bytes_counts_only_new_bytes() {
        let mut p = PieceBytes::new();
        // First block: full 16 KiB.
        assert_eq!(p.add(0, 16 * 1024), 16 * 1024);
        assert_eq!(p.total(), 16 * 1024);
        // Exact duplicate → nothing new.
        assert_eq!(p.add(0, 16 * 1024), 0);
        assert_eq!(p.total(), 16 * 1024);
        // Adjoining second block → 16 KiB new, ranges merge into one.
        assert_eq!(p.add(16 * 1024, 32 * 1024), 16 * 1024);
        assert_eq!(p.total(), 32 * 1024);
        assert!(p.covers(0, 32 * 1024));
        assert!(!p.covers(32 * 1024, 48 * 1024));
    }

    #[test]
    fn piece_bytes_handles_partial_and_misaligned_blocks() {
        let mut p = PieceBytes::new();
        // An 8 KiB half-block (short block / tail remainder style).
        assert_eq!(p.add(0, 8 * 1024), 8 * 1024);
        assert_eq!(p.total(), 8 * 1024);
        assert!(!p.covers(0, 16 * 1024), "half block is not a full block");
        // The missing half arrives later → counted, never double-counted.
        assert_eq!(p.add(8 * 1024, 16 * 1024), 8 * 1024);
        assert_eq!(p.total(), 16 * 1024);
        assert!(p.covers(0, 16 * 1024));
        // Misaligned tail block overlapping already-received bytes.
        assert_eq!(p.add(12 * 1024, 20 * 1024), 4 * 1024);
        assert_eq!(p.total(), 20 * 1024);
        assert!(p.covers(12 * 1024, 20 * 1024));
        // Whole-piece coverage after a final fragment.
        assert_eq!(p.add(20 * 1024, 32 * 1024), 12 * 1024);
        assert_eq!(p.total(), 32 * 1024);
        assert!(p.covers(0, 32 * 1024));
    }
}
