//! Write-back disk cache: blocks are buffered and flushed in large,
//! offset-ordered coalesced batches. The engine flushes each verified piece
//! before announcing it. Read-through serves seeding reads.
//!
//! `no_std + alloc`, zero `unsafe`.

use crate::error::{Error, Result};
use crate::metainfo::InfoHash;
use crate::platform::{DiskId, Host};
use alloc::borrow::Cow;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// Coalescing statistics (surfaced to the UI/monitoring).
#[derive(Debug, Clone, Copy, Default)]
pub struct CacheStats {
    /// Number of disk writes issued.
    pub write_ops: u64,
    /// Bytes actually written to disk.
    pub write_bytes: u64,
    /// Bytes that were merged into larger writes (never hit disk alone).
    pub bytes_coalesced: u64,
    /// Number of writes saved by coalescing (ops avoided).
    pub ops_saved: u64,
    /// Disk reads issued.
    pub read_ops: u64,
    /// Bytes read from disk.
    pub read_bytes: u64,
    /// Bytes served from the cache instead of the disk.
    pub read_hits: u64,
    /// Full-cache flushes triggered.
    pub evictions: u64,
}

#[derive(Debug)]
struct CleanPage {
    bytes: Box<[u8]>,
    last_access: u64,
}

#[derive(Debug)]
struct PieceReservation {
    bytes: u64,
    last_progress: u64,
}

/// Write-back cache keyed by (disk handle, offset), plus a small bounded
/// **read-through LRU** for seeding/upload reads: flushed pieces leave the
/// dirty map, so the LRU keeps them resident and repeated upload reads
/// (disk speed ≫ upload speed) are served from RAM instead of disk.
///
/// The cache is the shared memory budget across all torrent sessions, so it
/// also owns the **global in-flight request window** (mechanism 3): how many
/// 16 KiB blocks may be outstanding across every peer of every session
/// before new requests are held back. The cap is derived from the byte
/// budget (`budget / block size`), so a smaller cache automatically throttles
/// concurrency and a bigger one lets a fat pipe stay full.
///
/// It additionally carries the **per-tick global download budget** (the
/// shared half of the engine's token buckets): every session's
/// `fill_pipeline` draws from the same counter, so active torrents
/// collectively can never exceed the global download limit while a lone
/// downloader gets the whole pipe (no more dividing the limit by the number
/// of active torrents and wasting the idle ones' shares).
#[derive(Debug)]
pub struct DiskCache {
    budget: u64,
    used: u64,
    dirty: BTreeMap<(DiskId, u64), Vec<u8>>,
    /// Clean read-through LRU: (disk, offset) → (bytes, last access).
    /// Bounded by [`Self::CLEAN_BUDGET`]; entries are promoted from dirty on
    /// flush and populated on disk reads.
    clean: BTreeMap<(DiskId, u64), CleanPage>,
    clean_used: u64,
    /// Monotonic LRU clock (tick counter, not wall time).
    lru_clock: u64,
    /// Total outstanding request blocks across all sessions (mechanism 3).
    inflight_blocks: usize,
    /// Global in-flight block cap: `budget / BLOCK_LEN`, floored at one.
    max_inflight_blocks: usize,
    pieces: BTreeMap<(InfoHash, u32), PieceReservation>,
    reserved_bytes: u64,
    oversized_reserved: bool,
    /// Per-tick global download budget (bytes) — refilled once per engine
    /// tick from the engine's global download bucket and shared by every
    /// session's pipeline fill (see module docs).
    tick_down_budget: u64,
    /// Stats.
    pub stats: CacheStats,
}

impl DiskCache {
    /// Cap on the clean read cache (1 MiB, kept deliberately modest — it
    /// exists to absorb upload read amplification, not to hold the whole
    /// piece set).
    pub const CLEAN_BUDGET: u64 = 1 << 20;
    const COALESCE_LIMIT: u64 = 1 << 20;
    /// Cap on clean entries (bounds eviction scans under pathological
    /// block-splitting).
    const CLEAN_MAX_ENTRIES: usize = 4096;

    /// Create with a byte budget.
    pub fn new(budget: u64) -> Self {
        let budget = budget.max(1 << 20);
        DiskCache {
            budget,
            used: 0,
            dirty: BTreeMap::new(),
            clean: BTreeMap::new(),
            clean_used: 0,
            lru_clock: 0,
            inflight_blocks: 0,
            // Global in-flight cap: budget / block size, floored at one.
            max_inflight_blocks: usize::try_from(budget / u64::from(crate::consts::BLOCK_LEN))
                .unwrap_or(usize::MAX),
            pieces: BTreeMap::new(),
            reserved_bytes: 0,
            oversized_reserved: false,
            tick_down_budget: u64::MAX,
            stats: CacheStats::default(),
        }
    }

    /// Buffered bytes.
    pub fn used(&self) -> u64 {
        self.used
    }

    // -- global in-flight request window (mechanism 3) ----------------------

    /// Outstanding request blocks across all sessions.
    pub fn inflight_blocks(&self) -> usize {
        self.inflight_blocks
    }

    /// Global in-flight block cap derived from the cache budget.
    pub fn max_inflight_blocks(&self) -> usize {
        self.max_inflight_blocks
    }

    /// Whether a new block request may be issued (the global window is not
    /// exhausted).
    pub fn inflight_available(&self) -> bool {
        self.inflight_blocks < self.max_inflight_blocks
    }

    /// Record one issued block request.
    pub fn inflight_inc(&mut self) {
        self.inflight_blocks = self.inflight_blocks.saturating_add(1);
    }

    /// Release one resolved request (block arrived, cancelled, timed out or
    /// the peer disconnected).
    pub fn inflight_dec(&mut self) {
        self.release_requests(1);
    }

    pub(crate) fn release_requests(&mut self, count: usize) {
        self.inflight_blocks = self.inflight_blocks.saturating_sub(count);
    }

    pub(crate) fn can_reserve_piece(&self, len: u32) -> bool {
        let bytes = u64::from(len);
        if bytes > self.budget {
            !self.oversized_reserved
        } else {
            bytes <= self.budget - self.reserved_bytes
        }
    }

    pub(crate) fn reserve_piece(&mut self, hash: InfoHash, piece: u32, len: u32, now: u64) -> bool {
        let key = (hash, piece);
        if self.pieces.contains_key(&key) {
            return true;
        }
        if !self.can_reserve_piece(len) {
            return false;
        }
        let bytes = u64::from(len);
        if bytes > self.budget {
            self.oversized_reserved = true;
        } else {
            self.reserved_bytes += bytes;
        }
        self.pieces.insert(
            key,
            PieceReservation {
                bytes,
                last_progress: now,
            },
        );
        true
    }

    pub(crate) fn piece_reservations(
        &self,
        hash: InfoHash,
    ) -> impl Iterator<Item = (u32, u64)> + '_ {
        self.pieces
            .range((hash, 0)..=(hash, u32::MAX))
            .map(|((_, piece), entry)| (*piece, entry.last_progress))
    }

    pub(crate) fn touch_piece(&mut self, hash: InfoHash, piece: u32, now: u64) {
        if let Some(entry) = self.pieces.get_mut(&(hash, piece)) {
            entry.last_progress = now;
        }
    }

    pub(crate) fn release_piece(&mut self, hash: InfoHash, piece: u32) {
        if let Some(entry) = self.pieces.remove(&(hash, piece)) {
            if entry.bytes > self.budget {
                self.oversized_reserved = false;
            } else {
                self.reserved_bytes -= entry.bytes;
            }
        }
    }

    pub(crate) fn release_session(&mut self, hash: InfoHash) {
        while let Some((&(_, piece), _)) = self.pieces.range((hash, 0)..=(hash, u32::MAX)).next() {
            self.release_piece(hash, piece);
        }
    }

    // -- shared per-tick global download budget -----------------------------

    /// Refill the per-tick download budget (called once per engine tick
    /// from the engine's global download bucket).
    pub fn set_tick_down_budget(&mut self, v: u64) {
        self.tick_down_budget = v;
    }

    /// Remaining per-tick global download budget (bytes).
    pub fn tick_down_budget(&self) -> u64 {
        self.tick_down_budget
    }

    /// Consume from the shared per-tick download budget.
    pub fn tick_down_consume(&mut self, n: u64) {
        self.tick_down_budget = self.tick_down_budget.saturating_sub(n);
    }

    /// Cache budget.
    pub fn budget(&self) -> u64 {
        self.budget
    }

    /// Buffered bytes for one file.
    pub fn dirty_bytes(&self, disk: DiskId) -> u64 {
        self.dirty
            .range((disk, 0)..=(disk, u64::MAX))
            .map(|(_, v)| v.len() as u64)
            .sum()
    }

    /// Bytes held in the clean read-through LRU.
    pub fn clean_used(&self) -> u64 {
        self.clean_used
    }

    /// Number of dirty blocks awaiting flush (the write-back queue depth).
    pub fn dirty_entries(&self) -> usize {
        self.dirty.len()
    }

    /// Total bytes buffered (dirty + clean).
    pub fn total_buffered(&self) -> u64 {
        self.used.saturating_add(self.clean_used)
    }

    /// Buffer a write. Flushes oldest data first when over budget.
    pub fn write<H: Host>(
        &mut self,
        host: &mut H,
        disk: DiskId,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.write_page(host, disk, offset, Cow::Borrowed(data))
    }

    /// A verified piece wholly inside one file can move into the cache.
    pub(crate) fn write_page<H: Host>(
        &mut self,
        host: &mut H,
        disk: DiskId,
        offset: u64,
        data: Cow<'_, [u8]>,
    ) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let end = offset.checked_add(data.len() as u64).ok_or(Error::Range)?;
        // if a single write exceeds the whole budget, bypass cache
        if data.len() as u64 > self.budget {
            // Preserve write order on this file without draining unrelated files.
            self.flush_disk(host, disk)?;
            self.invalidate_clean(disk, offset, end);
            host.disk_write(disk, offset, &data)?;
            self.stats.write_ops += 1;
            self.stats.write_bytes += data.len() as u64;
            return Ok(());
        }
        // make room
        let incoming = data.len() as u64;
        if self.used > self.budget - incoming {
            let needed = self.used - (self.budget - incoming);
            self.flush_oldest(host, needed)?;
            self.stats.evictions += 1;
        }
        self.invalidate_clean(disk, offset, end);
        self.insert_coalesced(disk, offset, end, data);
        Ok(())
    }

    /// Coalesce `data` at `offset` into the dirty map, merging with
    /// overlapping entries and adjacent runs up to `COALESCE_LIMIT`.
    fn insert_coalesced(&mut self, disk: DiskId, offset: u64, end: u64, data: Cow<'_, [u8]>) {
        let base = self
            .dirty
            .range((disk, 0)..=(disk, offset))
            .next_back()
            .filter(|((_, start), bytes)| {
                let prior_end = start + bytes.len() as u64;
                prior_end > offset || (prior_end == offset && end - start <= Self::COALESCE_LIMIT)
            })
            .map_or(offset, |((_, start), _)| *start);
        let mut old_bytes = 0;
        let mut merged = if let Some(mut prior) = self.dirty.remove(&(disk, base)) {
            old_bytes = prior.len();
            let start = (offset - base) as usize;
            let overlap = data.len().min(prior.len() - start);
            prior[start..start + overlap].copy_from_slice(&data[..overlap]);
            prior.extend_from_slice(&data[overlap..]);
            prior
        } else {
            data.into_owned()
        };
        while let Some((&key, next)) = self.dirty.range((disk, offset)..=(disk, end)).next() {
            if key.1 == end && (end - base).saturating_add(next.len() as u64) > Self::COALESCE_LIMIT
            {
                break;
            }
            let next = self.dirty.remove(&key).unwrap();
            old_bytes += next.len();
            let overlap = (end - key.1).min(next.len() as u64) as usize;
            merged.extend_from_slice(&next[overlap..]);
        }
        if old_bytes > 0 {
            self.stats.ops_saved += 1;
            self.stats.bytes_coalesced += end - offset;
        }
        self.used = self.used - old_bytes as u64 + merged.len() as u64;
        self.dirty.insert((disk, base), merged);
    }

    /// Read-through: serve from dirty pages where possible, else disk.
    pub fn read<H: Host>(
        &mut self,
        host: &mut H,
        disk: DiskId,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let end = offset.checked_add(buf.len() as u64).ok_or(Error::Range)?;
        let mut got = 0usize;
        let mut pos = offset;
        while got < buf.len() {
            let len = (buf.len() - got) as u64;
            // 1) dirty page covering `pos` (write-back hit — no clone needed)
            let dirty_hit = self
                .dirty
                .range(..=(disk, pos))
                .next_back()
                .filter(|((d, o), v)| *d == disk && *o <= pos && pos < *o + v.len() as u64);
            if let Some(((_, page_off), page)) = dirty_hit {
                let in_page = (pos - page_off) as usize;
                let take = core::cmp::min(len as usize, page.len() - in_page);
                buf[got..got + take].copy_from_slice(&page[in_page..in_page + take]);
                got += take;
                pos += take as u64;
                self.stats.read_hits += take as u64;
                continue;
            }
            // 2) clean read cache (upload read amplification)
            let clean_hit = self
                .clean
                .range_mut(..=(disk, pos))
                .next_back()
                .filter(|((d, o), page)| *d == disk && pos < *o + page.bytes.len() as u64);
            if let Some(((_, page_off), entry)) = clean_hit {
                let page = &entry.bytes;
                let in_page = (pos - page_off) as usize;
                let take = core::cmp::min(len as usize, page.len() - in_page);
                buf[got..got + take].copy_from_slice(&page[in_page..in_page + take]);
                got += take;
                pos += take as u64;
                self.stats.read_hits += take as u64;
                // touch LRU (bounded: only when we consumed the tail so the
                // same page gets reused — cheap and keeps hot blocks hot)
                if pos >= page_off + page.len() as u64 {
                    self.lru_clock = self.lru_clock.wrapping_add(1);
                    entry.last_access = self.lru_clock;
                }
                continue;
            }
            // 3) read from disk (and populate the clean cache)
            let disk_end = self
                .dirty
                .range((disk, pos)..(disk, end))
                .next()
                .map_or(end, |(k, _)| k.1);
            let window = (disk_end - pos) as usize;
            let n = host.disk_read(disk, pos, &mut buf[got..got + window])?;
            if n > window {
                return Err(Error::Io);
            }
            if n == 0 {
                break;
            }
            self.stats.read_ops += 1;
            self.stats.read_bytes += n as u64;
            self.promote_clean(disk, pos, Cow::Borrowed(&buf[got..got + n]));
            got += n;
            pos += n as u64;
        }
        Ok(got)
    }

    /// Insert a clean page into the read cache, evicting LRU victims when
    /// over budget. Callers pass data that was just read from (or written
    /// to) disk so repeated upload reads stay in RAM.
    fn promote_clean(&mut self, disk: DiskId, offset: u64, data: Cow<'_, [u8]>) {
        if data.is_empty() || data.len() as u64 > Self::CLEAN_BUDGET {
            return;
        }
        self.lru_clock = self.lru_clock.wrapping_add(1);
        self.invalidate_clean(disk, offset, offset + data.len() as u64);
        // evict LRU victims until under budget
        while self.clean_used + data.len() as u64 > Self::CLEAN_BUDGET
            || self.clean.len() >= Self::CLEAN_MAX_ENTRIES
        {
            let victim = self
                .clean
                .iter()
                .min_by_key(|(_, page)| page.last_access)
                .map(|(k, _)| *k);
            match victim {
                Some(k) => {
                    if let Some(page) = self.clean.remove(&k) {
                        self.clean_used -= page.bytes.len() as u64;
                    }
                }
                None => break,
            }
        }
        self.clean_used += data.len() as u64;
        self.clean.insert(
            (disk, offset),
            CleanPage {
                bytes: data.into_owned().into_boxed_slice(),
                last_access: self.lru_clock,
            },
        );
    }

    pub(crate) fn invalidate_clean(&mut self, disk: DiskId, start: u64, end: u64) {
        while let Some((&key, page)) = self.clean.range((disk, 0)..(disk, end)).next_back() {
            if key.1 + page.bytes.len() as u64 <= start {
                break;
            }
            self.clean_used -= page.bytes.len() as u64;
            self.clean.remove(&key);
        }
    }

    /// Flush everything (sorted, coalesced).
    pub fn flush<H: Host>(&mut self, host: &mut H) -> Result<()> {
        self.flush_oldest(host, u64::MAX)?;
        debug_assert!(self.dirty.is_empty());
        Ok(())
    }

    /// Flush at most `max_bytes` of the oldest dirty data. Bounds the
    /// engine's blocking time on slow disks; the rest is flushed by the
    /// regular cadence. Returns the bytes actually written.
    pub fn flush_bounded<H: Host>(&mut self, host: &mut H, max_bytes: u64) -> Result<u64> {
        self.flush_oldest(host, max_bytes)
    }

    /// Flush all dirty data for one file.
    pub fn flush_disk<H: Host>(&mut self, host: &mut H, disk: DiskId) -> Result<()> {
        while let Some((&key, _)) = self.dirty.range((disk, 0)..=(disk, u64::MAX)).next() {
            self.flush_entry(host, key, u64::MAX)?;
        }
        Ok(())
    }

    /// Flush oldest entries until at least `min_freed` bytes are freed
    /// (or the cache is empty). Writes are merged across contiguous runs.
    fn flush_oldest<H: Host>(&mut self, host: &mut H, min_freed: u64) -> Result<u64> {
        let mut freed = 0u64;
        while freed < min_freed {
            let Some((&key, _)) = self.dirty.first_key_value() else {
                break;
            };
            freed += self.flush_entry(host, key, min_freed - freed)?;
        }
        Ok(freed)
    }

    fn flush_entry<H: Host>(
        &mut self,
        host: &mut H,
        key: (DiskId, u64),
        budget: u64,
    ) -> Result<u64> {
        let page = &self.dirty[&key];
        let len = budget.min(page.len() as u64) as usize;
        host.disk_write(key.0, key.1, &page[..len])?;
        let mut page = self.dirty.remove(&key).unwrap();
        if len < page.len() {
            self.dirty
                .insert((key.0, key.1 + len as u64), page.split_off(len));
        }
        self.used -= len as u64;
        self.stats.write_ops += 1;
        self.stats.write_bytes += len as u64;
        self.promote_clean(key.0, key.1, Cow::Owned(page));
        Ok(len as u64)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::error::Error as E;
    use crate::platform::{ConnId, LogLevel, NetAddr};
    use alloc::collections::BTreeMap;

    /// In-memory host for tests.
    pub(crate) struct MemHost {
        files: BTreeMap<DiskId, Vec<u8>>,
        next_disk: DiskId,
        pub(crate) fail_open: bool,
        pub(crate) fail_writes_to: Option<DiskId>,
        pub(crate) fail_sync: bool,
    }

    impl MemHost {
        pub(crate) fn new() -> Self {
            MemHost {
                files: BTreeMap::new(),
                next_disk: 1,
                fail_open: false,
                fail_writes_to: None,
                fail_sync: false,
            }
        }
        pub(crate) fn data(&self, id: DiskId) -> &[u8] {
            self.files.get(&id).map(|v| v.as_slice()).unwrap_or(&[])
        }
    }

    impl Host for MemHost {
        fn now_ms(&self) -> u64 {
            0
        }
        fn fill_random(&mut self, _buf: &mut [u8]) {}
        fn log(&mut self, _l: LogLevel, _m: &str) {}
        fn http_get(&mut self, _u: &str, _t: u64, _o: &mut alloc::vec::Vec<u8>) -> Result<()> {
            Ok(())
        }
        fn tcp_connect(&mut self, _a: &NetAddr) -> Result<ConnId> {
            Err(E::NotSupported)
        }
        fn tcp_connect_done(&mut self, _id: ConnId) -> Result<()> {
            Err(E::NotSupported)
        }
        fn tcp_send(&mut self, _id: ConnId, _d: &[u8]) -> Result<usize> {
            Err(E::NotSupported)
        }
        fn tcp_recv(&mut self, _id: ConnId, _b: &mut [u8]) -> Result<usize> {
            Err(E::NotSupported)
        }
        fn tcp_close(&mut self, _id: ConnId) {}
        fn udp_open(&mut self, _p: u16) -> Result<()> {
            Ok(())
        }
        fn udp_send(&mut self, _a: &NetAddr, _d: &[u8]) -> Result<()> {
            Ok(())
        }
        fn udp_recv(&mut self, _b: &mut [u8]) -> Result<(NetAddr, usize)> {
            Err(E::WouldBlock)
        }
        fn disk_open(&mut self, _p: &str) -> Result<DiskId> {
            if self.fail_open {
                return Err(E::Io);
            }
            let id = self.next_disk;
            self.next_disk += 1;
            self.files.insert(id, Vec::new());
            Ok(id)
        }
        fn disk_read(&mut self, id: DiskId, offset: u64, buf: &mut [u8]) -> Result<usize> {
            let f = self.files.get(&id).ok_or(E::NotFound)?;
            let start = offset as usize;
            if start >= f.len() {
                return Ok(0);
            }
            let n = core::cmp::min(buf.len(), f.len() - start);
            buf[..n].copy_from_slice(&f[start..start + n]);
            Ok(n)
        }
        fn disk_write(&mut self, id: DiskId, offset: u64, data: &[u8]) -> Result<()> {
            if self.fail_writes_to == Some(id) {
                return Err(E::Io);
            }
            let f = self.files.get_mut(&id).ok_or(E::NotFound)?;
            let start = offset as usize;
            if start + data.len() > f.len() {
                f.resize(start + data.len(), 0);
            }
            f[start..start + data.len()].copy_from_slice(data);
            Ok(())
        }
        fn disk_prealloc(&mut self, id: DiskId, size: u64) -> Result<()> {
            let f = self.files.get_mut(&id).ok_or(E::NotFound)?;
            f.resize(size as usize, 0);
            Ok(())
        }
        fn disk_flush(&mut self, _id: DiskId) -> Result<()> {
            if self.fail_sync {
                Err(E::Io)
            } else {
                Ok(())
            }
        }
        fn disk_close(&mut self, _id: DiskId) {}
    }

    fn file_of(host: &MemHost, id: DiskId) -> Vec<u8> {
        host.data(id).to_vec()
    }

    #[test]
    fn shared_reservations_allow_only_one_oversized_piece() {
        let mut cache = DiskCache::new(1 << 20);
        let a = InfoHash::v1([1; 20]);
        let b = InfoHash::v1([2; 20]);
        assert!(cache.reserve_piece(a, 0, 1 << 20, 0));
        assert!(cache.reserve_piece(a, 0, 1 << 20, 1));
        assert!(!cache.reserve_piece(b, 0, 1, 1));
        assert!(cache.reserve_piece(b, 1, 16 << 20, 1));
        assert!(!cache.reserve_piece(a, 1, 16 << 20, 1));
        cache.release_session(b);
        assert!(cache.reserve_piece(a, 1, 16 << 20, 2));
        cache.release_piece(a, 0);
        assert!(cache.reserve_piece(b, 2, 1 << 20, 2));
    }

    #[test]
    fn verified_page_survives_write_failure_and_is_reused_for_seeding() {
        let mut host = MemHost::new();
        let disk = host.disk_open("data").unwrap();
        let mut cache = DiskCache::new(1 << 20);
        let data = vec![7; 256 << 10];
        let allocation = data.as_ptr();
        cache
            .write_page(&mut host, disk, 0, Cow::Owned(data))
            .unwrap();
        host.fail_writes_to = Some(disk);
        assert_eq!(cache.flush_disk(&mut host, disk), Err(E::Io));
        assert_eq!(cache.dirty_bytes(disk), 256 << 10);
        assert_eq!(cache.clean_used(), 0);
        host.fail_writes_to = None;
        cache.flush_disk(&mut host, disk).unwrap();
        assert_eq!(cache.used(), 0);
        assert_eq!(cache.clean[&(disk, 0)].bytes.as_ptr(), allocation);
        let mut block = [0; 16 << 10];
        assert_eq!(
            cache.read(&mut host, disk, 4096, &mut block),
            Ok(block.len())
        );
        assert_eq!(block.as_slice(), &host.data(disk)[4096..4096 + block.len()]);
        assert_eq!(cache.stats.read_ops, 0);
    }

    #[test]
    fn overlapping_writes_survive_bounded_flush_failure() {
        let mut host = MemHost::new();
        let disk = host.disk_open("data").unwrap();
        let mut cache = DiskCache::new(1 << 20);
        cache.write(&mut host, disk, 0, b"0123456789").unwrap();
        cache.flush(&mut host).unwrap();
        cache.write(&mut host, disk, 2, b"ABC").unwrap();
        cache.write(&mut host, disk, 7, b"XY").unwrap();
        cache.write(&mut host, disk, 4, b"defg").unwrap();
        let mut bytes = [0; 10];
        assert_eq!(cache.read(&mut host, disk, 0, &mut bytes).unwrap(), 10);
        assert_eq!(&bytes, b"01ABdefgY9");
        host.fail_writes_to = Some(disk);
        assert_eq!(cache.flush_bounded(&mut host, 2), Err(E::Io));
        assert_eq!(cache.dirty_bytes(disk), 7);
        host.fail_writes_to = None;
        assert_eq!(cache.flush_bounded(&mut host, 2).unwrap(), 2);
        cache.flush_disk(&mut host, disk).unwrap();
        assert_eq!(host.data(disk), bytes);
    }

    #[test]
    fn coalesces_contiguous_writes() {
        let mut host = MemHost::new();
        let d = host.disk_open("f").unwrap();
        let mut cache = DiskCache::new(1 << 20);
        // write blocks 0..4 of a 16 KiB block stream, one at a time
        for i in 0..4u64 {
            let data = vec![i as u8; 16384];
            cache.write(&mut host, d, i * 16384, &data).unwrap();
        }
        assert_eq!(cache.used(), 4 * 16384);
        assert_eq!(cache.dirty.len(), 1); // merged into one run
        cache.flush(&mut host).unwrap();
        assert_eq!(cache.stats.write_ops, 1); // single disk write!
        let f = file_of(&host, d);
        assert_eq!(f.len(), 4 * 16384);
        for i in 0..4u64 {
            let start = (i * 16384) as usize;
            assert_eq!(f[start], i as u8);
        }
    }

    #[test]
    fn read_serves_from_cache() {
        let mut host = MemHost::new();
        let d = host.disk_open("f").unwrap();
        let mut cache = DiskCache::new(1 << 20);
        cache.write(&mut host, d, 0, &[9u8; 100]).unwrap();
        // nothing on disk yet
        assert_eq!(host.data(d).len(), 0);
        let mut buf = [0u8; 50];
        let n = cache.read(&mut host, d, 25, &mut buf).unwrap();
        assert_eq!(n, 50);
        assert!(buf.iter().all(|&b| b == 9));
        // no disk read happened for the cached portion
        assert_eq!(cache.stats.read_ops, 0);
    }

    #[test]
    fn flushes_under_pressure() {
        let mut host = MemHost::new();
        let d = host.disk_open("f").unwrap();
        // minimum budget is 1 MiB (clamped in `new`); use that as the cap
        let budget = 1 << 20;
        let mut cache = DiskCache::new(budget);
        // write 8 MiB in 16 KiB blocks
        for i in 0..512u64 {
            cache
                .write(&mut host, d, i * 16384, &vec![(i % 251) as u8; 16384])
                .unwrap();
        }
        // cache stayed bounded
        assert!(
            cache.used() <= budget,
            "used={} budget={} dirty_entries={}",
            cache.used(),
            budget,
            cache.dirty.len()
        );
        // everything eventually on disk
        cache.flush(&mut host).unwrap();
        let f = file_of(&host, d);
        assert_eq!(f.len(), 8 << 20);
        assert_eq!(f[0], 0);
        // last block is index 511 => value = 511 % 251 = 9
        assert_eq!(f[(8 << 20) - 1], 9);
    }

    #[test]
    fn flush_disk_only_one_file() {
        let mut host = MemHost::new();
        let a = host.disk_open("a").unwrap();
        let b = host.disk_open("b").unwrap();
        let mut cache = DiskCache::new(1 << 20);
        cache.write(&mut host, a, 0, &[1u8; 10]).unwrap();
        cache.write(&mut host, b, 0, &[2u8; 10]).unwrap();
        cache.flush_disk(&mut host, a).unwrap();
        assert_eq!(host.data(a).len(), 10);
        assert_eq!(host.data(b).len(), 0);
        cache.flush(&mut host).unwrap();
        assert_eq!(host.data(b).len(), 10);
    }

    #[test]
    fn oversized_write_preserves_other_files_and_flush_order() {
        let mut host = MemHost::new();
        let a = host.disk_open("a").unwrap();
        let b = host.disk_open("b").unwrap();
        let mut cache = DiskCache::new(1 << 20);
        cache.write(&mut host, a, 0, b"old suffix").unwrap();
        cache.write(&mut host, b, 0, b"pending").unwrap();
        host.fail_writes_to = Some(b);
        let payload = vec![7; (1 << 20) + 1];
        cache.write(&mut host, a, 3, &payload).unwrap();
        assert_eq!(&host.data(a)[..3], b"old");
        assert_eq!(&host.data(a)[3..], payload);
        assert_eq!(cache.dirty_bytes(b), 7);
        assert_eq!(cache.flush(&mut host), Err(E::Io));
        host.fail_writes_to = None;
        cache.flush(&mut host).unwrap();
        assert_eq!(host.data(b), b"pending");
    }

    #[test]
    fn coalescing_stops_at_the_adjacent_run_limit() {
        let mut host = MemHost::new();
        let disk = host.disk_open("file").unwrap();
        let limit = DiskCache::COALESCE_LIMIT;
        let mut cache = DiskCache::new(2 * limit);
        let data = vec![1; limit as usize];
        cache.write(&mut host, disk, limit, &data).unwrap();
        cache.write(&mut host, disk, 0, &data).unwrap();
        assert_eq!(cache.dirty_entries(), 2);
        cache.write(&mut host, disk, limit - 1, b"xy").unwrap();
        cache.flush(&mut host).unwrap();
        assert_eq!(
            &host.data(disk)[limit as usize - 1..limit as usize + 1],
            b"xy"
        );
    }
}
