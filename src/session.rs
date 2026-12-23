//! Per-torrent session: owns peer connections, piece/block bookkeeping, the
//! utility scheduler, tracker/DHT/PEX discovery, metadata fetching (magnet
//! links), receipts and the swarm monitor; talks outward via [`SessionCtx`].

use crate::bitfield::Bitfield;
use crate::consts::BLOCK_LEN;
use crate::dht::Dht;
use crate::disk_cache::DiskCache;
use crate::engine::EngineEvent;
use crate::error::{Error, Result};
use crate::leech::{self, BanManager, BanReason, LeechConfig, PeerChokeView, ReputationStore};
use crate::magnet::Magnet;
use crate::metainfo::{InfoHash, Torrent};
use crate::monitoring::{DiscoverySource, FailureCategory, SwarmMonitor};
use crate::picker::{PickOptions, Picker};
use crate::piece::{block_count_for, PieceTracker};
use crate::platform::{ConnId, Host, NetAddr};
use crate::ratelimit::TokenBucket;
use crate::receipt::ReceiptBook;
use crate::scheduler::{ContentGoal, Scheduler, SchedulerConfig};
use crate::socks::{self as socks_mod, ProxyConfig};
use crate::swarm::{Peer, PeerPhase};
use crate::tracker::{self, AnnounceParams, Event as TrackerEvent, TrackerResponse};
use crate::verify::VerifyJob;
use crate::wire::{
    reserved as wire_reserved, ExtHandshake, Handshake, Message, MetadataMsg, PexMsg,
};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;

/// How often a session re-issues its DHT `get_peers` lookup while running.
/// `get_peers` is idempotent (it never duplicates an active lookup), so a
/// lookup pruned early — e.g. started before the bootstrap populated the
/// routing table — is re-created here once the DHT has something to ask.
const DHT_ANNOUNCE_INTERVAL_MS: u64 = 60_000;

/// After we fully serve our metadata dict to a peer (ut_metadata), drop it when it shows no real
/// interaction (piece request/data) within this window — harvesters/dead conns must not squat capacity.
const METADATA_SERVED_IDLE_TIMEOUT_MS: u64 = 10_000;

/// A `ut_metadata` request left unanswered for this long is released and
/// re-issued to another peer.
const METADATA_REQUEST_TIMEOUT_MS: u64 = 30_000;

const MAX_METADATA_REQUESTS: u32 = 8;

/// Release stalled piece reservations so unrelated downloads can advance.
const PIECE_IDLE_MS: u64 = 120_000;

/// A corrupt-feeding peer is retried (fresh fetch), but a hostile peer that
/// always returns garbage must not make us loop forever.
const MAX_METADATA_HASH_FAILS: u32 = 5;

/// HTTP tracker request timeout. Kept generous (15 s) — a slow-but-working
/// tracker must not be parked just because the rotation is fast.
const HTTP_ANNOUNCE_TIMEOUT_MS: u64 = 15_000;

/// Extra per-outstanding-block time added to the per-request timeout
/// (Issue 2 resilience). A deep pipeline means the LAST block a peer owes
/// us has every earlier block ahead of it in the peer's upload queue; a
/// flat timeout that ignores pipeline depth burns healthy seeds as "too
/// slow" and the swarm collapses mid-download ("fast, then suddenly
/// disconnected"). Effective timeout = `request_timeout_ms` +
/// `requests_in_flight × PIPELINE_TIMEOUT_GRACE_MS`.
const PIPELINE_TIMEOUT_GRACE_MS: u64 = 250;

/// How long after losing the last ready peer the session waits before
/// force-refreshing the swarm (tracker announce + DHT lookup). Without
/// this, a download that drops all peers waits out the announce interval
/// (up to 30 s+) doing nothing.
const SWARM_EMPTY_REANNOUNCE_MS: u64 = 5_000;

/// How many HTTP trackers one announce call fires at once (bounded by the
/// async worker's concurrency). Batched announce means a magnet (metadata
/// fetch) reaches its full tracker set quickly instead of one tracker per
/// 15-second window.
const HTTP_ANNOUNCE_BATCH: usize = 4;

/// Per-file download priority (selective download).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilePriority {
    /// Do not download this file (pieces touching only skipped files are
    /// never requested; a torrent is complete once all *selected* pieces
    /// verify).
    Skip,
    /// Default priority.
    Normal,
    /// Download before Normal (piece score multiplier).
    High,
}

impl FilePriority {
    /// Piece score multiplier (Skip → excluded from picking).
    pub fn multiplier(self) -> i64 {
        match self {
            FilePriority::Skip => 0,
            FilePriority::Normal => 1,
            FilePriority::High => 4,
        }
    }

    /// Stable byte for persistence (0=Skip, 1=Normal, 2=High).
    pub fn to_byte(self) -> u8 {
        match self {
            FilePriority::Skip => 0,
            FilePriority::Normal => 1,
            FilePriority::High => 2,
        }
    }
}

/// Decode a persisted priority byte (unknown values degrade to Normal).
fn file_priority_from_u8(b: u8) -> FilePriority {
    match b {
        0 => FilePriority::Skip,
        1 => FilePriority::Normal,
        2 => FilePriority::High,
        _ => FilePriority::Normal,
    }
}

/// Web-seed URL path for a file: percent-encoded path components joined
/// with '/'.
fn web_seed_path(f: &crate::metainfo::FileEntry) -> String {
    let mut s = String::new();
    for (i, c) in f.path.iter().enumerate() {
        if i > 0 {
            s.push('/');
        }
        s.push_str(&crate::magnet::percent_encode(c));
    }
    s
}

/// Web seed (BEP-19) download options.
#[derive(Debug, Clone)]
pub struct WebSeedConfig {
    /// Enable fetching pieces from web seeds.
    pub enabled: bool,
    /// Per-block HTTP timeout (ms). Web seed blocks are fetched one per
    /// engine tick through the blocking host HTTP seam.
    pub timeout_ms: u64,
    /// Consecutive failures before rotating to the next seed / backing off.
    pub max_fails: u32,
    /// Backoff after every seed failed (ms).
    pub backoff_ms: u64,
}

impl Default for WebSeedConfig {
    fn default() -> Self {
        WebSeedConfig {
            enabled: true,
            timeout_ms: 10_000,
            max_fails: 5,
            backoff_ms: 60_000,
        }
    }
}

/// A live, UI-consumable view of one connected peer (see
/// [`crate::engine::Engine::peer_snapshot`]).
#[derive(Debug, Clone)]
pub struct PeerSnapshot {
    /// Human-readable endpoint (`ip:port`).
    pub addr: String,
    /// Fingerprinted client tag (e.g. `qBittorrent`, `未知`).
    pub client: String,
    /// ISO-3166 alpha-2 country code (`[0, 0]` when unknown / private), from
    /// the embedded IP2Location LITE table — drives the flag shown before
    /// the address in the Peers tab.
    pub cc: [u8; 2],
    /// 0=Connecting 1=Handshake 2=Ready 3=Closed.
    pub phase: u8,
    /// Whether the peer is a seed (has every piece).
    pub is_seed: bool,
    /// Smoothed download rate (bytes/s).
    pub down_rate: u32,
    /// Smoothed upload rate (bytes/s).
    pub up_rate: u32,
    /// Outstanding request blocks on this connection.
    pub in_flight: u32,
}

/// Disk file allocation strategy (fragmentation vs. upfront cost).
///
/// BitTorrent pieces arrive in roughly random order; a file that simply
/// grows block-by-block gets scattered clusters on HDDs. Reserving the full
/// logical extent when the file is first opened lets the OS lay out the
/// whole file contiguously in one pass — the single biggest fragmentation
/// win, at the cost of reserving the final size up front.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Preallocation {
    /// No upfront allocation — files grow as pieces land. Least startup
    /// I/O, most fragmentation on rotating media.
    Off = 0,
    /// Reserve the full logical extent at open time (contiguous layout),
    /// but consume disk space only for data actually written. On Windows
    /// this is implemented as a sparse file (`FSCTL_SET_SPARSE` +
    /// `SetEndOfFile`); elsewhere it is a plain `set_len`.
    #[default]
    Sparse = 1,
    /// Reserve the full extent and physically write it out. Best
    /// contiguous layout on all filesystems; costs the full disk size and
    /// an initial write pass for every file.
    Full = 2,
}

impl Preallocation {
    /// Stable numeric code for config / FFI.
    pub fn code(self) -> u8 {
        self as u8
    }

    /// Decode a stable numeric code, defaulting to [`Preallocation::Sparse`]
    /// (the safe middle ground: fragmentation resistance without wasting
    /// disk space on sparse-capable filesystems).
    pub fn from_code(c: u8) -> Self {
        match c {
            2 => Preallocation::Full,
            0 => Preallocation::Off,
            _ => Preallocation::Sparse,
        }
    }
}

/// Per-torrent configuration.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Save directory (host-resolved path).
    pub save_dir: String,
    /// Max concurrent peers.
    pub max_peers: u32,
    /// Outstanding request blocks per peer (mechanism 1). This value is
    /// copied onto each peer at attach time and enforced as its pipeline
    /// depth; it is also advertised to the peer via the extended handshake
    /// `reqq` field.
    pub request_pipeline: u32,
    /// Per-request timeout (ms, mechanism 2): a block requested from a peer
    /// that is not answered within this window is released and re-issued to
    /// another peer.
    pub request_timeout_ms: u64,
    /// Consecutive request timeouts on one peer before it is disconnected
    /// and blacklisted (mechanism 2's punishment limit).
    pub max_request_timeouts: u32,
    /// Endgame activation threshold (pieces).
    pub endgame_pieces: u32,
    /// Enable content-aware scheduling (head/tail for video).
    pub smart_scheduling: bool,
    /// Anti-leech choke policy.
    pub leech: LeechConfig,
    /// Scheduler weights.
    pub scheduler: SchedulerConfig,
    /// Wall-clock seed for receipts.
    pub node_secret: [u8; 32],
    /// Extra tracker URLs merged into every session (e.g. refreshed from
    /// [`crate::consts::TRACKERS_LIST_URL`]).
    pub trackers: Vec<String>,
    /// Add built-in fallback trackers to public tasks. Also use
    /// [`crate::trackerlist::DEFAULT_TRACKERS`] when no usable announce URL is configured.
    pub use_default_trackers: bool,
    /// Per-task upload limit in bytes/second (0 = unlimited).
    pub upload_limit_bps: u64,
    /// Per-task download limit in bytes/second (0 = unlimited).
    pub download_limit_bps: u64,
    /// Per-file priorities (index = file index). Missing entries = Normal.
    pub file_priorities: Vec<FilePriority>,
    /// SOCKS5 proxy (Tor / I2P) for this session. When set, the session is
    /// outbound-only: it never advertises a reachable port, drops UDP
    /// trackers, and routes HTTP tracker announces through the proxy.
    pub proxy: Option<ProxyConfig>,
    /// Web seed (BEP-19) options.
    pub webseed: WebSeedConfig,
    /// Local TCP/DHT listen port (used for PEX port advertisement when no
    /// externally-confirmed port is available).
    pub listen_port: u16,
    /// Disk file allocation strategy. Applied when a torrent's files are
    /// first opened. Changing it only
    /// affects torrents added afterwards.
    pub preallocation: Preallocation,
}

impl Default for SessionConfig {
    fn default() -> Self {
        SessionConfig {
            save_dir: String::from("."),
            max_peers: 80,
            request_pipeline: crate::consts::REQUEST_PIPELINE,
            request_timeout_ms: crate::consts::REQUEST_TIMEOUT_MS,
            max_request_timeouts: crate::consts::MAX_REQUEST_TIMEOUTS,
            endgame_pieces: 32,
            smart_scheduling: true,
            leech: LeechConfig::default(),
            scheduler: SchedulerConfig::default(),
            node_secret: [0u8; 32],
            trackers: Vec::new(),
            proxy: None,
            webseed: WebSeedConfig::default(),
            listen_port: crate::consts::DEFAULT_PORT,
            use_default_trackers: true,
            upload_limit_bps: 0,
            download_limit_bps: 0,
            file_priorities: Vec::new(),
            preallocation: Preallocation::default(),
        }
    }
}

/// Torrent lifecycle status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// Waiting for metadata (magnet link).
    FetchingMetadata,
    /// Downloading.
    Downloading,
    /// All pieces verified; serving.
    Seeding,
    /// Paused by the user.
    Paused,
    /// Stopped (files closed).
    Stopped,
    /// The current run failed. Retry I/O or metadata hash failures with `start`.
    Failed,
}

/// Tracker transport kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerKind {
    /// HTTP(S).
    Http,
    /// UDP (BEP-15).
    Udp,
}

/// UDP tracker state machine phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UdpPhase {
    Idle,
    ConnectSent,
    AnnounceSent,
}

/// State for one tracker URL.
#[derive(Debug, Clone)]
pub struct TrackerState {
    /// Announce URL.
    pub url: Vec<u8>,
    /// Transport kind.
    pub kind: TrackerKind,
    /// BEP-12 tier index (0 = the torrent's own first tier). Announcements
    /// walk tiers in order; within a tier, trackers are round-robined.
    /// URLs not declared in the torrent (config extras, community
    /// fallbacks) share the tier after the highest declared one.
    pub tier: u32,
    /// Announce interval.
    pub interval: u64,
    /// Next announce time (ms).
    pub next_announce: u64,
    /// HTTP announce in-flight guard: no second HTTP connection for this tracker until this
    /// deadline (ms) passes; makes duplicate pending connections impossible across re-entrant paths.
    pub http_pending_until: u64,
    /// Async HTTP job id of the in-flight announce (0 = none). The engine never blocks on
    /// trackers: the request runs on the host's worker; the result lands via on_http_job_done.
    pub http_job_id: u64,
    /// Last failure reason.
    pub failure: Option<String>,
    /// Consecutive failures (>= 3 pauses this tracker until one succeeds).
    pub fails: u32,
    /// UDP state.
    pub udp: UdpTrackerState,
}

/// UDP tracker bookkeeping.
#[derive(Debug, Clone)]
pub struct UdpTrackerState {
    // The most recent lifecycle event still waiting for a transport slot.
    queued_event: TrackerEvent,
    phase: UdpPhase,
    event: TrackerEvent,
    conn_id: u64,
    tid: u32,
    /// Consecutive transmissions of the current request (connect or
    /// announce) without a reply; past [`Self::MAX_ATTEMPTS`] the endpoint
    /// is rotated and the tracker counts a failure.
    attempts: u32,
    /// Resolved endpoints for the tracker hostname (all DNS records, so a
    /// dead/misbehaving record falls back to the next one). The first
    /// element is the one currently in use.
    addrs: Vec<NetAddr>,
    /// Index into `addrs` currently in use (rotated on failure).
    addr_idx: usize,
    sent_at: u64,
}

impl TrackerState {
    fn pending(&self) -> bool {
        self.http_job_id != 0 || self.udp.phase != UdpPhase::Idle
    }

    fn due_at(&self) -> u64 {
        if self.http_job_id != 0 {
            return self.http_pending_until;
        }
        match self.udp.phase {
            UdpPhase::Idle => self.next_announce,
            UdpPhase::ConnectSent => self.udp.sent_at.saturating_add(3_000),
            UdpPhase::AnnounceSent => self.udp.sent_at.saturating_add(15_000),
        }
    }

    fn back_off(&mut self, now: u64) {
        self.next_announce = now.saturating_add(30_000 << self.fails.saturating_sub(1).min(5));
    }
}

impl UdpTrackerState {
    /// Retransmissions before the endpoint is rotated and the tracker
    /// counts a failure (UDP is lossy; a single dropped packet must not
    /// cost a 15 s stall).
    const MAX_ATTEMPTS: u32 = 3;
}

impl Default for UdpTrackerState {
    fn default() -> Self {
        UdpTrackerState {
            queued_event: TrackerEvent::None,
            phase: UdpPhase::Idle,
            event: TrackerEvent::None,
            conn_id: 0,
            tid: 0,
            attempts: 0,
            addrs: Vec::new(),
            addr_idx: 0,
            sent_at: 0,
        }
    }
}

impl UdpTrackerState {
    /// The endpoint currently in use, if any.
    fn current_addr(&self) -> Option<NetAddr> {
        self.addrs.get(self.addr_idx).copied()
    }
    /// Advance to the next DNS record (fallback on failure). Returns the
    /// new endpoint, if any.
    fn next_addr(&mut self) -> Option<NetAddr> {
        if self.addrs.len() <= 1 {
            return self.current_addr();
        }
        self.addr_idx = (self.addr_idx + 1) % self.addrs.len();
        self.addrs.get(self.addr_idx).copied()
    }
}

/// Metadata (magnet) fetch state.
#[derive(Debug, Clone)]
pub struct MetadataFetch {
    /// Total metadata size.
    pub size: u32,
    /// Received metadata pieces (piece index → bytes).
    pub pieces: BTreeMap<u32, Vec<u8>>,
    /// Requested pieces.
    pub requested: Bitfield,
    /// Outstanding requests.
    pub outstanding: u32,
}

impl Default for MetadataFetch {
    fn default() -> Self {
        Self {
            size: 0,
            pieces: BTreeMap::new(),
            // Piece zero is requestable before any peer tells us the size.
            requested: Bitfield::new(1),
            outstanding: 0,
        }
    }
}

/// One parallel in-flight web-seed (BEP-19) block fetch.
#[derive(Debug, Clone, Copy)]
pub struct WebSeedJob {
    /// Async HTTP job id (routes the result back).
    pub job_id: u64,
    /// Piece being fetched.
    pub piece: u32,
    /// Block index within the piece.
    pub block: u16,
    /// Expected body length.
    pub len: u64,
    /// Mirror (index into `web_seeds`) this block was assigned to.
    pub seed: usize,
}

/// One in-progress web-seed (BEP-19) piece fetch.
///
/// Web seeds are fetched through the host's async HTTP seam (falling back
/// to the blocking range GET on hosts without a worker), so the engine
/// thread never stalls on a web-seed request and the memory footprint stays
/// a single piece.
///
/// **Multi-mirror (多镜像下载):** a torrent's `url-list` mirrors are used
/// **simultaneously** — up to `WebSeedState::MAX_INFLIGHT` blocks are in flight
/// at once, each assigned to a different mirror (round-robin, skipping
/// mirrors that have failed [`WebSeedConfig::max_fails`] times). Mirror A
/// does not wait for mirror B, so aggregate download speed scales with the
/// number of healthy mirrors instead of being serialized one block at a
/// time.
#[derive(Debug, Clone, Default)]
pub struct WebSeedState {
    /// Piece currently being fetched (None = idle).
    pub piece: Option<u32>,
    /// Next block index to request.
    pub next_block: u16,
    /// Total blocks in the current piece.
    pub total_blocks: u16,
    /// Bytes through the highest returned range. Holes are tracked by outstanding jobs.
    pub data: Vec<u8>,
    /// Round-robin cursor across mirrors.
    pub seed_idx: usize,
    /// Consecutive failures per mirror (index-aligned with `web_seeds`).
    pub seed_fails: Vec<u32>,
    /// Backoff deadline (ms) before retrying after ALL mirrors failed.
    pub retry_at: u64,
    /// Parallel in-flight block fetches across mirrors.
    pub in_flight: Vec<WebSeedJob>,
    /// Failed HTTP ranges pending another attempt on a healthy mirror.
    pub retry_blocks: Vec<u16>,
}

impl WebSeedState {
    /// Max parallel block fetches (16 KiB each → ≤ 64 KiB in flight per
    /// session). Large enough to spread a piece across several mirrors,
    /// small enough to bound memory and HTTP worker pressure.
    const MAX_INFLIGHT: usize = 4;
}

/// The per-torrent session.
pub struct TorrentSession {
    /// Parsed torrent (None until metadata arrives for magnets).
    pub torrent: Option<Torrent>,
    /// Infohash (known even for magnets).
    pub info_hash: InfoHash,
    /// 20-byte hash used for tracker/DHT announces.
    pub tracker_hash: [u8; 20],
    /// Status.
    pub status: SessionStatus,
    /// Save dir.
    pub save_dir: String,
    /// Piece tracker.
    pub pieces: PieceTracker,
    /// Scheduler.
    pub scheduler: Scheduler,
    /// Peers by connection id.
    pub peers: BTreeMap<ConnId, Peer>,
    /// Blocks → requesting peers (endgame cancels).
    requested_by: BTreeMap<(u32, u16), Vec<ConnId>>,
    /// When each block request was issued (ms) — the mechanism-2 timeout
    /// clock. A (piece, block) whose age exceeds `request_timeout_ms` is
    /// released and re-issued to a healthier peer.
    requested_at: BTreeMap<(u32, u16), u64>,
    /// Per-piece peer availability counts.
    pub availability: Vec<u32>,
    /// Sparse piece buffers, indexed by piece and then by standard block.
    assembling: BTreeMap<u32, crate::piece::Assembly>,
    /// Open file handles aligned with torrent.files; `None` = the file is
    /// SKIPPED (no selected piece) and is never opened or preallocated, so
    /// a selective download never even creates a `.part` file for files the
    /// user did not choose.
    files: Vec<Option<crate::platform::DiskId>>,
    /// Set when per-file priorities change at runtime: `tick` re-runs
    /// [`Self::open_files`] so files newly selected get opened (and freshly
    /// skipped ones simply stay closed).
    files_need_reopen: bool,
    /// Set when per-piece priorities change (a file skipped at runtime):
    /// `tick` cancels outstanding requests for now-unwanted pieces and
    /// returns their global in-flight slots (needs the cache, hence ctx).
    requests_need_priority_sweep: bool,
    /// Trackers.
    pub trackers: Vec<TrackerState>,
    /// Tracker round-robin position.
    tracker_cursor: usize,
    private_tracker: Option<Vec<u8>>,
    /// Next announce due time (ms).
    pub announce_at: u64,
    /// Started at (ms).
    pub started_at: u64,
    /// Bytes downloaded (payload).
    pub downloaded_bytes: u64,
    /// Bytes uploaded (payload).
    pub uploaded_bytes: u64,
    /// Bytes received but discarded (duplicate blocks, oversized frames).
    pub discarded_bytes: u64,
    /// Last choke pass time.
    last_unchoke_at: u64,
    /// Optimistic unchoke peer.
    optimistic: Option<ConnId>,
    /// When the optimistic slot was assigned (ms).
    optimistic_at: u64,
    /// Endgame active.
    pub endgame: bool,
    /// Peers queued for connection (drained by the engine).
    pub connect_queue: Vec<(NetAddr, DiscoverySource)>,
    /// Last queue admission per endpoint. Also bounds repeated dials from cached DHT results.
    candidate_history: BTreeMap<NetAddr, u64>,
    /// DHT lookup started.
    dht_started: bool,
    /// Last time a DHT `get_peers` lookup was issued (ms).
    last_dht_announce: u64,
    /// A `Started` announce is queued (start/resume/metadata-install). The
    /// blocking HTTP announce is deferred to the tick so the DHT lookup is
    /// never held up by it.
    pending_started_announce: bool,
    /// Last PEX broadcast.
    last_pex_at: u64,
    /// Peers known for PEX.
    pex_known: Vec<NetAddr>,
    /// Externally-observed port candidates (port → witness peer + time),
    /// from extended-handshake `yourport` and PEX `p` fields. Used to
    /// advertise the best-known external port through PEX.
    external_ports: BTreeMap<u16, Vec<(NetAddr, u64)>>,
    /// Metadata fetch state.
    metadata: Option<MetadataFetch>,
    /// Explicit magnet trackers retained until metadata reveals the private flag.
    magnet_trackers: Vec<String>,
    /// Explicit BEP-9 endpoints survive a pause and can retry after disconnect.
    magnet_peers: Vec<NetAddr>,
    next_peer_retry: u64,
    /// Wall time (ms) of the last issued `ut_metadata` request.
    last_metadata_request_at: u64,
    layers: Option<crate::piece_layers::LayerFetch>,
    proofs: crate::piece_layers::ProofCache,
    /// A peer that feeds corrupt metadata is retried (fresh fetch) up to this cap,
    /// then the session fails instead of looping forever against a lying peer.
    metadata_hash_fails: u32,
    /// Web seeds (BEP-19) for direct HTTP piece download.
    web_seeds: Vec<String>,
    /// Web-seed (BEP-19) fetch state.
    webseed: WebSeedState,
    /// Monitor.
    pub monitor: SwarmMonitor,
    /// Receipt book.
    pub receipt_book: ReceiptBook,
    /// Anti-leech ban list.
    pub bans: BanManager,
    /// Persistent anti-leech reputation (across disconnects and sessions).
    pub reputation: ReputationStore,
    /// Last worst-peer eviction pass (ms).
    last_evict_at: u64,
    /// Per-task upload rate bucket (0 = unlimited).
    pub upload_limit: TokenBucket,
    /// Per-task download rate bucket (0 = unlimited).
    pub download_limit: TokenBucket,
    /// Per-tick upload allowance granted by the engine (global slice).
    pub tick_up_allowance: u64,
    /// Per-tick remaining download allowance granted by the engine.
    pub tick_down_remaining: u64,
    /// Per-piece priority multiplier (0 = skipped).
    piece_priorities: Vec<u8>,
    /// Number of pieces selected for download (skipped pieces excluded).
    selected_piece_count: u32,
    selected_have: u32,
    verified_bytes: u64,
    /// Two-phase magnet hold: when set, the session keeps fetching metadata
    /// and running discovery but requests NO data pieces (every piece
    /// priority is forced to 0) until per-file priorities are committed via
    /// [`Self::set_file_priorities`] or [`Self::set_hold_data(false)`].
    hold_data_until_priorities: bool,
    /// Unique payload bytes supplied by each connection, pending the piece hash.
    piece_suppliers: BTreeMap<u32, BTreeMap<ConnId, u32>>,
    /// Assembled pieces handed to the verifier (piece → bytes), drained by
    /// the engine each tick.
    pending_verify: BTreeMap<u32, Vec<u8>>,
    /// Last time the swarm became empty and was force-refreshed (ms;
    /// 0 = never) — bounds the resilience re-announce.
    last_swarm_empty_at: u64,
    /// Pieces awaiting a verification result.
    verifying: BTreeSet<u32>,
    /// Pool-assigned identifier for this run, invalidated on pause or stop.
    pub(crate) verify_generation: u64,
    /// Config.
    pub cfg: SessionConfig,
}

/// Everything a session needs from the world during a tick.
pub struct SessionCtx<'a, H: Host> {
    /// Host.
    pub host: &'a mut H,
    /// Shared disk cache.
    pub cache: &'a mut DiskCache,
    /// Our peer id.
    pub peer_id: [u8; 20],
    /// Our listen port.
    pub port: u16,
    /// Current time (ms).
    pub now: u64,
    /// DHT (optional).
    pub dht: Option<&'a mut Dht>,
    /// Event sink.
    pub events: &'a mut Vec<EngineEvent>,
}

impl TorrentSession {
    /// Cap on remembered PEX endpoints (flood bound).
    const MAX_PEX_KNOWN: usize = 2048;
    /// Cap on the per-peer outgoing byte buffer (memory + upload-fairness
    /// bound under throttling).
    const MAX_PEER_OUT_BUF: usize = 512 * 1024;

    /// Create a session from a parsed torrent.
    pub fn from_torrent(torrent: Torrent, cfg: SessionConfig, now: u64) -> Result<TorrentSession> {
        torrent.validate_layout()?;
        let info_hash = torrent.info_hash;
        let tracker_hash = tracker_hash_of(&info_hash);
        let piece_count = torrent.piece_count();
        let scheduler = if cfg.smart_scheduling {
            Scheduler::new(&torrent, cfg.scheduler)
        } else {
            Scheduler::with_goal(&torrent, ContentGoal::Generic, cfg.scheduler)
        };
        let trackers = seed_trackers(
            torrent
                .announce_list
                .iter()
                .enumerate()
                .flat_map(|(ti, tier)| tier.iter().cloned().map(move |url| (ti as u32, url)))
                .chain(torrent.announce.iter().cloned().map(|url| (0u32, url))),
            &cfg,
            torrent.private,
        );

        let monitor = SwarmMonitor::new(
            info_hash.to_hex(),
            torrent.total_size,
            now,
            torrent.total_size.max(1),
        );
        let (piece_priorities, selected_piece_count) =
            compute_piece_priorities(&torrent, &cfg.file_priorities);
        let max_bans = cfg.leech.max_bans;
        // Per-task upload limits use the tolerance-tight bucket (the same
        // ceiling spec as the global upload limit); download keeps the
        // classic burst so a fresh task can fill the pipe.
        let upload_limit = TokenBucket::new_upload(cfg.upload_limit_bps, now);
        let download_limit = TokenBucket::new(cfg.download_limit_bps, now);
        Ok(TorrentSession {
            info_hash,
            tracker_hash,
            status: SessionStatus::Stopped,
            save_dir: cfg.save_dir.clone(),
            pieces: PieceTracker::new(piece_count, torrent.piece_length),
            scheduler,
            peers: BTreeMap::new(),
            requested_by: BTreeMap::new(),
            requested_at: BTreeMap::new(),
            availability: vec![0; piece_count as usize],
            assembling: BTreeMap::new(),
            files: Vec::new(),
            files_need_reopen: false,
            requests_need_priority_sweep: false,
            trackers,
            tracker_cursor: 0,
            private_tracker: None,
            announce_at: 0,
            started_at: 0,
            downloaded_bytes: 0,
            uploaded_bytes: 0,
            discarded_bytes: 0,
            last_unchoke_at: 0,
            optimistic: None,
            optimistic_at: 0,
            endgame: false,
            connect_queue: Vec::new(),
            candidate_history: BTreeMap::new(),
            dht_started: false,
            last_dht_announce: 0,
            pending_started_announce: false,
            last_pex_at: 0,
            pex_known: Vec::new(),
            external_ports: BTreeMap::new(),
            metadata: None,
            magnet_trackers: Vec::new(),
            magnet_peers: Vec::new(),
            next_peer_retry: 0,
            layers: None,
            proofs: Default::default(),
            last_metadata_request_at: 0,
            metadata_hash_fails: 0,
            web_seeds: torrent
                .web_seeds
                .iter()
                .map(|w| String::from_utf8_lossy(w).into_owned())
                .collect(),
            webseed: WebSeedState::default(),
            monitor,
            receipt_book: ReceiptBook::new(info_hash.full()),
            bans: BanManager::new(max_bans),
            reputation: ReputationStore::new(cfg.leech.rep_store_cap, cfg.leech.rep_ttl_ms),
            last_evict_at: 0,
            upload_limit,
            download_limit,
            tick_up_allowance: 0,
            tick_down_remaining: 0,
            piece_priorities,
            selected_piece_count,
            selected_have: 0,
            verified_bytes: 0,
            hold_data_until_priorities: false,
            piece_suppliers: BTreeMap::new(),
            pending_verify: BTreeMap::new(),
            verifying: BTreeSet::new(),
            verify_generation: 0,
            last_swarm_empty_at: 0,
            torrent: Some(torrent),
            cfg,
        })
    }

    /// Create a session from a magnet link (metadata will be fetched).
    pub fn from_magnet(magnet: &Magnet, cfg: SessionConfig, now: u64) -> Result<TorrentSession> {
        let info_hash = magnet.info_hash.ok_or(Error::Magnet)?;
        let tracker_hash = tracker_hash_of(&info_hash);
        let trackers = seed_trackers(
            magnet
                .trackers
                .iter()
                .map(|s| (0u32, s.as_bytes().to_vec())),
            &cfg,
            false,
        );
        let mut web_seeds: Vec<String> = Vec::new();
        for s in magnet.web_seeds.iter().chain(magnet.sources.iter()) {
            let t = s.trim();
            if !t.is_empty() && !web_seeds.iter().any(|w| w == t) {
                web_seeds.push(t.to_string());
            }
        }
        let pieces = PieceTracker::new(0, 0);
        let scheduler = Scheduler::with_goal(
            &Torrent::empty_placeholder(),
            ContentGoal::Generic,
            cfg.scheduler,
        );
        let monitor = SwarmMonitor::new(info_hash.to_hex(), 0, now, 1);
        let max_bans = cfg.leech.max_bans;
        let upload_limit = TokenBucket::new_upload(cfg.upload_limit_bps, now);
        let download_limit = TokenBucket::new(cfg.download_limit_bps, now);
        Ok(TorrentSession {
            torrent: None,
            info_hash,
            tracker_hash,
            status: SessionStatus::Stopped,
            save_dir: cfg.save_dir.clone(),
            pieces,
            scheduler,
            peers: BTreeMap::new(),
            requested_by: BTreeMap::new(),
            requested_at: BTreeMap::new(),
            availability: Vec::new(),
            assembling: BTreeMap::new(),
            files: Vec::new(),
            files_need_reopen: false,
            requests_need_priority_sweep: false,
            trackers,
            tracker_cursor: 0,
            private_tracker: None,
            announce_at: 0,
            started_at: 0,
            downloaded_bytes: 0,
            uploaded_bytes: 0,
            discarded_bytes: 0,
            last_unchoke_at: 0,
            optimistic: None,
            optimistic_at: 0,
            endgame: false,
            connect_queue: Vec::new(),
            candidate_history: BTreeMap::new(),
            dht_started: false,
            last_dht_announce: 0,
            pending_started_announce: false,
            last_pex_at: 0,
            pex_known: Vec::new(),
            external_ports: BTreeMap::new(),
            magnet_trackers: magnet.trackers.clone(),
            magnet_peers: magnet
                .peers
                .iter()
                .copied()
                .take(crate::magnet::MAX_HINTS)
                .collect(),
            next_peer_retry: 0,
            metadata: Some(MetadataFetch::default()),
            layers: None,
            proofs: Default::default(),
            last_metadata_request_at: 0,
            metadata_hash_fails: 0,
            web_seeds,
            webseed: WebSeedState::default(),
            monitor,
            receipt_book: ReceiptBook::new(info_hash.full()),
            bans: BanManager::new(max_bans),
            reputation: ReputationStore::new(cfg.leech.rep_store_cap, cfg.leech.rep_ttl_ms),
            last_evict_at: 0,
            upload_limit,
            download_limit,
            tick_up_allowance: 0,
            tick_down_remaining: 0,
            piece_priorities: Vec::new(),
            selected_piece_count: 0,
            selected_have: 0,
            verified_bytes: 0,
            hold_data_until_priorities: false,
            piece_suppliers: BTreeMap::new(),
            pending_verify: BTreeMap::new(),
            verifying: BTreeSet::new(),
            verify_generation: 0,
            last_swarm_empty_at: 0,
            cfg,
        })
    }

    /// Start/resume.
    pub fn start<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) -> Result<()> {
        if self.is_active() {
            return Ok(());
        }
        if self.torrent.is_none() && self.layers.is_none() && self.metadata.is_none() {
            // Only a hash mismatch can be repaired by asking another peer.
            if self.metadata_hash_fails < MAX_METADATA_HASH_FAILS {
                return Err(Error::MetaInfo);
            }
            self.metadata_hash_fails = 0;
            self.metadata = Some(MetadataFetch::default());
        }
        self.open_files(ctx)?;
        self.candidate_history.clear();
        self.next_peer_retry = ctx.now;
        self.status = if self.torrent.is_none() {
            SessionStatus::FetchingMetadata
        } else if self.selected_piece_count == 0 {
            // Everything is skipped: nothing left to download.
            SessionStatus::Seeding
        } else {
            SessionStatus::Downloading
        };
        self.started_at = ctx.now;
        self.announce_at = ctx.now;
        self.refresh_completion();
        self.start_dht_lookup(ctx);
        self.pending_started_announce = true;
        Ok(())
    }

    /// Re-evaluate completion: once every *selected* piece is verified we
    /// are seeding. No-op unless the session is in an active download state.
    fn refresh_completion(&mut self) {
        if self.torrent.is_some()
            && matches!(
                self.status,
                SessionStatus::Downloading | SessionStatus::Seeding
            )
        {
            self.status = if self.selection_complete() {
                SessionStatus::Seeding
            } else {
                SessionStatus::Downloading
            };
        }
    }

    /// Whether the session is running and consuming rate-limit budgets
    /// (not stopped, paused, or failed).
    pub fn is_active(&self) -> bool {
        matches!(
            self.status,
            SessionStatus::Downloading | SessionStatus::Seeding | SessionStatus::FetchingMetadata
        )
    }

    pub(crate) fn is_private(&self) -> bool {
        self.torrent.as_ref().is_some_and(|t| t.private)
            || self.layers.as_ref().is_some_and(|l| l.private)
    }

    fn start_dht_lookup<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        if !self.is_private() {
            if let Some(dht) = ctx.dht.as_mut() {
                dht.get_peers(self.tracker_hash, ctx.port, ctx.now);
                self.dht_started = true;
                self.last_dht_announce = ctx.now;
            }
        }
    }

    fn cancel_verification(&mut self) {
        self.verify_generation = 0;
        self.pending_verify.clear();
        for piece in core::mem::take(&mut self.verifying) {
            self.pieces.reset_piece(piece);
            self.assembling.remove(&piece);
            self.piece_suppliers.remove(&piece);
        }
    }

    // Invalidate the whole run before a retry, including jobs whose results
    // may still be in transit. Keep dirty pages and file handles for retry.
    fn cancel_transfers<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        self.cancel_verification();
        self.abort_webseed_piece();
        self.connect_queue.clear();
        for conn in self.peers.keys().copied().collect::<Vec<_>>() {
            self.drop_peer(conn, FailureCategory::Closed, ctx);
        }
        for piece in core::mem::take(&mut self.assembling).into_keys() {
            self.pieces.reset_piece(piece);
        }
        self.piece_suppliers.clear();
        ctx.cache.release_session(self.info_hash);
    }

    fn fail_open<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        self.status = SessionStatus::Failed;
        self.cancel_transfers(ctx);
        ctx.events.push(EngineEvent::Error {
            code: 3,
            detail: "file_open_failed",
        });
    }

    /// Pause — the download must stop IMMEDIATELY. Merely flipping the
    /// status is not enough: request blocks already in flight keep arriving
    /// and get verified/written, so the user sees "paused but still
    /// downloading". Drop every peer connection (and their outstanding
    /// requests) right away; resume re-discovers peers via tracker / DHT.
    pub fn pause<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        if self.status == SessionStatus::Paused {
            return;
        }
        self.status = SessionStatus::Paused;
        self.announce_to_tracker(ctx, TrackerEvent::Stopped);
        self.cancel_transfers(ctx);
    }

    /// Resume from pause.
    pub fn resume<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        if self.status != SessionStatus::Paused {
            return;
        }
        if self.start(ctx).is_err() {
            if self.torrent.is_none() {
                self.fail_metadata(ctx);
            } else {
                self.fail_open(ctx);
            }
        }
    }

    /// Stop (close connections and files).
    pub fn stop<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) -> Result<()> {
        if self.is_active() {
            self.announce_to_tracker(ctx, TrackerEvent::Stopped);
        }
        self.status = SessionStatus::Stopped;
        self.cancel_transfers(ctx);
        self.sync_files(ctx.host, ctx.cache)?;
        for f in self.files.drain(..).flatten() {
            ctx.cache.invalidate_clean(f, 0, u64::MAX);
            ctx.host.disk_close(f);
        }
        Ok(())
    }

    pub(crate) fn sync_files(&self, host: &mut impl Host, cache: &mut DiskCache) -> Result<()> {
        for &disk in self.files.iter().flatten() {
            cache.flush_disk(host, disk)?;
            host.disk_flush(disk)?;
        }
        Ok(())
    }

    /// Open the files that carry at least one SELECTED piece and apply the
    /// configured allocation strategy. Index-aligned with `torrent.files`:
    /// skipped files stay `None` — never opened, never preallocated, so a
    /// selective download does not even create an empty `.part` file for
    /// them. Idempotent: already-open handles are left untouched, and
    /// newly-selected files (runtime priority change) are opened on demand.
    fn open_files<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) -> Result<()> {
        let t = match &self.torrent {
            Some(t) => t,
            None => return Ok(()),
        };
        if self.files.len() != t.files.len() {
            self.files = alloc::vec![None; t.files.len()];
        }
        let alloc = self.cfg.preallocation;
        for (fi, (f, range)) in t.files.iter().zip(t.file_piece_ranges()).enumerate() {
            let selected = if f.length == 0 {
                !self.hold_data_until_priorities
                    && self.file_priority(fi as u32) != FilePriority::Skip
            } else {
                self.piece_priorities[range.clone()].iter().any(|p| *p > 0)
            };
            if selected && self.files[fi].is_none() {
                let path = self.file_path(f);
                let complete = f.length > 0
                    && self
                        .pieces
                        .have_bitfield()
                        .count_range(range.start as u32, range.end as u32)
                        == range.len() as u32;
                let id = match ctx.host.disk_open(&path) {
                    Ok(id) => id,
                    Err(_) if complete => {
                        let id = ctx.host.disk_open_read(&path)?;
                        ctx.host.disk_close(id);
                        continue;
                    }
                    Err(err) => return Err(err),
                };
                if !complete && alloc != Preallocation::Off {
                    let _ = ctx.host.disk_set_alloc(id, alloc.code());
                    let _ = ctx.host.disk_prealloc(id, f.length);
                }
                self.files[fi] = Some(id);
            }
        }
        self.files_need_reopen = false;
        Ok(())
    }

    /// Build the absolute host path for a file entry.
    pub fn file_path(&self, f: &crate::metainfo::FileEntry) -> String {
        let mut p = String::from(&self.save_dir);
        if !p.is_empty() {
            p.push('/');
        }
        p.push_str(&f.display_path());
        p
    }

    /// Number of pieces selected for download (skipped files excluded).
    pub fn selected_piece_count(&self) -> u32 {
        self.selected_piece_count
    }

    /// Progress ratio (0.0..=1.0) relative to the *selected* pieces.
    pub fn progress(&self) -> f64 {
        let sel = self.selected_piece_count;
        if sel == 0 {
            return if self.selection_complete() { 1.0 } else { 0.0 };
        }
        self.selected_have as f64 / sel as f64
    }

    pub(crate) fn selection_complete(&self) -> bool {
        self.torrent.is_some()
            && !self.hold_data_until_priorities
            && self.selected_have == self.selected_piece_count
    }

    // ---------- task management ----------

    /// Set the download priority of one file (selective download). Returns
    /// `Err(Range)` when the file index is out of bounds or the torrent
    /// metadata has not arrived yet.
    pub fn set_file_priority(&mut self, file: u32, prio: FilePriority) -> Result<()> {
        match &self.torrent {
            Some(t) => {
                if file as usize >= t.files.len() {
                    return Err(Error::Range);
                }
            }
            None => return Err(Error::NotFound),
        }
        let idx = file as usize;
        if self.cfg.file_priorities.len() <= idx {
            self.cfg
                .file_priorities
                .resize(idx + 1, FilePriority::Normal);
        }
        self.cfg.file_priorities[idx] = prio;
        self.recompute_priorities();
        // A newly-selected file must be opened (and a freshly-skipped one
        // simply stays closed) on the next tick.
        self.files_need_reopen = true;
        Ok(())
    }

    /// Two-phase magnet support: when `hold` is set, the session keeps
    /// fetching metadata and running discovery but requests NO data pieces
    /// until per-file priorities are committed. Clearing the hold re-derives
    /// the piece priorities from the current file priorities.
    pub fn set_hold_data(&mut self, hold: bool) {
        self.hold_data_until_priorities = hold;
        self.recompute_priorities();
        self.files_need_reopen = true;
    }

    /// Whether the session is currently holding off data downloads while
    /// waiting for a per-file priority commit.
    pub fn holding_data(&self) -> bool {
        self.hold_data_until_priorities
    }

    /// Atomically replace the per-file priorities (selective download) and
    /// release any hold set by [`Self::set_hold_data`]. Index-aligned with
    /// the torrent's file list; trailing entries default to `Normal`.
    /// Returns `Err(NotFound)` when metadata has not arrived yet.
    pub fn set_file_priorities(&mut self, priorities: &[FilePriority]) -> Result<()> {
        let t = match &self.torrent {
            Some(t) => t,
            None => return Err(Error::NotFound),
        };
        let n = core::cmp::min(priorities.len(), t.files.len());
        self.cfg.file_priorities.clear();
        self.cfg
            .file_priorities
            .extend(priorities[..n].iter().copied());
        self.hold_data_until_priorities = false;
        self.recompute_priorities();
        self.files_need_reopen = true;
        Ok(())
    }

    /// The priority of one file (`Normal` when unset).
    pub fn file_priority(&self, file: u32) -> FilePriority {
        self.cfg
            .file_priorities
            .get(file as usize)
            .copied()
            .unwrap_or(FilePriority::Normal)
    }

    /// All file priorities (index-aligned with the torrent's file list).
    pub fn file_priorities(&self) -> &[FilePriority] {
        &self.cfg.file_priorities
    }

    /// Change the per-task upload limit (bytes/second; 0 = unlimited).
    pub fn set_upload_limit(&mut self, bps: u64, now: u64) {
        self.cfg.upload_limit_bps = bps;
        self.upload_limit.set_rate(bps, now);
    }

    /// Change the per-task download limit (bytes/second; 0 = unlimited).
    pub fn set_download_limit(&mut self, bps: u64, now: u64) {
        self.cfg.download_limit_bps = bps;
        self.download_limit.set_rate(bps, now);
    }

    /// Restore persisted state onto a freshly re-created session (smart
    /// resume): verified pieces, per-file priorities, per-task rate
    /// limits, and the anti-leech reputation ledger. Call right after
    /// construction and before `start`.
    #[allow(clippy::too_many_arguments)] // single restore entry point, engine-only call
    pub fn apply_saved_state(
        &mut self,
        have: &[u8],
        partial: &[(u32, Vec<u8>)],
        priorities: &[u8],
        upload_limit_bps: u64,
        download_limit_bps: u64,
        reputation: &[u8],
        now: u64,
    ) -> Result<()> {
        // Restore ONLY the verified `have` bitfield. Byte-exact assembly
        // means a persisted partial-block bitmap cannot be trusted — a
        // standard block slot may only be partially filled, so reusing it
        // could let a zero-filled hole reach the hasher (permanent hash
        // failures on large pieces). Every partial piece is re-downloaded.
        if !matches!(self.status, SessionStatus::Stopped | SessionStatus::Paused) {
            return Err(Error::InvalidInput);
        }
        if !priorities.is_empty() && self.torrent.is_none() {
            return Err(Error::NotFound);
        }
        self.pieces.restore(have, &[])?;
        self.assembling.clear();
        self.piece_suppliers.clear();
        let _ = partial;
        if let Some(t) = self.torrent.as_ref().filter(|_| !priorities.is_empty()) {
            let n = core::cmp::min(priorities.len(), t.files.len());
            self.cfg.file_priorities.clear();
            self.cfg
                .file_priorities
                .extend(priorities[..n].iter().map(|b| file_priority_from_u8(*b)));
        }
        self.recompute_priorities();
        if let Some(t) = &self.torrent {
            let mut abs = 0u64;
            self.verified_bytes = t
                .file_piece_ranges()
                .zip(&t.files)
                .map(|(range, file)| {
                    let pl = t.piece_length as u64;
                    let start = if t.kind == crate::metainfo::TorrentKind::V1 {
                        abs % pl
                    } else {
                        0
                    };
                    abs += file.length;
                    if range.is_empty() {
                        return 0;
                    }
                    let have = self.pieces.have_bitfield();
                    let first = range.start as u32;
                    let end = range.end as u32;
                    let mut bytes = have.count_range(first, end) as u64 * pl;
                    if have.get(first) {
                        bytes -= start;
                    }
                    if have.get(end - 1) {
                        bytes -= (pl - (start + file.length) % pl) % pl;
                    }
                    bytes
                })
                .sum();
        }
        if !reputation.is_empty() {
            if let Some(r) = ReputationStore::decode(reputation) {
                self.reputation = r;
                self.reputation.sweep(now);
            }
        }
        self.set_upload_limit(upload_limit_bps, now);
        self.set_download_limit(download_limit_bps, now);
        self.refresh_completion();
        Ok(())
    }

    /// Manually add a tracker URL (deduped). Returns `true` if added.
    /// Runtime-added trackers join tier 0 (the first to be announced).
    pub fn add_tracker(&mut self, url: &str) -> bool {
        if self.is_private() {
            return false;
        }
        let b = url.as_bytes().to_vec();
        let before = self.trackers.len();
        push_tracker_if_allowed(&mut self.trackers, b, 0, self.cfg.proxy.is_some());
        if self.trackers.len() > before {
            self.announce_at = 0;
        }
        if self.torrent.is_none() && self.trackers.len() > before {
            self.magnet_trackers.push(url.into());
        }
        self.trackers.len() > before
    }

    /// Manually remove a tracker URL. Returns `true` if removed.
    pub fn remove_tracker(&mut self, url: &str) -> bool {
        let b = url.as_bytes();
        let before = self.trackers.len();
        self.trackers.retain(|t| t.url != b);
        self.magnet_trackers.retain(|t| t != url);
        if self.private_tracker.as_deref() == Some(b) {
            self.announce_at = 0;
        }
        self.trackers.len() < before
    }

    /// Current tracker URLs (in announce order).
    pub fn tracker_urls(&self) -> Vec<String> {
        self.trackers
            .iter()
            .map(|t| String::from_utf8_lossy(&t.url).into_owned())
            .collect()
    }

    /// Recompute the per-piece priority multipliers from the file
    /// priorities, and refresh the selected-piece bookkeeping.
    fn recompute_priorities(&mut self) {
        let t = match &self.torrent {
            Some(t) => t,
            None => {
                self.piece_priorities.clear();
                self.selected_piece_count = 0;
                return;
            }
        };
        self.selected_piece_count =
            fill_piece_priorities(t, &self.cfg.file_priorities, &mut self.piece_priorities);
        if self.hold_data_until_priorities {
            self.piece_priorities.iter_mut().for_each(|p| *p = 0);
            self.selected_piece_count = 0;
        }
        // A piece whose priority just dropped to 0 (the user skipped its
        // file at runtime) must have its outstanding requests cancelled —
        // otherwise in-flight blocks still land and write into the "not
        // wanted" file. The actual cancellation runs in `tick` (it needs the
        // shared cache to return the global in-flight slots).
        self.requests_need_priority_sweep = true;
        self.selected_have = self
            .piece_priorities
            .iter()
            .enumerate()
            .filter(|(i, p)| **p > 0 && self.pieces.is_have(*i as u32))
            .count() as u32;
        self.endgame = false;
        if self
            .webseed
            .piece
            .is_some_and(|i| self.piece_priorities[i as usize] == 0)
        {
            self.abort_webseed_piece();
        }
        for c in self.peers.keys().copied().collect::<Vec<_>>() {
            self.sync_interest(c);
        }
        // the selection may have shrunk below what we already have
        self.refresh_completion();
    }

    /// Cancel every outstanding block request for pieces that are no longer
    /// selected (runtime priority change to Skip). Sends `Cancel` to each
    /// requesting peer, returns the global in-flight slots to the shared
    /// cache and makes the blocks pickable again. Runs from `tick` when
    /// [`Self::requests_need_priority_sweep`] is set.
    fn cancel_skipped_piece_requests<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        self.requests_need_priority_sweep = false;
        self.assembling.retain(|&piece, _| {
            if self.piece_priorities[piece as usize] > 0 {
                return true;
            }
            self.piece_suppliers.remove(&piece);
            self.pieces.reset_piece(piece);
            false
        });
        let to_cancel: Vec<(u32, u16)> = self
            .requested_by
            .keys()
            .copied()
            .filter(|(p, _)| self.piece_priorities.get(*p as usize).copied().unwrap_or(1) == 0)
            .collect();
        self.cancel_block_requests(to_cancel, ctx);
    }

    fn cancel_block_requests<H: Host>(
        &mut self,
        to_cancel: Vec<(u32, u16)>,
        ctx: &mut SessionCtx<'_, H>,
    ) {
        for (piece, block) in to_cancel {
            let Some(reqs) = self.requested_by.remove(&(piece, block)) else {
                continue;
            };
            let begin = (block as u32) * BLOCK_LEN;
            let len = self
                .torrent
                .as_ref()
                .and_then(|t| t.piece_info(piece).ok())
                .map(|pi| core::cmp::min(BLOCK_LEN, pi.len - begin))
                .unwrap_or(BLOCK_LEN);
            for c in reqs {
                if let Some(p) = self.peers.get_mut(&c) {
                    p.send(&Message::Cancel {
                        index: piece,
                        begin,
                        length: len,
                    });
                    p.requests_in_flight = p.requests_in_flight.saturating_sub(1);
                }
                // Each resolved request returns one global in-flight slot.
                ctx.cache.inflight_dec();
            }
            self.requested_at.remove(&(piece, block));
            let bc = self.block_count(piece);
            self.pieces.clear_block_requested(piece, block, bc);
        }
    }

    fn reap_piece_reservations<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        let idle: Vec<_> = ctx
            .cache
            .piece_reservations(self.info_hash)
            .filter(|&(p, last)| {
                !self.verifying.contains(&p)
                    && ((!self.pieces.is_in_flight(p) && !self.assembling.contains_key(&p))
                        || ctx.now.saturating_sub(last) >= PIECE_IDLE_MS)
            })
            .map(|(p, _)| p)
            .collect();
        for piece in idle {
            if self.webseed.piece == Some(piece) {
                self.abort_webseed_piece();
            }
            let requests = self
                .requested_by
                .range((piece, 0)..=(piece, u16::MAX))
                .map(|(&k, _)| k)
                .collect();
            self.cancel_block_requests(requests, ctx);
            self.assembling.remove(&piece);
            self.piece_suppliers.remove(&piece);
            self.pieces.reset_piece(piece);
            ctx.cache.release_piece(self.info_hash, piece);
        }
    }

    // ---------- tick ----------

    /// Advance the session. File errors are reported through `ctx.events`.
    pub fn tick<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        let _ = self.tick_checked(ctx);
    }

    pub(crate) fn tick_checked<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) -> Result<()> {
        if !self.is_active() {
            return Ok(());
        }
        self.open_pending_files(ctx)?;
        // Cancel outstanding requests for pieces the user just skipped.
        if self.requests_need_priority_sweep {
            self.cancel_skipped_piece_requests(ctx);
        }
        // re-announce: a queued `Started` announce fires before the normal cadence
        // (the blocking HTTP path is deferred out of start/resume, so DHT already went out).
        if self.pending_started_announce {
            self.pending_started_announce = false;
            self.announce_to_tracker(ctx, TrackerEvent::Started);
        } else if ctx.now >= self.announce_at {
            self.announce_to_tracker(ctx, TrackerEvent::None);
        }
        // anti-leech: expire bans, keep the list bounded
        self.bans.sweep(ctx.now);
        if !self.magnet_peers.is_empty() && ctx.now >= self.next_peer_retry && !self.is_private() {
            for i in 0..self.magnet_peers.len() {
                self.enqueue_peer(self.magnet_peers[i], DiscoverySource::Manual, ctx.now);
            }
            self.next_peer_retry = ctx.now.saturating_add(60_000);
        }
        // anti-leech: age out stale reputation entries
        self.reputation.sweep(ctx.now);
        // endgame detection (relative to the selected pieces)
        if !self.endgame && self.selected_piece_count > 0 {
            let outstanding = self.selected_piece_count.saturating_sub(self.selected_have);
            self.endgame = outstanding <= self.cfg.endgame_pieces;
        }
        if ctx.now.saturating_sub(self.last_unchoke_at) >= self.cfg.leech.rechoke_interval_ms {
            self.choke_pass(ctx);
            self.last_unchoke_at = ctx.now;
        }
        if self.peers.len() >= self.cfg.max_peers as usize
            && !self.connect_queue.is_empty()
            && ctx.now.saturating_sub(self.last_evict_at) >= self.cfg.leech.rechoke_interval_ms
        {
            self.last_evict_at = ctx.now;
            self.evict_worst(ctx);
        }
        self.drop_metadata_idle(ctx);
        if self.dht_started && !self.is_private() {
            if let Some(dht) = ctx.dht.as_mut() {
                if ctx.now.saturating_sub(self.last_dht_announce) >= DHT_ANNOUNCE_INTERVAL_MS {
                    self.last_dht_announce = ctx.now;
                    dht.get_peers(self.tracker_hash, ctx.port, ctx.now);
                }
                for &p in dht.cached_peers(&self.tracker_hash) {
                    self.enqueue_peer(p, DiscoverySource::Dht, ctx.now);
                }
            }
        }
        // PEX broadcast
        if ctx.now.saturating_sub(self.last_pex_at) >= 60_000 {
            self.broadcast_pex();
            self.last_pex_at = ctx.now;
        }
        // metadata fetch kick
        if self.layers.is_some() {
            self.request_piece_layer(ctx.now);
        } else if self.metadata.is_some() {
            self.kick_metadata(ctx);
        }
        // Mechanism 2: release stale requests (reassign them to healthier
        // peers) and blacklist peers that time out repeatedly. Runs BEFORE
        // the pipeline fill so the freed slots are re-issued this same tick.
        self.sweep_request_timeouts(ctx);
        // request pipeline for unchoked peers
        if self.torrent.is_some() && self.status == SessionStatus::Downloading {
            let conns: Vec<ConnId> = self.peers.keys().copied().collect();
            for c in conns {
                let choked = {
                    let p = match self.peers.get(&c) {
                        Some(p) => p,
                        None => continue,
                    };
                    p.peer_choking || p.phase != PeerPhase::Ready
                };
                if !choked {
                    self.fill_pipeline(c, ctx);
                }
            }
        }
        // Web seed ranges supplement peer downloads (BEP-19).
        self.drive_webseed(ctx);
        self.reap_piece_reservations(ctx);
        // update monitor rates
        self.update_monitor_rates(ctx.now);
        Ok(())
    }

    fn update_monitor_rates(&mut self, now: u64) {
        let downloaded = self.downloaded_bytes;
        self.monitor.set_downloaded(downloaded, now);
        for peer in self.peers.values().filter(|p| p.phase == PeerPhase::Ready) {
            self.monitor
                .record_rates(peer.addr, peer.down_rate, peer.up_rate, now);
            self.monitor.set_seed(peer.addr, peer.is_seed);
            self.monitor.set_pieces_seen(
                peer.addr,
                if peer.have_all {
                    self.pieces.piece_count()
                } else {
                    peer.have.count()
                },
            );
        }
    }

    // ---------- web seeds (BEP-19) ----------

    /// Fetch web seed blocks through a bounded range window, or one block
    /// per tick for synchronous hosts. Only pieces fully contained within a single
    /// file are fetchable — a web seed serves each file as a separate
    /// resource, so a piece straddling a file boundary cannot be requested.
    ///
    /// In proxy mode the block is fetched *through* the SOCKS proxy so the
    /// real IP is never exposed to the web seed server.
    fn drive_webseed<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        if !self.cfg.webseed.enabled || self.torrent.is_none() || self.web_seeds.is_empty() {
            return;
        }
        if self.status != SessionStatus::Downloading {
            return;
        }
        let now = ctx.now;
        // (a) pick a piece when idle
        if self.webseed.piece.is_none() {
            if now < self.webseed.retry_at {
                return;
            }
            let t = match self.torrent.as_ref() {
                Some(t) => t,
                None => return,
            };
            if let Some((p, len)) = self.pick_webseed_piece(t) {
                if !ctx.cache.reserve_piece(self.info_hash, p, len, now) {
                    return;
                }
                self.pieces.set_in_flight(p, true);
                self.webseed.piece = Some(p);
                self.webseed.next_block = 0;
                self.webseed.total_blocks = block_count_for(len);
                self.webseed.seed_fails = vec![0u32; self.web_seeds.len()];
            } else {
                return; // nothing fetchable right now
            }
        }
        let piece = match self.webseed.piece {
            Some(p) => p,
            None => return,
        };
        // (b) keep the parallel mirror window full. Each new block is
        // assigned to the next healthy mirror (round-robin, skipping
        // mirrors that already failed `max_fails` times this piece).
        let max_inflight = WebSeedState::MAX_INFLIGHT;
        while self.webseed.in_flight.len() < max_inflight
            && (!self.webseed.retry_blocks.is_empty()
                || self.webseed.next_block < self.webseed.total_blocks)
        {
            let block = self
                .webseed
                .retry_blocks
                .last()
                .copied()
                .unwrap_or(self.webseed.next_block);
            // Pick the next healthy mirror (rotate until one qualifies).
            let n_seeds = self.web_seeds.len();
            let mut picked_seed = None;
            for _ in 0..n_seeds {
                let s = self.webseed.seed_idx % n_seeds;
                self.webseed.seed_idx = self.webseed.seed_idx.saturating_add(1);
                let failed = self.webseed.seed_fails.get(s).copied().unwrap_or(0)
                    >= self.cfg.webseed.max_fails;
                if !failed {
                    picked_seed = Some(s);
                    break;
                }
            }
            let Some(seed) = picked_seed else {
                // Every mirror is failing → back off and retry the piece
                // from scratch after the backoff window.
                self.webseed.retry_at = now.saturating_add(self.cfg.webseed.backoff_ms);
                self.abort_webseed_piece();
                return;
            };
            let (url, range_start, range_end, blen) = {
                let t = match self.torrent.as_ref() {
                    Some(t) => t,
                    None => return,
                };
                match self.webseed_block(t, piece, block, seed) {
                    Some(m) => m,
                    None => {
                        self.abort_webseed_piece();
                        return;
                    }
                }
            };
            if ctx.cache.tick_down_budget() < blen || self.download_limit.available(now) < blen {
                return;
            }
            let submission = if self.cfg.proxy.is_none() {
                ctx.host
                    .submit_range_get(&url, range_start, range_end, self.cfg.webseed.timeout_ms)
            } else {
                Ok(0)
            };
            if submission == Err(Error::WouldBlock) {
                return;
            }
            if self.webseed.retry_blocks.pop().is_none() {
                self.webseed.next_block += 1;
            }
            let job_id = match submission {
                Ok(id) => id,
                Err(error) => {
                    self.webseed_apply_block(seed, block, blen, Err(error), ctx);
                    return;
                }
            };
            ctx.cache.tick_down_consume(blen);
            self.download_limit.consume(blen, now);
            if job_id != 0 {
                self.webseed.in_flight.push(WebSeedJob {
                    job_id,
                    piece,
                    block,
                    len: blen,
                    seed,
                });
                continue;
            }
            // Fetch at most one block per tick on the blocking host path.
            let timeout = self.cfg.webseed.timeout_ms;
            let mut body = Vec::new();
            let got = match &self.cfg.proxy {
                Some(p) => socks_mod::socks_http_get_range(
                    ctx.host,
                    p,
                    &url,
                    range_start,
                    range_end,
                    timeout,
                    &mut body,
                ),
                None => ctx
                    .host
                    .http_get_range(&url, range_start, range_end, timeout, &mut body),
            };
            self.webseed_apply_block(seed, block, blen, got.map(|()| body), ctx);
            break; // one sync fetch per tick
        }
    }

    /// Apply one fetched block (success or failure) and advance the piece
    /// state machine. Shared by the synchronous and the async paths.
    fn webseed_apply_block<H: Host>(
        &mut self,
        seed: usize,
        block: u16,
        blen: u64,
        result: Result<Vec<u8>>,
        ctx: &mut SessionCtx<'_, H>,
    ) {
        let piece = match self.webseed.piece {
            Some(p) => p,
            None => return,
        };
        let Some(info) = self.torrent.as_ref().and_then(|t| t.piece_info(piece).ok()) else {
            self.abort_webseed_piece();
            ctx.cache.release_piece(self.info_hash, piece);
            return;
        };
        let off = u32::from(block) * BLOCK_LEN;
        let received = result
            .ok()
            .filter(|body| {
                body.len() as u64 == blen && u64::from(off) + blen <= u64::from(info.len)
            })
            .and_then(|body| {
                self.assembling
                    .entry(piece)
                    .or_default()
                    .insert(info.len, off, body)
                    .ok()
            });
        if let Some(newly) = received {
            self.downloaded_bytes += blen;
            if newly > 0 {
                ctx.cache.touch_piece(self.info_hash, piece, ctx.now);
            }
            // The mirror delivered: its failure ledger resets.
            if let Some(f) = self.webseed.seed_fails.get_mut(seed) {
                *f = 0;
            }
        } else {
            // Range not honored / truncated / I/O error: count against this
            // mirror only (other mirrors keep feeding the piece).
            if let Some(f) = self.webseed.seed_fails.get_mut(seed) {
                *f = f.saturating_add(1);
            }
            self.webseed.retry_blocks.push(block);
            if self
                .webseed
                .seed_fails
                .iter()
                .all(|f| *f >= self.cfg.webseed.max_fails)
            {
                // Every mirror failed → back off and retry the piece later.
                self.webseed.retry_at = ctx.now.saturating_add(self.cfg.webseed.backoff_ms);
                self.abort_webseed_piece();
                ctx.cache.release_piece(self.info_hash, piece);
                return;
            }
        }
        // When the last in-flight block of a complete piece lands, hand the
        // assembled bytes to the verification pipeline.
        if self.webseed.in_flight.is_empty()
            && self.webseed.retry_blocks.is_empty()
            && self.webseed.next_block >= self.webseed.total_blocks
        {
            self.queue_complete_piece(piece, info.len);
            if !self.verifying.contains(&piece) {
                self.abort_webseed_piece();
                ctx.cache.release_piece(self.info_hash, piece);
            }
            self.webseed.piece = None;
            self.webseed.next_block = 0;
            self.webseed.total_blocks = 0;
            self.webseed.seed_fails.clear();
        }
    }

    /// Pick the next piece for a web seed: missing, not in flight, in a
    /// selected file, and fully contained within one file. Rotates the
    /// scan start for fairness.
    fn pick_webseed_piece(&self, t: &Torrent) -> Option<(u32, u32)> {
        let n = t.piece_count();
        if n == 0 {
            return None;
        }
        let start = (self.webseed.seed_idx as u64 % n as u64) as u32;
        for k in 0..n {
            let p = (start + k) % n;
            if self.pieces.is_have(p) || self.pieces.is_in_flight(p) {
                continue;
            }
            if self.piece_priorities.get(p as usize).copied().unwrap_or(1) == 0 {
                continue; // piece belongs only to skipped files
            }
            let (abs, len) = match (t.piece_abs_offset(p), t.piece_info(p)) {
                (Ok(a), Ok(pi)) => (a, pi.len as u64),
                _ => continue,
            };
            if !self.piece_in_single_file(t, abs, len) {
                continue; // straddles a file boundary → not one resource
            }
            return Some((p, len as u32));
        }
        None
    }

    /// Resolve a block's web-seed URL and byte window within the containing
    /// file. Returns `(url, range_start, range_end, len)`.
    ///
    /// The Range is **relative to the file resource** (the web seed serves
    /// each file as a separate URL): `pi.offset + begin`. Using the
    /// absolute torrent offset here would request a wrong window for every
    /// file that does not start at byte 0 of the torrent.
    fn webseed_block(
        &self,
        t: &Torrent,
        piece: u32,
        block: u16,
        seed: usize,
    ) -> Option<(String, u64, u64, u64)> {
        let pi = t.piece_info(piece).ok()?;
        let begin = (block as u32) * BLOCK_LEN;
        if begin >= pi.len {
            return None;
        }
        let blen = core::cmp::min(BLOCK_LEN, pi.len - begin) as u64;
        let range_start = pi.offset + begin as u64;
        let range_end = range_start + blen - 1;
        let base = self.web_seeds.get(seed)?;
        let url = if t.files.len() == 1 {
            // single-file torrent: the web seed URL points at the file
            base.clone()
        } else {
            // multi-file: append the percent-encoded relative path
            let mut u = String::from(base.trim_end_matches('/'));
            u.push('/');
            u.push_str(&web_seed_path(&t.files[pi.file as usize]));
            u
        };
        Some((url, range_start, range_end, blen))
    }

    /// Whether the byte range `[abs, abs+len)` lies fully within one file.
    fn piece_in_single_file(&self, t: &Torrent, abs: u64, len: u64) -> bool {
        let mut off = 0u64;
        for f in &t.files {
            if f.length == 0 {
                continue;
            }
            if abs >= off && abs.saturating_add(len) <= off.saturating_add(f.length) {
                return true;
            }
            off += f.length;
        }
        false
    }

    /// Abandon the current web-seed piece (rotation or unrecoverable error).
    fn abort_webseed_piece(&mut self) {
        if let Some(piece) = self.webseed.piece.take() {
            self.assembling.remove(&piece);
            self.piece_suppliers.remove(&piece);
            self.pieces.reset_piece(piece);
        }
        self.webseed.next_block = 0;
        self.webseed.total_blocks = 0;
        self.webseed.data = Vec::new();
        self.webseed.seed_fails.clear();
        self.webseed.in_flight.clear();
        self.webseed.retry_blocks.clear();
    }

    fn choke_pass<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        for p in self.peers.values_mut() {
            p.refresh_snub(ctx.now, self.cfg.leech.snub_timeout_ms);
        }
        let rotate = match self.optimistic {
            Some(c) => self
                .peers
                .get(&c)
                .map(|_| {
                    ctx.now.saturating_sub(self.optimistic_at)
                        >= self.cfg.leech.optimistic_interval_ms
                })
                .unwrap_or(true),
            None => true,
        };
        if rotate {
            self.optimistic = self.pick_optimistic();
            self.optimistic_at = ctx.now;
        }
        let views: Vec<PeerChokeView> = self
            .peers
            .values()
            .filter(|p| p.phase == PeerPhase::Ready)
            .map(|p| self.peer_choke_view(p, ctx.now))
            .collect();
        let seeding = self.status == SessionStatus::Seeding;
        let mut leech_cfg = self.cfg.leech.clone();
        if self.torrent.is_none() {
            leech_cfg.block_leech_clients = false;
        }
        let unchoke = leech::select_unchoke_set(
            &views,
            seeding,
            &leech_cfg,
            |id| self.peers.get(&id).map(|p| !p.am_choking).unwrap_or(false),
            self.optimistic,
        );
        let cur: Vec<ConnId> = self.peers.keys().copied().collect();
        for c in cur {
            let (was, now_choking) = {
                let p = match self.peers.get_mut(&c) {
                    Some(p) => p,
                    None => continue,
                };
                let now_choking = !unchoke.contains(&c);
                let was = p.am_choking;
                p.am_choking = now_choking;
                (was, now_choking)
            };
            if was != now_choking {
                let m = if now_choking {
                    Message::Choke
                } else {
                    Message::Unchoke
                };
                if let Some(p) = self.peers.get_mut(&c) {
                    p.send(&m);
                }
            }
        }
        let conns: Vec<ConnId> = self.peers.keys().copied().collect();
        for c in conns {
            let want = {
                let p = match self.peers.get(&c) {
                    Some(p) => p,
                    None => continue,
                };
                p.wants_pieces(self.pieces.have_bitfield(), &self.piece_priorities)
            };
            let send = {
                let p = match self.peers.get_mut(&c) {
                    Some(p) => p,
                    None => continue,
                };
                let send = want != p.am_interested && p.phase == PeerPhase::Ready;
                p.am_interested = want;
                if send {
                    if want {
                        p.send(&Message::Interested);
                    } else {
                        p.send(&Message::NotInterested);
                    }
                }
                send
            };
            let _ = send;
        }
        for p in self.peers.values_mut() {
            p.roll_window(ctx.now);
        }
    }

    /// Build the choke/eviction view for one peer, merging any reputation
    /// the peer carries from previous connections (or previous sessions)
    /// into its corrupt ledger so repeat offenders are scored correctly
    /// from the very first choke pass.
    fn peer_choke_view(&self, p: &Peer, now: u64) -> PeerChokeView {
        let stored = p
            .peer_id
            .as_ref()
            .and_then(|pid| self.reputation.stored_for(pid))
            .or_else(|| self.reputation.stored_addr(&p.addr))
            .unwrap_or((0, 0));
        let age_ms = now.saturating_sub(p.connected_at);
        let idle_ms = if p.last_request_at == 0 {
            age_ms
        } else {
            now.saturating_sub(p.last_request_at)
        };
        PeerChokeView {
            id: p.id,
            source: p.source,
            client: p.rep.client,
            given: p.down_total,
            taken: p.up_total,
            rate_up: p.down_rate,
            rate_down: p.up_rate,
            corrupt: p.rep.corrupt_blocks.max(stored.0),
            snubbed: p.snubbed,
            interested: p.peer_interested,
            age_ms,
            idle_ms,
            served_requests: p.served_requests,
        }
    }

    /// Evict the single worst ready peer to make room for a queued
    /// candidate. Hard negatives (corrupt suppliers, snubs) go first; the
    /// optimistic slot is protected. Hard-negative evictions are recorded
    /// in the reputation store so the peer cannot simply rejoin and squat.
    fn evict_worst<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        let seeding = self.status == SessionStatus::Seeding;
        let views: Vec<PeerChokeView> = self
            .peers
            .values()
            .filter(|p| p.phase == PeerPhase::Ready)
            .map(|p| self.peer_choke_view(p, ctx.now))
            // Pending dials may occupy most slots. Give newly handshaken peers
            // time to exchange availability, and retain active verified suppliers.
            .filter(|p| {
                p.corrupt > 0
                    || p.snubbed
                    || (p.age_ms >= self.cfg.leech.recip_grace_ms && (seeding || p.rate_up == 0))
            })
            .collect();
        let Some(id) = leech::pick_eviction(&views, seeding, &self.cfg.leech, self.optimistic, &[])
        else {
            return;
        };
        let (addr, peer_id, hard) = {
            let p = match self.peers.get(&id) {
                Some(p) => p,
                None => return,
            };
            (p.addr, p.peer_id, p.rep.corrupt_blocks > 0 || p.snubbed)
        };
        if hard {
            self.reputation
                .note_violation(addr, peer_id.as_ref(), ctx.now);
        }
        self.drop_peer(id, FailureCategory::Closed, ctx);
    }

    /// Disconnect peers we fully served our metadata to (ut_metadata) with no real interaction
    /// (piece request/data) since, within METADATA_SERVED_IDLE_TIMEOUT_MS; keep-alives don't count.
    fn drop_metadata_idle<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        let now = ctx.now;
        let conns: Vec<ConnId> = self.peers.keys().copied().collect();
        for c in conns {
            let drop = {
                let p = match self.peers.get(&c) {
                    Some(p) => p,
                    None => continue,
                };
                p.metadata_served
                    && now.saturating_sub(p.metadata_served_at) >= METADATA_SERVED_IDLE_TIMEOUT_MS
                    && p.last_real_at <= p.metadata_served_at
            };
            if drop {
                self.drop_peer(c, FailureCategory::Timeout, ctx);
            }
        }
    }

    /// Pick the next optimistic-unchoke candidate: among ready peers that
    /// are currently choked (i.e. not already holding a slot), the one
    /// connected the longest. Falls back to any ready peer.
    fn pick_optimistic(&self) -> Option<ConnId> {
        let ready: Vec<ConnId> = self
            .peers
            .values()
            .filter(|p| p.phase == PeerPhase::Ready)
            .map(|p| p.id)
            .collect();
        if ready.is_empty() {
            return None;
        }
        let choked: Vec<ConnId> = ready
            .iter()
            .copied()
            .filter(|c| self.peers.get(c).map(|p| p.am_choking).unwrap_or(true))
            .collect();
        let pool = if choked.is_empty() { &ready } else { &choked };
        pool.iter().copied().min_by_key(|c| {
            self.peers
                .get(c)
                .map(|p| p.connected_at)
                .unwrap_or(u64::MAX)
        })
    }

    // ---------- peer lifecycle ----------

    /// Register a connection for this session and send our handshake.
    pub fn attach_peer<H: Host>(
        &mut self,
        conn: ConnId,
        addr: NetAddr,
        outbound: bool,
        source: DiscoverySource,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        // anti-leech: never accept a banned address
        if self.bans.is_banned(&addr, ctx.now)
            || (outbound && self.is_private() && source != DiscoverySource::Tracker)
        {
            ctx.host.tcp_close(conn);
            return;
        }
        let pc = self.pieces.piece_count();
        let mut peer = Peer::new(conn, addr, pc, source, self.cfg.request_pipeline);
        peer.connected_at = ctx.now;
        peer.last_data_in = ctx.now;
        peer.window_started = ctx.now;
        peer.phase = PeerPhase::Handshake;
        let mut reserved = [0u8; 8];
        reserved[wire_reserved::EXTENSION.0] |= wire_reserved::EXTENSION.1;
        if !self.is_private() && ctx.dht.is_some() {
            reserved[wire_reserved::DHT.0] |= wire_reserved::DHT.1;
        }
        reserved[wire_reserved::FAST.0] |= wire_reserved::FAST.1;
        if self.info_hash.is_v2() {
            reserved[wire_reserved::V2.0] |= wire_reserved::V2.1;
        }
        let hs = Handshake {
            reserved,
            info_hash: self.tracker_hash,
            peer_id: ctx.peer_id,
        };
        peer.send_raw(&hs.encode());
        if !outbound {
            peer.handshake_reply_remaining = crate::wire::HANDSHAKE_LEN;
        }
        self.peers.insert(conn, peer);
    }

    /// Connection established (outbound connect completed).
    pub fn on_connect_done<H: Host>(&mut self, conn: ConnId, ctx: &'_ mut SessionCtx<'_, H>) {
        if let Some(p) = self.peers.get_mut(&conn) {
            p.phase = PeerPhase::Handshake;
            p.connected_at = ctx.now;
        }
    }

    /// Their handshake arrived.
    pub fn on_handshake<H: Host>(
        &mut self,
        conn: ConnId,
        their: Handshake,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        if their.info_hash != self.tracker_hash || their.peer_id == ctx.peer_id {
            return Err(Error::Handshake);
        }
        // anti-leech: a peer id we banned cannot reconnect under a new conn
        if self.bans.peer_id_banned(&their.peer_id, ctx.now) {
            return Err(Error::Handshake);
        }
        // anti-leech: one peer id must not appear from two endpoints at
        // once — that is identity spoofing / shared-client abuse. Reject
        // the newcomer and record the offense.
        let dup = self.peers.values().any(|q| {
            q.id != conn && q.phase != PeerPhase::Closed && q.peer_id == Some(their.peer_id)
        });
        if dup {
            let addr = self
                .peers
                .get(&conn)
                .map(|p| p.addr)
                .unwrap_or(NetAddr::V4([0, 0, 0, 0], 0));
            self.reputation
                .note_violation(addr, Some(&their.peer_id), ctx.now);
            return Err(Error::Handshake);
        }
        // anti-leech: seed this connection with the identity's *stored*
        // reputation (from earlier connections / sessions). A repeat
        // corrupt offender is re-banned immediately instead of getting a
        // clean slate, and its choke score starts depressed.
        let (addr, stored_corrupt) = {
            let peer = self.peers.get_mut(&conn).ok_or(Error::NotFound)?;
            peer.rep.client = Some(leech::fingerprint(&their.peer_id));
            peer.peer_id = Some(their.peer_id);
            let addr = peer.addr;
            let corrupt = self
                .reputation
                .stored_for(&their.peer_id)
                .map(|(c, v)| {
                    peer.rep.corrupt_blocks = peer.rep.corrupt_blocks.saturating_add(c);
                    peer.rep.protocol_violations = peer.rep.protocol_violations.saturating_add(v);
                    c
                })
                .unwrap_or(0);
            (addr, corrupt)
        };
        if stored_corrupt >= self.cfg.leech.corrupt_ban_threshold {
            self.reputation
                .note_violation(addr, Some(&their.peer_id), ctx.now);
            self.ban_peer(conn, addr, BanReason::Corrupt, ctx);
            return Err(Error::Handshake);
        }
        self.reputation
            .note_handshake(addr, &their.peer_id, ctx.now);
        let private = self.is_private();
        let peer = self.peers.get_mut(&conn).ok_or(Error::NotFound)?;
        peer.reserved = their.reserved;
        peer.fast = their.has_fast();
        peer.supports_dht = their.has_dht();
        peer.supports_v2 = their.has_v2();
        peer.is_seed = false;
        peer.phase = PeerPhase::Ready;
        self.monitor
            .record_connect(peer.addr, peer.source, ctx.now, false);
        // send bitfield (or have_all/have_none)
        if peer.fast {
            // A metadata-fetching session has piece_count == 0: have_count
            // (0) equals piece_count (0), so the naive check would announce
            // HAVE_ALL — "I own every piece" — while we own none and are
            // still asking for metadata. Seeds read that as a lie and close
            // the connection, which is exactly why magnets never completed
            // metadata against qBittorrent peers. Empty sessions must
            // announce HAVE_NONE.
            if self.pieces.have_count() == self.pieces.piece_count()
                && self.pieces.piece_count() > 0
            {
                peer.send(&Message::HaveAll);
            } else if self.pieces.have_count() == 0 {
                peer.send(&Message::HaveNone);
            } else {
                peer.send(&Message::Bitfield(self.pieces.have_bitfield().to_bytes()));
            }
        } else if self.pieces.piece_count() != 0 {
            peer.send(&Message::Bitfield(self.pieces.have_bitfield().to_bytes()));
        }
        if !private && peer.supports_dht {
            if let Some(dht) = ctx.dht.as_ref() {
                let port = dht.confirmed_external_port().unwrap_or(dht.port);
                if port != 0 {
                    peer.send(&Message::Port(port));
                }
            }
        }
        // extended handshake
        if their.has_extension() {
            let mut ext = ExtHandshake::default();
            ext.m.insert(String::from("ut_metadata"), 3);
            if !private {
                ext.m.insert(String::from("ut_pex"), 5);
            }
            ext.v = Some(String::from("TypeBit"));
            ext.reqq = Some(self.cfg.request_pipeline);
            if let Some(t) = &self.torrent {
                ext.metadata_size = Some(t.info_raw.len() as u32);
            }
            // Proxy mode: we accept no inbound connections, so never
            // advertise a reachable listen port to peers.
            ext.p = Some(if self.cfg.proxy.is_some() {
                0
            } else {
                ctx.port as u32
            });
            peer.send(&Message::Extended {
                id: 0,
                payload: ext.encode(),
            });
        }
        // Interest is derived from their availability messages via
        // `sync_interest` (see `Peer::should_be_interested`), not here.
        // record peer id in monitor (no-op), log via event
        self.monitor.record_rates(peer.addr, 0, 0, ctx.now);
        ctx.events.push(EngineEvent::PeerConnected {
            info_hash: self.info_hash,
            addr: peer.addr,
            peer_id: their.peer_id,
        });
        // send a bit of our known peers via PEX when they support it
        self.broadcast_pex_to(conn);
        Ok(())
    }

    /// Feed inbound bytes and process messages.
    pub fn on_data<H: Host>(&mut self, conn: ConnId, data: &[u8], ctx: &'_ mut SessionCtx<'_, H>) {
        let peer = match self.peers.get_mut(&conn) {
            Some(p) => p,
            None => return,
        };
        peer.last_active = ctx.now;
        // handshake stage
        let mut just_handshook = false;
        if peer.phase == PeerPhase::Handshake {
            peer.handshake_buf.extend_from_slice(data);
            if peer.handshake_buf.len() >= crate::wire::HANDSHAKE_LEN {
                let hs = match Handshake::parse(&peer.handshake_buf[..crate::wire::HANDSHAKE_LEN]) {
                    Ok(h) => h,
                    Err(_) => {
                        self.drop_peer(conn, FailureCategory::Protocol, ctx);
                        return;
                    }
                };
                let leftover = peer.handshake_buf[crate::wire::HANDSHAKE_LEN..].to_vec();
                peer.handshake_buf.clear();
                peer.msgs.feed(&leftover);
                if self.on_handshake(conn, hs, ctx).is_err() {
                    self.drop_peer(conn, FailureCategory::Protocol, ctx);
                    return;
                }
                just_handshook = true;
            } else {
                return;
            }
        }
        // post-handshake: feed remaining into message stream
        let peer = match self.peers.get_mut(&conn) {
            Some(p) => p,
            None => return,
        };
        // If this call consumed the handshake, only the bytes after it were
        // routed above. Re-feeding `data` would inject the raw handshake —
        // its leading 4 bytes (`0x13 'B' 'i' 't'`) parse as a ~323 MB frame,
        // dropping every peer as a "protocol violator". Feed `data` only
        // when the peer was already Ready before this call.
        if !just_handshook && peer.phase == PeerPhase::Ready && peer.handshake_buf.is_empty() {
            peer.msgs.feed(data);
        }
        // drain messages
        loop {
            let msg = {
                let peer = match self.peers.get_mut(&conn) {
                    Some(p) => p,
                    None => return,
                };
                match peer.msgs.poll() {
                    Ok(Some(m)) => m,
                    Ok(None) => break,
                    Err(_) => {
                        self.note_protocol_violation(conn, ctx);
                        return;
                    }
                }
            };
            if self.dispatch(conn, msg, ctx).is_err() {
                self.note_protocol_violation(conn, ctx);
                return;
            }
        }
    }

    /// Record a protocol violation; ban the peer once it crosses the
    /// configured threshold.
    fn note_protocol_violation<H: Host>(&mut self, conn: ConnId, ctx: &'_ mut SessionCtx<'_, H>) {
        let mut ban = false;
        if let Some(p) = self.peers.get_mut(&conn) {
            p.rep.protocol_violations = p.rep.protocol_violations.saturating_add(1);
            ban = p.rep.protocol_violations >= self.cfg.leech.protocol_ban_threshold;
        }
        if ban {
            let (addr, peer_id) = {
                let p = match self.peers.get(&conn) {
                    Some(p) => p,
                    None => return,
                };
                (p.addr, p.peer_id)
            };
            // remember the offense across disconnects / sessions.
            self.reputation
                .note_violation(addr, peer_id.as_ref(), ctx.now);
            self.ban_peer(conn, addr, BanReason::Protocol, ctx);
        } else {
            self.drop_peer(conn, FailureCategory::Protocol, ctx);
        }
    }

    /// Ban a peer (address + peer id) and disconnect it.
    fn ban_peer<H: Host>(
        &mut self,
        conn: ConnId,
        addr: NetAddr,
        reason: BanReason,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        let peer_id = self.peers.get(&conn).and_then(|p| p.peer_id);
        let ttl = self.cfg.leech.ban_ttl_ms;
        self.bans.ban(addr, peer_id.as_ref(), ttl, reason, ctx.now);
        ctx.events.push(EngineEvent::PeerBanned {
            info_hash: self.info_hash,
            addr,
            reason,
        });
        let category = match reason {
            BanReason::Timeout => FailureCategory::Timeout,
            BanReason::Protocol => FailureCategory::Protocol,
            BanReason::FreeRide | BanReason::Corrupt => FailureCategory::Closed,
        };
        self.drop_peer(conn, category, ctx);
    }

    /// Peer disconnected: release its state.
    pub fn on_disconnect<H: Host>(&mut self, conn: ConnId, ctx: &'_ mut SessionCtx<'_, H>) {
        self.record_peer_failure(conn, FailureCategory::Closed, ctx.now);
        self.release_peer(conn, ctx);
    }

    fn release_peer<H: Host>(&mut self, conn: ConnId, ctx: &mut SessionCtx<'_, H>) {
        if let Some(_p) = self.peers.remove(&conn) {
            // release requested blocks (borrow-safe two-phase): every
            // outstanding request on the dead connection frees one global
            // in-flight slot (mechanism 3).
            let mut to_clear: Vec<(u32, u16)> = Vec::new();
            for ((piece, block), reqs) in self.requested_by.iter_mut() {
                if let Some(pos) = reqs.iter().position(|c| *c == conn) {
                    reqs.remove(pos);
                    ctx.cache.inflight_dec();
                    if reqs.is_empty() {
                        to_clear.push((*piece, *block));
                    }
                }
            }
            self.requested_by.retain(|_, v| !v.is_empty());
            for (piece, block) in to_clear {
                self.requested_at.remove(&(piece, block));
                let bc = self.block_count(piece);
                self.pieces.clear_block_requested(piece, block, bc);
            }
        }
        if self.torrent.is_none() {
            self.clear_metadata_requests();
        }
        if self.peers.is_empty() {
            // Keep a Web Seed's own work. Peer-only partial pieces with no
            // remaining supplier must give way to other tasks immediately.
            self.assembling.retain(|&piece, _| {
                if self.webseed.piece == Some(piece) {
                    return true;
                }
                self.piece_suppliers.remove(&piece);
                self.pieces.reset_piece(piece);
                ctx.cache.release_piece(self.info_hash, piece);
                false
            });
            self.reap_piece_reservations(ctx);
        }
        self.recompute_availability();
        self.maybe_reannounce_empty_swarm(ctx);
    }

    fn record_peer_failure(&mut self, conn: ConnId, category: FailureCategory, now: u64) {
        if let Some(p) = self.peers.get(&conn) {
            if let Some(last) = self.candidate_history.get_mut(&p.addr) {
                *last = now;
            }
            if p.phase == PeerPhase::Ready {
                self.monitor.record_disconnect(p.addr, category);
                self.monitor.record_rates(p.addr, 0, 0, now);
            } else {
                self.monitor.record_failure(Some(p.source), category);
            }
        }
    }

    /// Drop a peer with a failure category.
    pub fn drop_peer<H: Host>(
        &mut self,
        conn: ConnId,
        cat: FailureCategory,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        self.record_peer_failure(conn, cat, ctx.now);
        ctx.host.tcp_close(conn);
        self.release_peer(conn, ctx);
    }

    fn block_count(&self, piece: u32) -> u16 {
        if let Some(t) = &self.torrent {
            if let Ok(pi) = t.piece_info(piece) {
                return block_count_for(pi.len);
            }
        }
        1
    }

    // ---------- message dispatch ----------

    fn dispatch<H: Host>(
        &mut self,
        conn: ConnId,
        msg: Message,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        match msg {
            Message::Choke => {
                if let Some(p) = self.peers.get_mut(&conn) {
                    p.peer_choking = true;
                }
            }
            Message::Unchoke => {
                if let Some(p) = self.peers.get_mut(&conn) {
                    p.peer_choking = false;
                }
            }
            Message::Interested => {
                if let Some(p) = self.peers.get_mut(&conn) {
                    p.peer_interested = true;
                }
            }
            Message::NotInterested => {
                if let Some(p) = self.peers.get_mut(&conn) {
                    p.peer_interested = false;
                }
            }
            Message::Have(piece) => {
                if let Some(peer) = self.peers.get_mut(&conn) {
                    if piece >= peer.have.len() {
                        if self.torrent.is_some()
                            || peer.pending_bitfield
                            || piece >= crate::metainfo::MAX_PIECES
                        {
                            return Err(Error::Protocol);
                        }
                        peer.have.resize_preserving_set(piece + 1)?;
                    }
                    if peer.have.get(piece) || peer.have_all {
                        return Ok(());
                    }
                    peer.have.set(piece);
                    peer.have_none = false;
                    peer.is_seed = peer.have_all || (self.torrent.is_some() && peer.have.all_set());
                }
                self.recompute_availability();
                self.sync_interest(conn);
            }
            Message::Bitfield(b) => {
                // A magnet may receive the seed's bitfield before its info dictionary.
                // Keep its wire width until the exact piece count is known.
                let n = if self.torrent.is_none() {
                    if b.len() > crate::metainfo::MAX_PIECES.div_ceil(8) as usize {
                        return Err(Error::TooLarge);
                    }
                    b.len() as u32 * 8
                } else {
                    self.pieces.piece_count()
                };
                if let Some(peer) = self.peers.get_mut(&conn) {
                    if peer.have_all {
                        return Err(Error::Protocol);
                    }
                    peer.have.from_bytes(&b, n)?;
                    peer.pending_bitfield = self.torrent.is_none();
                    peer.is_seed = self.torrent.is_some() && peer.have.all_set();
                }
                self.recompute_availability();
                self.sync_interest(conn);
            }
            Message::HaveAll => {
                if let Some(peer) = self.peers.get_mut(&conn) {
                    if peer.have_all || peer.have_none {
                        return Err(Error::Protocol);
                    }
                    peer.have_all = true;
                    peer.is_seed = true;
                }
                self.recompute_availability();
                self.sync_interest(conn);
            }
            Message::HaveNone => {
                if let Some(peer) = self.peers.get_mut(&conn) {
                    if peer.have_all || peer.have_none {
                        return Err(Error::Protocol);
                    }
                    peer.have_none = true;
                }
                self.sync_interest(conn);
            }
            Message::Request {
                index,
                begin,
                length,
            } => {
                self.on_request(conn, index, begin, length, ctx)?;
            }
            Message::Piece { index, begin, data } => {
                self.on_piece(conn, index, begin, data, ctx)?;
            }
            // Upload requests are served synchronously. A cancel may race a queued reply.
            Message::Cancel { .. } => {}
            Message::Port(port) if port != 0 && !self.is_private() => {
                if let (Some(peer), Some(dht)) = (self.peers.get_mut(&conn), ctx.dht.as_mut()) {
                    if peer.supports_dht && !peer.dht_port_probed {
                        let node = crate::dht::NodeEntry {
                            id: crate::dht::NodeId::ZERO,
                            addr: with_port(peer.addr, port),
                            last_seen: ctx.now,
                            failed: 0,
                        };
                        peer.dht_port_probed = dht.ping(&node, ctx.now) != 0;
                    }
                }
            }
            Message::Port(_) => {}
            Message::HashRequest(r) => {
                let peer = self.peers.get_mut(&conn).ok_or(Error::NotFound)?;
                if peer.out.len() >= 256 * 1024 {
                    return Err(Error::Full);
                }
                if let Some(hashes) = self.torrent.as_ref().and_then(|t| self.proofs.reply(t, r)) {
                    peer.send(&Message::Hashes(r, hashes));
                } else {
                    peer.send(&Message::HashReject(r));
                }
            }
            Message::HashReject(r) => {
                if let Some(l) = self
                    .layers
                    .as_mut()
                    .filter(|l| l.last_peer == Some(conn) && l.request() == r)
                {
                    l.retry_at = ctx.now.saturating_add(1000);
                }
            }
            Message::Hashes(r, hashes) => {
                if let Some(l) = self
                    .layers
                    .as_mut()
                    .filter(|l| l.last_peer == Some(conn) && l.request() == r)
                {
                    if l.accept(&hashes)? {
                        let layers = self.layers.take().unwrap();
                        let was_private = layers.private;
                        match layers.finish() {
                            Ok(t) => self.install_resolved(t, was_private, ctx),
                            Err(_) => self.fail_metadata(ctx),
                        }
                    }
                }
            }
            Message::Extended { id, payload } => {
                self.on_extended(conn, id, payload, ctx)?;
            }
            Message::Suggest(piece) | Message::AllowedFast(piece) => {
                if let Some(peer) = self.peers.get_mut(&conn) {
                    if piece < peer.have.len() {
                        peer.have.set(piece);
                    }
                }
            }
            Message::Reject { index, begin, .. } => {
                self.release_rejected_request(conn, index, begin, ctx)?
            }
            Message::KeepAlive => {}
        }
        Ok(())
    }

    /// Recompute whether we are interested in `conn` and emit the
    /// `Interested`/`NotInterested` transition when it changed. Interest
    /// means "they have at least one piece we lack" and is independent of
    /// choke state — see [`Peer::should_be_interested`]. Called whenever
    /// their availability changes (bitfield / have_all / have_none / have).
    fn sync_interest(&mut self, conn: ConnId) {
        let our_have = self.pieces.have_bitfield();
        let want = {
            let p = match self.peers.get(&conn) {
                Some(p) => p,
                None => return,
            };
            if p.phase != PeerPhase::Ready {
                return;
            }
            p.wants_pieces(our_have, &self.piece_priorities)
        };
        let p = match self.peers.get_mut(&conn) {
            Some(p) => p,
            None => return,
        };
        if want == p.am_interested {
            return;
        }
        p.am_interested = want;
        let m = if want {
            Message::Interested
        } else {
            Message::NotInterested
        };
        p.send(&m);
    }

    // ---------- extended messages ----------

    fn on_extended<H: Host>(
        &mut self,
        conn: ConnId,
        id: u8,
        payload: Vec<u8>,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        if id == 0 {
            let ext = ExtHandshake::parse(&payload)?;
            // BitComet `yourport`: the port this peer observes us using.
            // A NAT-detection source for the external port we advertise via
            // PEX (cross-confirmed with other peers before trusting it).
            if let Some(yp) = ext.yourport {
                if let Some(w) = self.peers.get(&conn).map(|p| p.addr) {
                    self.observe_external_port(yp as u16, w, ctx.now);
                }
            }
            if let Some(peer) = self.peers.get_mut(&conn) {
                peer.ext = Some(ext.clone());
                peer.ext_metadata = ext.m.get("ut_metadata").copied().filter(|id| *id != 0);
                peer.ext_pex = ext.m.get("ut_pex").copied().filter(|id| *id != 0);
                if let Some(ms) = ext.metadata_size {
                    let legit_cap = crate::consts::MAX_METADATA_SIZE as usize;
                    let cap = (ms as usize).min(legit_cap).max(peer.msgs.max_frame());
                    peer.msgs.set_max_frame(cap);
                }
                // Race a bounded number of peers until the metadata size is known.
                if let (Some(id), Some(m)) = (peer.ext_metadata, self.metadata.as_mut()) {
                    if m.size == 0 && m.outstanding < MAX_METADATA_REQUESTS {
                        peer.send(&Message::Extended {
                            id,
                            payload: MetadataMsg::Request { piece: 0 }.encode(),
                        });
                        m.outstanding += 1;
                        m.requested.set(0);
                        self.last_metadata_request_at = ctx.now;
                    }
                }
            }
            return Ok(());
        }
        if id == 3 {
            let m = MetadataMsg::parse(&payload)?;
            return self.on_metadata_msg(conn, m, ctx);
        }
        if id == 5 && !self.is_private() {
            let pex = PexMsg::parse(&payload)?;
            self.on_pex(conn, pex, ctx);
            return Ok(());
        }
        Ok(())
    }

    fn on_metadata_msg<H: Host>(
        &mut self,
        conn: ConnId,
        msg: MetadataMsg,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        match msg {
            MetadataMsg::Request { piece } => {
                if let Some(t) = &self.torrent {
                    let meta = &t.info_raw;
                    let piece_len = 16 * 1024usize;
                    let Some(start) = (piece as usize).checked_mul(piece_len) else {
                        return Err(Error::Protocol);
                    };
                    if start >= meta.len() {
                        return Ok(());
                    }
                    let end = (start + piece_len).min(meta.len());
                    let data = meta[start..end].to_vec();
                    let msg = MetadataMsg::Data {
                        piece,
                        total_size: meta.len() as u32,
                        data,
                    };
                    let peer = self.peers.get_mut(&conn).ok_or(Error::NotFound)?;
                    if let Some(meta_id) = peer.ext_metadata {
                        peer.send(&Message::Extended {
                            id: meta_id,
                            payload: msg.encode(),
                        });
                    }
                    let total = (meta.len().div_ceil(piece_len)) as u32;
                    let p = self.peers.get_mut(&conn).ok_or(Error::NotFound)?;
                    p.metadata_total_pieces = total;
                    p.metadata_served_pieces = p.metadata_served_pieces.saturating_add(1);
                    if p.metadata_served_pieces >= total && total > 0 {
                        p.metadata_served = true;
                        p.metadata_served_at = ctx.now;
                    }
                }
            }
            MetadataMsg::Data {
                piece,
                total_size,
                data,
            } => {
                let offset = piece.checked_mul(16 * 1024).ok_or(Error::Protocol)?;
                if total_size > crate::consts::MAX_METADATA_SIZE
                    || offset >= total_size
                    || data.len() != (total_size - offset).min(16 * 1024) as usize
                {
                    return Err(Error::Protocol);
                }
                let meta = match self.metadata.as_mut() {
                    Some(m) => m,
                    None => return Ok(()),
                };
                if meta.size == 0 {
                    meta.size = total_size;
                    // Redundant piece-zero requests use a single bitmap slot.
                    meta.outstanding = 0;
                    meta.requested = Bitfield::new(total_size.div_ceil(16 * 1024));
                } else if meta.size != total_size {
                    return Err(Error::Protocol);
                }
                if piece as usize >= meta.requested.len() as usize {
                    return Ok(());
                }
                use alloc::collections::btree_map::Entry;
                if let Entry::Vacant(e) = meta.pieces.entry(piece) {
                    e.insert(data);
                    if meta.requested.get(piece) {
                        meta.outstanding = meta.outstanding.saturating_sub(1);
                    }
                    meta.requested.set(piece);
                }
                // try to finalize
                self.try_finalize_metadata(ctx);
            }
            MetadataMsg::Reject { piece } => {
                if let Some(m) = self.metadata.as_mut() {
                    if m.requested.get(piece) && !m.pieces.contains_key(&piece) {
                        m.outstanding = m.outstanding.saturating_sub(1);
                        if m.size != 0 || m.outstanding == 0 {
                            m.requested.clear(piece);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn try_finalize_metadata<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        let Some(m) = self.metadata.as_mut() else {
            return;
        };
        // The receiver validates the index and exact length before insertion.
        // Distinct keys covering the whole range are already in wire order.
        if m.size == 0 || m.pieces.len() != m.size.div_ceil(16 * 1024) as usize {
            return;
        }
        let mut parts = core::mem::take(&mut m.pieces).into_values();
        let mut raw = parts.next().unwrap_or_default();
        raw.reserve_exact(m.size as usize - raw.len());
        for part in parts {
            raw.extend_from_slice(&part);
        }
        let hash_ok = if self.info_hash.is_v1() {
            crate::crypto::Sha1::digest(&raw) == self.info_hash.full()[..20]
        } else {
            crate::crypto::Sha256::digest(&raw) == self.info_hash.full()
        };
        if !hash_ok {
            self.metadata_hash_fails = self.metadata_hash_fails.saturating_add(1);
            if self.metadata_hash_fails >= MAX_METADATA_HASH_FAILS {
                self.fail_metadata(ctx);
            } else {
                self.metadata = Some(MetadataFetch::default());
                self.last_metadata_request_at = 0;
                self.status = SessionStatus::FetchingMetadata;
            }
            return;
        }
        self.metadata_hash_fails = 0;
        match Torrent::from_info_and_layers(&raw, Vec::new(), Some(self.info_hash)) {
            Ok(t) => self.install_resolved(t, false, ctx),
            Err(_) if self.info_hash.is_v2() => match crate::piece_layers::LayerFetch::new(raw) {
                Ok(layers) => {
                    let private = layers.private;
                    self.metadata = None;
                    self.layers = Some(layers);
                    if private {
                        self.enter_private_swarm(ctx);
                        self.pending_started_announce = true;
                        self.announce_at = ctx.now;
                    }
                    self.request_piece_layer(ctx.now);
                }
                Err(_) => self.fail_metadata(ctx),
            },
            Err(_) => self.fail_metadata(ctx),
        }
    }

    fn request_piece_layer(&mut self, now: u64) {
        let Some(layers) = self.layers.as_mut() else {
            return;
        };
        if now < layers.retry_at
            && layers
                .last_peer
                .is_some_and(|id| self.peers.contains_key(&id))
        {
            return;
        }
        let mut ready = self
            .peers
            .values()
            .filter(|p| p.phase == PeerPhase::Ready)
            .map(|p| p.id);
        let first = ready.clone().next();
        let next = ready
            .find(|id| layers.last_peer.is_none_or(|p| *id > p))
            .or(first);
        if let Some(p) = next.and_then(|id| self.peers.get_mut(&id)) {
            p.send(&Message::HashRequest(layers.request()));
            layers.last_peer = Some(p.id);
            layers.retry_at = now.saturating_add(METADATA_REQUEST_TIMEOUT_MS);
        }
    }

    fn fail_metadata<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        self.metadata = None;
        self.status = SessionStatus::Failed;
        self.cancel_transfers(ctx);
        ctx.events.push(EngineEvent::MetadataFailed {
            info_hash: self.info_hash,
        });
    }

    fn enter_private_swarm<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        self.magnet_peers.clear();
        self.dht_started = false;
        if let Some(dht) = ctx.dht.as_mut() {
            dht.cancel_get_peers(self.tracker_hash);
        }
        self.trackers = seed_trackers(
            self.magnet_trackers
                .iter()
                .map(|url| (0, url.as_bytes().to_vec())),
            &self.cfg,
            true,
        );
        self.tracker_cursor = 0;
        self.pex_known.clear();
        self.clear_tracker_peers(ctx);
    }

    fn open_pending_files<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) -> Result<()> {
        if self.files_need_reopen {
            self.open_files(ctx).inspect_err(|_| self.fail_open(ctx))?;
        }
        Ok(())
    }

    pub(crate) fn install_torrent<H: Host>(
        &mut self,
        t: Torrent,
        ctx: &mut SessionCtx<'_, H>,
    ) -> Result<()> {
        self.install_resolved(t, false, ctx);
        self.open_pending_files(ctx)
    }

    fn install_resolved<H: Host>(
        &mut self,
        t: Torrent,
        private_trackers_selected: bool,
        ctx: &mut SessionCtx<'_, H>,
    ) {
        self.layers = None;
        let piece_count = t.piece_count();
        self.pieces = PieceTracker::new(piece_count, t.piece_length);
        self.availability = vec![0; piece_count as usize];
        self.scheduler = Scheduler::new(&t, self.cfg.scheduler);
        let active = self.is_active();
        let total_size = t.total_size;
        let private = t.private;
        self.torrent = Some(t);
        if private && !private_trackers_selected {
            self.enter_private_swarm(ctx);
        } else {
            let mut invalid = Vec::new();
            for (&conn, peer) in &mut self.peers {
                if (peer.pending_bitfield && peer.have.len().div_ceil(8) != piece_count.div_ceil(8))
                    || peer.have.resize_preserving_set(piece_count).is_err()
                {
                    invalid.push(conn);
                }
                peer.pending_bitfield = false;
                peer.is_seed = peer.have_all || peer.have.all_set();
            }
            for conn in invalid {
                self.note_protocol_violation(conn, ctx);
            }
            self.recompute_availability();
        }
        self.magnet_trackers.clear();
        self.recompute_priorities();
        self.metadata = None;
        if active {
            self.status = SessionStatus::Downloading;
            self.refresh_completion();
        }
        self.monitor.set_content_size(total_size);
        self.announce_at = ctx.now;
        self.pending_started_announce = active;
        // The wire decoder must not classify a local storage failure as a
        // protocol violation. Open selected files in the session tick instead.
        self.files_need_reopen = active;
        ctx.events.push(EngineEvent::MetadataComplete {
            info_hash: self.info_hash,
        });
    }

    fn kick_metadata<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        self.sweep_metadata_requests(ctx);
        let Some(m) = self.metadata.as_mut() else {
            return;
        };
        if m.outstanding < MAX_METADATA_REQUESTS && !m.requested.all_set() {
            let slots = (MAX_METADATA_REQUESTS - m.outstanding) as usize;
            let mut ready: Vec<_> = self
                .peers
                .values_mut()
                .filter(|p| p.phase == PeerPhase::Ready)
                .filter_map(|p| Some((p.ext_metadata?, p)))
                .take(slots + self.metadata_hash_fails as usize)
                .collect();
            // Rotate the first supplier after corrupt metadata instead of
            // repeatedly asking the lowest connection ID.
            if !ready.is_empty() {
                let offset = self.metadata_hash_fails as usize % ready.len();
                ready.rotate_left(offset);
            }
            for (id, peer) in ready.into_iter().take(slots) {
                let Some(piece) = m.requested.next_clear_from(0) else {
                    break;
                };
                m.requested.set(piece);
                m.outstanding += 1;
                self.last_metadata_request_at = ctx.now;
                peer.send(&Message::Extended {
                    id,
                    payload: MetadataMsg::Request { piece }.encode(),
                });
            }
        }
        // keep the peer discovery flowing for metadata-only sessions
        if ctx.now.saturating_sub(self.announce_at) >= 8_000 {
            self.announce_at = ctx.now;
            self.announce_to_tracker(ctx, TrackerEvent::Started);
        }
    }

    /// Release `ut_metadata` piece requests that have been outstanding
    /// longer than [`METADATA_REQUEST_TIMEOUT_MS`] without an answer. The
    /// piece returns to the pool of requestable pieces and `outstanding` is
    /// decremented so `kick_metadata` can re-issue it to another peer.
    fn sweep_metadata_requests<H: Host>(&mut self, ctx: &SessionCtx<'_, H>) {
        if ctx.now.saturating_sub(self.last_metadata_request_at) >= METADATA_REQUEST_TIMEOUT_MS {
            self.clear_metadata_requests();
        }
    }

    /// Release every outstanding metadata request (called when a peer
    /// disconnects — its unanswered asks must not block re-requesting those
    /// pieces from other peers).
    fn clear_metadata_requests(&mut self) {
        let Some(m) = self.metadata.as_mut() else {
            return;
        };
        if m.outstanding != 0 {
            m.outstanding = 0;
            m.requested.clear_all();
            for &piece in m.pieces.keys() {
                m.requested.set(piece);
            }
        }
    }

    // ---------- tracker ----------

    fn clear_tracker_peers<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) {
        self.connect_queue.clear();
        self.candidate_history.clear();
        self.last_swarm_empty_at = ctx.now;
        for conn in self.peers.keys().copied().collect::<Vec<_>>() {
            self.drop_peer(conn, FailureCategory::Closed, ctx);
        }
    }

    // Every public tracker keeps its own deadline. A slow or empty reply
    // cannot postpone an untried tracker or overwrite another pending job.
    fn schedule_public_trackers(&mut self) {
        if self.is_private() {
            return;
        }
        let full = self.trackers.iter().filter(|t| t.pending()).count() >= HTTP_ANNOUNCE_BATCH;
        if let Some(due) = self
            .trackers
            .iter()
            .filter(|t| !full || t.pending())
            .map(TrackerState::due_at)
            .min()
        {
            self.announce_at = due;
        }
    }

    /// Kick the next bounded batch of tracker announces.
    pub fn announce_to_tracker<H: Host>(
        &mut self,
        ctx: &'_ mut SessionCtx<'_, H>,
        event: TrackerEvent,
    ) {
        let private = self.is_private();
        if self.trackers.is_empty() {
            if self.private_tracker.take().is_some() {
                self.clear_tracker_peers(ctx);
            }
            self.announce_at = ctx.now + 15 * 60 * 1000;
            return;
        }
        let left = match &self.torrent {
            Some(t) => t.total_size.saturating_sub(self.verified_bytes),
            None => 1,
        };
        let mut params = AnnounceParams {
            tracker_hash: self.tracker_hash,
            peer_id: ctx.peer_id,
            port: if self.cfg.proxy.is_some() {
                0
            } else {
                ctx.port
            },
            uploaded: self.uploaded_bytes,
            downloaded: self.downloaded_bytes,
            left,
            event,
            numwant: 200,
            key: 0x54594254, // "TYBT"
        };
        let mut attempt = 0;
        let mut active = self.trackers.iter().filter(|t| t.pending()).count();
        let mut fired = 0usize;
        let total = self.trackers.len();
        if private {
            let current = self
                .private_tracker
                .as_ref()
                .and_then(|url| self.trackers.iter().position(|t| &t.url == url));
            if let Some(st) = current.map(|i| &mut self.trackers[i]) {
                if st.http_job_id != 0 && ctx.now >= st.http_pending_until {
                    st.http_job_id = 0;
                    st.fails = st.fails.saturating_add(1);
                    st.failure = Some(String::from("http tracker timeout"));
                }
            }
            let idx = match current {
                Some(i) if self.trackers[i].fails == 0 => i,
                Some(i) => (i + 1) % total,
                None => 0,
            };
            if current != Some(idx) {
                if self.private_tracker.is_some() {
                    self.clear_tracker_peers(ctx);
                }
                self.private_tracker = Some(self.trackers[idx].url.clone());
            }
            self.trackers[idx].fails = 0;
            self.tracker_cursor = idx;
        }
        if event != TrackerEvent::None {
            for (i, tracker) in self.trackers.iter_mut().enumerate() {
                if !private || i == self.tracker_cursor {
                    tracker.udp.queued_event = event;
                    tracker.next_announce = ctx.now;
                }
            }
        }
        let attempts = if private { 1 } else { total };
        if !private {
            if let Some((idx, _)) = self
                .trackers
                .iter()
                .enumerate()
                .filter(|(_, t)| t.pending() && t.due_at() <= ctx.now)
                .min_by_key(|(_, t)| t.due_at())
            {
                self.tracker_cursor = idx;
            }
        }
        while attempt < attempts {
            let idx = self.tracker_cursor % total;
            let st = &mut self.trackers[idx];
            if !private && st.http_job_id != 0 && ctx.now >= st.http_pending_until {
                st.http_job_id = 0;
                st.fails = st.fails.saturating_add(1);
                st.failure = Some(String::from("http tracker timeout"));
                st.back_off(ctx.now);
                active = active.saturating_sub(1);
            }
            let pending = st.pending();
            if !private
                && (st.http_job_id != 0
                    || (!pending && active >= HTTP_ANNOUNCE_BATCH)
                    || ((pending || event == TrackerEvent::None) && ctx.now < st.due_at()))
            {
                self.tracker_cursor = (self.tracker_cursor + 1) % total;
                attempt += 1;
                continue;
            }
            let prior_fails = self.trackers[idx].fails;
            params.event = self.trackers[idx].udp.queued_event;
            fired += 1;
            let kind = self.trackers[idx].kind;
            match kind {
                TrackerKind::Http => {
                    if self.trackers[idx].http_job_id != 0 {
                        self.announce_at = self.trackers[idx].http_pending_until;
                        return;
                    }
                    let url = tracker::build_http_announce_url(
                        &String::from_utf8_lossy(&self.trackers[idx].url),
                        &params,
                    );
                    let job_id = if self.cfg.proxy.is_none() {
                        match ctx.host.submit_tracker_get(&url, HTTP_ANNOUNCE_TIMEOUT_MS) {
                            Ok(id) => id,
                            Err(error) => {
                                let st = &mut self.trackers[idx];
                                if error == Error::WouldBlock {
                                    st.next_announce = ctx.now.saturating_add(250);
                                } else {
                                    st.fails = st.fails.saturating_add(1);
                                    st.failure = Some(String::from("tracker worker unavailable"));
                                    st.back_off(ctx.now);
                                }
                                self.announce_at = st.next_announce;
                                self.tracker_cursor = (idx + 1) % total;
                                self.schedule_public_trackers();
                                return;
                            }
                        }
                    } else {
                        0
                    };
                    if job_id != 0 {
                        self.trackers[idx].udp.queued_event = TrackerEvent::None;
                        self.trackers[idx].http_pending_until =
                            ctx.now.saturating_add(HTTP_ANNOUNCE_TIMEOUT_MS);
                        self.trackers[idx].http_job_id = job_id;
                        active += 1;
                        attempt += 1;
                        self.tracker_cursor = (self.tracker_cursor + 1) % total;
                        if private || fired >= HTTP_ANNOUNCE_BATCH {
                            self.announce_at = self.trackers[idx].http_pending_until;
                            self.schedule_public_trackers();
                            return;
                        }
                        continue;
                    }
                    // Sync fallback (host without an async worker, or proxy mode).
                    let mut body = Vec::new();
                    let got = match &self.cfg.proxy {
                        Some(p) => socks_mod::socks_http_get(
                            ctx.host,
                            p,
                            &url,
                            HTTP_ANNOUNCE_TIMEOUT_MS,
                            &mut body,
                        ),
                        None => ctx.host.http_get(&url, HTTP_ANNOUNCE_TIMEOUT_MS, &mut body),
                    };
                    match got {
                        Ok(()) => match tracker::parse_tracker_response(&body) {
                            Ok(resp) => {
                                if let Some(f) = resp.failure {
                                    self.trackers[idx].failure = Some(f);
                                    self.trackers[idx].fails =
                                        self.trackers[idx].fails.saturating_add(1);
                                } else {
                                    self.trackers[idx].udp.queued_event = TrackerEvent::None;
                                    self.apply_tracker_response(idx, resp, total, ctx);
                                    return;
                                }
                            }
                            Err(_) => {
                                self.trackers[idx].failure = Some(String::from("bad response"));
                                self.trackers[idx].fails =
                                    self.trackers[idx].fails.saturating_add(1);
                            }
                        },
                        Err(_) => {
                            self.trackers[idx].failure = Some(String::from("http error"));
                            self.trackers[idx].fails = self.trackers[idx].fails.saturating_add(1);
                        }
                    }
                }
                TrackerKind::Udp => {
                    let st = &mut self.trackers[idx];
                    // Fast retransmit (Issue 3, UDP tracker robustness): a
                    // single dropped UDP packet must not stall the handshake
                    // for 15 s. Connect requests are retried every 3 s (up to
                    // MAX_ATTEMPTS), then the endpoint is rotated and the
                    // tracker counts a failure; announce requests keep the
                    // longer window (they are only sent after a successful
                    // connect, so the path is already proven).
                    if st.udp.phase != UdpPhase::Idle {
                        let retry_ms = if st.udp.phase == UdpPhase::ConnectSent {
                            3_000
                        } else {
                            15_000
                        };
                        if ctx.now.saturating_sub(st.udp.sent_at) >= retry_ms {
                            if st.udp.attempts >= UdpTrackerState::MAX_ATTEMPTS {
                                st.udp.phase = UdpPhase::Idle;
                                st.udp.attempts = 0;
                                let _ = st.udp.next_addr();
                                st.fails = st.fails.saturating_add(1);
                                st.failure = Some(String::from("udp tracker timeout"));
                            } else if st.udp.phase == UdpPhase::ConnectSent {
                                // Re-send the stateless connect request.
                                st.udp.attempts += 1;
                                st.udp.sent_at = ctx.now;
                                st.udp.tid = tracker_transaction_id(ctx.host);
                                let req = tracker::udp::build_connect_request(st.udp.tid);
                                if let Some(a) = st.udp.current_addr() {
                                    if ctx.host.udp_send(&a, &req).is_err() {
                                        st.udp.phase = UdpPhase::Idle;
                                        st.udp.attempts = 0;
                                        st.fails = st.fails.saturating_add(1);
                                        st.failure = Some(String::from("udp send failed"));
                                        let _ = st.udp.next_addr();
                                    }
                                }
                                self.tracker_cursor = (idx + 1) % total;
                                self.announce_at = ctx.now + 3_000;
                                if st.fails > prior_fails {
                                    st.back_off(ctx.now);
                                }
                                self.schedule_public_trackers();
                                return;
                            } else {
                                st.udp.phase = UdpPhase::Idle;
                                st.udp.attempts = 0;
                                let _ = st.udp.next_addr();
                                st.fails = st.fails.saturating_add(1);
                                st.failure = Some(String::from("udp tracker timeout"));
                            }
                        }
                    }
                    if st.udp.phase == UdpPhase::Idle && st.fails == prior_fails {
                        if st.udp.addrs.is_empty() {
                            match parse_udp_tracker_addr(&st.url, |h, p| {
                                ctx.host.poll_resolve(h, p)
                            }) {
                                Ok(records) => st.udp.addrs = records,
                                Err(Error::WouldBlock) => {
                                    st.next_announce = ctx.now.saturating_add(100);
                                    self.announce_at = st.next_announce;
                                    self.tracker_cursor = (idx + 1) % total;
                                    self.schedule_public_trackers();
                                    return;
                                }
                                Err(_) => {}
                            }
                            st.udp.addr_idx = 0;
                        }
                        if let Some(a) = st.udp.current_addr() {
                            st.udp.tid = tracker_transaction_id(ctx.host);
                            st.udp.sent_at = ctx.now;
                            st.udp.attempts = 0;
                            let req = tracker::udp::build_connect_request(st.udp.tid);
                            if ctx.host.udp_send(&a, &req).is_err() {
                                st.fails = st.fails.saturating_add(1);
                                st.failure = Some(String::from("udp send failed"));
                                st.udp.phase = UdpPhase::Idle;
                                let _ = st.udp.next_addr();
                            } else {
                                st.udp.event = st.udp.queued_event;
                                st.udp.queued_event = TrackerEvent::None;
                                st.udp.phase = UdpPhase::ConnectSent;
                            }
                        } else {
                            st.fails = st.fails.saturating_add(1);
                            st.failure = Some(String::from("resolve failed"));
                        }
                    }
                    if st.udp.phase == UdpPhase::ConnectSent {
                        if !pending {
                            active += 1;
                        }
                        if private {
                            self.announce_at = st.due_at();
                            return;
                        }
                    }
                }
            }
            if self.trackers[idx].fails > prior_fails {
                self.trackers[idx].back_off(ctx.now);
            }
            attempt += 1;
            self.tracker_cursor = (self.tracker_cursor + 1) % total;
            if fired >= HTTP_ANNOUNCE_BATCH {
                break;
            }
        }
        self.announce_at = ctx.now.saturating_add(30_000);
        self.schedule_public_trackers();
    }

    fn on_tracker_peers<H: Host>(&mut self, resp: TrackerResponse, ctx: &'_ mut SessionCtx<'_, H>) {
        for p in resp.peers {
            self.enqueue_peer(p, DiscoverySource::Tracker, ctx.now);
        }
    }

    /// Apply a successful HTTP or UDP announce and deliver its candidate peers.
    fn apply_tracker_response<H: Host>(
        &mut self,
        idx: usize,
        resp: TrackerResponse,
        total: usize,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        let interval = resp.interval.max(resp.min_interval.unwrap_or(0)).max(30);
        let next_announce = ctx.now.saturating_add(interval.saturating_mul(1000));
        let peer_count = resp.peers.len();
        self.trackers[idx].interval = interval;
        self.trackers[idx].next_announce =
            if self.trackers[idx].udp.queued_event == TrackerEvent::None {
                next_announce
            } else {
                ctx.now
            };
        self.trackers[idx].failure = None;
        self.trackers[idx].fails = 0;
        self.on_tracker_peers(resp, ctx);
        self.tracker_cursor = (idx + 1) % total;
        self.announce_at = self.trackers[idx].next_announce;
        self.schedule_public_trackers();
        ctx.events.push(EngineEvent::TrackerAnnounced {
            info_hash: self.info_hash,
            peers: peer_count,
        });
    }

    /// Whether this session owns the async HTTP job `id` (tracker announce
    /// or web-seed block fetch). The engine uses this to route results.
    pub fn owns_http_job(&self, id: u64) -> bool {
        id != 0
            && (self.trackers.iter().any(|t| t.http_job_id == id)
                || self.webseed.in_flight.iter().any(|j| j.job_id == id))
    }

    pub(crate) fn apply_http_result<H: Host>(
        &mut self,
        id: u64,
        result: Result<Vec<u8>>,
        ctx: &mut SessionCtx<'_, H>,
    ) {
        if self.webseed.in_flight.iter().any(|j| j.job_id == id) {
            self.on_range_job_done(id, result, ctx);
        } else {
            self.on_http_job_done(id, result, ctx);
        }
    }

    /// Apply a completed async HTTP tracker announce. The engine polls the
    /// host's worker results each tick and routes them here — the engine
    /// thread never blocks on tracker HTTP.
    pub fn on_http_job_done<H: Host>(
        &mut self,
        id: u64,
        result: Result<Vec<u8>>,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        let idx = match self.trackers.iter().position(|t| t.http_job_id == id) {
            Some(i) => i,
            None => return,
        };
        if id == 0 {
            return;
        }
        let expired = ctx.now >= self.trackers[idx].http_pending_until;
        self.trackers[idx].http_job_id = 0;
        self.trackers[idx].http_pending_until = 0;
        if self
            .private_tracker
            .as_deref()
            .is_some_and(|url| url != self.trackers[idx].url)
        {
            return;
        }
        if expired {
            self.trackers[idx].failure = Some(String::from("http tracker timeout"));
            self.trackers[idx].fails = self.trackers[idx].fails.saturating_add(1);
            self.announce_at = ctx.now;
            self.trackers[idx].back_off(ctx.now);
            self.schedule_public_trackers();
            return;
        }
        let body = match result {
            Ok(b) => b,
            Err(_) => {
                self.trackers[idx].failure = Some(String::from("http error"));
                self.trackers[idx].fails = self.trackers[idx].fails.saturating_add(1);
                self.announce_at = ctx.now + 30_000;
                self.trackers[idx].back_off(ctx.now);
                self.schedule_public_trackers();
                return;
            }
        };
        match tracker::parse_tracker_response(&body) {
            Ok(resp) => {
                if let Some(f) = resp.failure {
                    self.trackers[idx].failure = Some(f);
                    self.trackers[idx].fails = self.trackers[idx].fails.saturating_add(1);
                    self.announce_at = ctx.now + 30_000;
                    self.trackers[idx].back_off(ctx.now);
                } else {
                    self.apply_tracker_response(idx, resp, self.trackers.len(), ctx);
                }
            }
            Err(_) => {
                self.trackers[idx].failure = Some(String::from("bad response"));
                self.trackers[idx].fails = self.trackers[idx].fails.saturating_add(1);
                self.announce_at = ctx.now + 30_000;
                self.trackers[idx].back_off(ctx.now);
            }
        }
        self.schedule_public_trackers();
    }

    /// Apply a completed async web-seed (BEP-19) range fetch. The result is
    /// routed to the matching parallel job (mirror), which is removed from
    /// the in-flight set before the block is applied.
    pub fn on_range_job_done<H: Host>(
        &mut self,
        id: u64,
        result: Result<Vec<u8>>,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        let pos = match self.webseed.in_flight.iter().position(|j| j.job_id == id) {
            Some(p) => p,
            None => return,
        };
        let job = self.webseed.in_flight.remove(pos);
        self.webseed_apply_block(job.seed, job.block, job.len, result, ctx);
    }

    /// Handle a UDP tracker datagram routed to this session.
    pub fn on_udp_tracker_datagram<H: Host>(
        &mut self,
        addr: NetAddr,
        data: &[u8],
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        for (idx, st) in self.trackers.iter_mut().enumerate() {
            if st.kind != TrackerKind::Udp {
                continue;
            }
            if st.udp.phase == UdpPhase::Idle
                || st.udp.current_addr() != Some(addr)
                || self
                    .private_tracker
                    .as_ref()
                    .is_some_and(|url| *url != st.url)
            {
                continue;
            }
            if data.len() >= 8 {
                let r_tid = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                if r_tid != st.udp.tid {
                    continue;
                }
                let action = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                if action == tracker::udp::ACTION_ERROR {
                    let reason = String::from_utf8_lossy(&data[8..])
                        .chars()
                        .take(128)
                        .collect::<String>();
                    st.udp.phase = UdpPhase::Idle;
                    st.udp.attempts = 0;
                    st.fails = st.fails.saturating_add(1);
                    st.failure = Some(if reason.is_empty() {
                        String::from("udp tracker error")
                    } else {
                        reason
                    });
                    let _ = st.udp.next_addr();
                    st.back_off(ctx.now);
                    self.announce_at = ctx.now + 30_000;
                    break;
                }
                if st.udp.phase == UdpPhase::ConnectSent && action == tracker::udp::ACTION_CONNECT {
                    match tracker::udp::parse_connect_response(data, st.udp.tid) {
                        Ok(conn_id) => {
                            st.udp.conn_id = conn_id;
                            st.udp.phase = UdpPhase::AnnounceSent;
                            st.udp.tid = tracker_transaction_id(ctx.host);
                            st.udp.sent_at = ctx.now;
                            st.udp.attempts = 0;
                            let left = self
                                .torrent
                                .as_ref()
                                .map(|t| t.total_size.saturating_sub(self.verified_bytes))
                                .unwrap_or(1);
                            let p = AnnounceParams {
                                tracker_hash: self.tracker_hash,
                                peer_id: ctx.peer_id,
                                port: ctx.port,
                                uploaded: self.uploaded_bytes,
                                downloaded: self.downloaded_bytes,
                                left,
                                event: st.udp.event,
                                numwant: 200,
                                key: 0x54594254,
                            };
                            let req = tracker::udp::build_announce_request(conn_id, st.udp.tid, &p);
                            if let Some(a) = st.udp.current_addr() {
                                if ctx.host.udp_send(&a, &req).is_err() {
                                    st.udp.phase = UdpPhase::Idle;
                                    st.udp.attempts = 0;
                                    st.fails = st.fails.saturating_add(1);
                                    st.failure = Some(String::from("udp send failed"));
                                    let _ = st.udp.next_addr();
                                    st.back_off(ctx.now);
                                }
                            }
                            self.announce_at = ctx.now + 15_000;
                            break;
                        }
                        Err(_) => {
                            st.udp.phase = UdpPhase::Idle;
                            st.udp.attempts = 0;
                            st.fails = st.fails.saturating_add(1);
                            let _ = st.udp.next_addr();
                            st.back_off(ctx.now);
                            self.announce_at = ctx.now + 15_000;
                            break;
                        }
                    }
                } else if st.udp.phase == UdpPhase::AnnounceSent
                    && action == tracker::udp::ACTION_ANNOUNCE
                {
                    match tracker::udp::parse_announce_response_family(
                        data,
                        st.udp.tid,
                        matches!(addr, NetAddr::V6(..)),
                    ) {
                        Ok(resp) => {
                            st.udp.phase = UdpPhase::Idle;
                            st.udp.attempts = 0;
                            self.apply_tracker_response(idx, resp, self.trackers.len(), ctx);
                            return;
                        }
                        Err(_) => {
                            st.udp.phase = UdpPhase::Idle;
                            st.udp.attempts = 0;
                            st.fails = st.fails.saturating_add(1);
                            st.failure = Some(String::from("bad announce response"));
                            st.back_off(ctx.now);
                            self.announce_at = ctx.now;
                            break;
                        }
                    }
                }
            }
        }
        self.schedule_public_trackers();
    }

    // ---------- peer queue / discovery ----------

    pub(crate) fn enqueue_peer(&mut self, addr: NetAddr, source: DiscoverySource, now: u64) {
        const RETRY_INTERVAL_MS: u64 = 60_000;
        if addr.port() == 0
            || self
                .candidate_history
                .get(&addr)
                .is_some_and(|last| now.saturating_sub(*last) < RETRY_INTERVAL_MS)
        {
            return;
        }
        // anti-leech: never connect to a banned address
        if self.bans.is_banned(&addr, now)
            || (self.is_private() && source != DiscoverySource::Tracker)
        {
            return;
        }
        if self.subnet_count(&addr) >= self.cfg.leech.max_peers_per_subnet {
            return;
        }
        // absolute cap on queued candidates (flood bound)
        if self.connect_queue.len() >= 4 * self.cfg.max_peers.max(1) as usize {
            return;
        }
        // dedupe by addr among connected + queued
        if self.peers.values().any(|p| p.addr == addr) {
            return;
        }
        if self.connect_queue.iter().any(|(a, _)| *a == addr) {
            return;
        }
        self.connect_queue.push((addr, source));
        if !self.candidate_history.contains_key(&addr) {
            if self.candidate_history.len() >= 1024 {
                if let Some(oldest) = self
                    .candidate_history
                    .iter()
                    .min_by_key(|(_, time)| **time)
                    .map(|(a, _)| *a)
                {
                    self.candidate_history.remove(&oldest);
                }
            }
            self.monitor.record_candidate(source, now);
        }
        self.candidate_history.insert(addr, now);
    }

    /// Count of connected + queued peers sharing `addr`'s subnet.
    fn subnet_count(&self, addr: &NetAddr) -> u32 {
        let key = subnet_key(addr);
        let mut n = 0u32;
        for p in self.peers.values() {
            if subnet_key(&p.addr) == key {
                n += 1;
            }
        }
        for (a, _) in &self.connect_queue {
            if subnet_key(a) == key {
                n += 1;
            }
        }
        n
    }

    /// Drain connect queue (engine calls).
    pub fn take_connect_queue(&mut self) -> alloc::vec::Vec<(NetAddr, DiscoverySource)> {
        core::mem::take(&mut self.connect_queue)
    }

    // ---------- PEX ----------

    /// Distinct peers that must report the same external port before it is
    /// trusted for PEX advertisement (anti-spoofing).
    const EXTERNAL_PORT_MIN_WITNESSES: usize = 2;
    /// How long a port observation stays valid (15 minutes).
    const EXTERNAL_PORT_TTL_MS: u64 = 15 * 60 * 1000;

    /// Record a peer's observation of our external port (from the extended
    /// handshake `yourport` or a PEX `p` field).
    fn observe_external_port(&mut self, port: u16, witness: NetAddr, now: u64) {
        if port == 0 {
            return;
        }
        let entry = self.external_ports.entry(port).or_default();
        if !entry.iter().any(|(w, _)| *w == witness) {
            entry.push((witness, now));
        }
        entry.retain(|(_, t)| now.saturating_sub(*t) < Self::EXTERNAL_PORT_TTL_MS);
        while self.external_ports.len() > 64 {
            match self.external_ports.keys().next().copied() {
                Some(k) => {
                    self.external_ports.remove(&k);
                }
                None => break,
            }
        }
    }

    /// The external port confirmed by at least
    /// [`Self::EXTERNAL_PORT_MIN_WITNESSES`] distinct peers.
    fn confirmed_external_port(&self, now: u64) -> Option<u16> {
        for (port, witnesses) in &self.external_ports {
            if witnesses
                .iter()
                .filter(|(_, t)| now.saturating_sub(*t) < Self::EXTERNAL_PORT_TTL_MS)
                .count()
                >= Self::EXTERNAL_PORT_MIN_WITNESSES
            {
                return Some(*port);
            }
        }
        None
    }

    fn broadcast_pex(&mut self) {
        let conns: Vec<ConnId> = self.peers.keys().copied().collect();
        for c in conns {
            self.broadcast_pex_to(c);
        }
    }

    fn broadcast_pex_to(&mut self, conn: ConnId) {
        if self.is_private() {
            return;
        }
        let meta_id = match self.peers.get(&conn).and_then(|p| p.ext_pex) {
            Some(id) => id,
            None => return,
        };
        let now = self.peers.get(&conn).map(|p| p.last_active).unwrap_or(0);
        // gather up to 50 known peers (excluding the recipient)
        let others: Vec<NetAddr> = self
            .peers
            .iter()
            .filter(|(c, p)| **c != conn && p.phase == PeerPhase::Ready)
            .map(|(_, p)| p.addr)
            .chain(self.pex_known.iter().copied())
            .collect::<alloc::collections::BTreeSet<_>>()
            .into_iter()
            .take(50)
            .collect();
        let mut msg = PexMsg::default();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for a in &others {
            if let Some(b) = a.to_compact6() {
                v4.extend_from_slice(&b);
            } else if let Some(b) = a.to_compact18() {
                v6.extend_from_slice(&b);
            }
        }
        msg.added = v4;
        msg.added6 = v6;
        if self.cfg.proxy.is_none() {
            let port = self
                .confirmed_external_port(now)
                .unwrap_or(self.cfg.listen_port);
            msg.p = Some(port as u32);
        }
        let payload = msg.encode();
        if let Some(p) = self.peers.get_mut(&conn) {
            p.send(&Message::Extended {
                id: meta_id,
                payload,
            });
        }
        let _ = now;
    }

    fn on_pex<H: Host>(&mut self, conn: ConnId, msg: PexMsg, ctx: &'_ mut SessionCtx<'_, H>) {
        // A PEX `p` field is the sender's observation of our external port.
        if let Some(p) = msg.p {
            if let Some(w) = self.peers.get(&conn).map(|p| p.addr) {
                self.observe_external_port(p as u16, w, ctx.now);
            }
        }
        let mut added = Vec::new();
        for c in msg.added.as_chunks::<6>().0 {
            if let Some(a) = NetAddr::from_compact6(c) {
                added.push(a);
            }
        }
        for c in msg.added6.as_chunks::<18>().0 {
            if let Some(a) = NetAddr::from_compact18(c) {
                added.push(a);
            }
        }
        for a in added {
            // do not echo back to the sender's own address
            if self.peers.get(&conn).map(|p| p.addr) == Some(a) {
                continue;
            }
            if !self.pex_known.contains(&a) && self.pex_known.len() < Self::MAX_PEX_KNOWN {
                self.pex_known.push(a);
            }
            self.enqueue_peer(a, DiscoverySource::Pex, ctx.now);
        }
        // dropped: remove from pex_known
        for c in msg.dropped.as_chunks::<6>().0 {
            if let Some(a) = NetAddr::from_compact6(c) {
                if let Some(pos) = self.pex_known.iter().position(|x| *x == a) {
                    self.pex_known.remove(pos);
                }
            }
        }
    }

    // ---------- request pipeline ----------

    pub(crate) fn assembly_bytes(&self) -> u64 {
        self.assembling
            .values()
            .map(crate::piece::Assembly::buffered_bytes)
            .sum::<u64>()
            + self
                .pending_verify
                .values()
                .map(|buf| buf.capacity() as u64)
                .sum::<u64>()
    }

    fn fill_pipeline<H: Host>(&mut self, conn: ConnId, ctx: &'_ mut SessionCtx<'_, H>) {
        let opts = PickOptions {
            endgame: false,
            // Streaming torrents (video) download head-first then strictly
            // in file order, so the file is playable while it downloads.
            sequential: self.scheduler.goal() == ContentGoal::Streaming,
        };
        let mut guard = 0u32;
        while guard < 512 {
            guard += 1;
            if !ctx.cache.inflight_available() {
                break;
            }
            let want = {
                let peer = match self.peers.get(&conn) {
                    Some(p) => p,
                    None => return,
                };
                peer.am_interested
                    && !peer.peer_choking
                    && peer.requests_in_flight < peer.max_pipeline()
            };
            if !want {
                break;
            }
            let piece = {
                let peer = match self.peers.get(&conn) {
                    Some(p) => p,
                    None => return,
                };
                // A committed piece is honoured only while it is still
                // wanted: not already verified AND still selected (a runtime
                // priority change to Skip must stop its in-flight blocks,
                // not drain them to the end).
                match peer.current_piece.filter(|&p| {
                    !self.pieces.is_have(p)
                        && self.piece_priorities.get(p as usize).copied().unwrap_or(1) > 0
                        && !self.verifying.contains(&p)
                        && self.webseed.piece != Some(p)
                }) {
                    Some(p) => p,
                    None => match Picker::pick_with_priorities(
                        &self.pieces,
                        self.scheduler.utilities(),
                        &self.availability,
                        &peer.have,
                        peer.have_all,
                        &self.piece_priorities,
                        opts,
                    ) {
                        Some(p) => {
                            if let Some(peer) = self.peers.get_mut(&conn) {
                                peer.current_piece = Some(p);
                            }
                            p
                        }
                        None if self.endgame => {
                            let Some((&(piece, _), _)) =
                                self.requested_by.iter().find(|((piece, _), owners)| {
                                    self.piece_priorities[*piece as usize] > 0
                                        && (peer.have_all || peer.have.get(*piece))
                                        && !owners.contains(&conn)
                                })
                            else {
                                return;
                            };
                            piece
                        }
                        None => return,
                    },
                }
            };
            let (total_blocks, piece_len) = {
                let pi = match self.torrent.as_ref().and_then(|t| t.piece_info(piece).ok()) {
                    Some(pi) => pi,
                    None => {
                        // Piece no longer valid (torrent changed): release it.
                        if let Some(p) = self.peers.get_mut(&conn) {
                            p.current_piece = None;
                        }
                        continue;
                    }
                };
                (block_count_for(pi.len), pi.len)
            };
            // Next missing block of the committed piece.
            let block = Picker::pick_block(&self.pieces, piece, total_blocks, true).or_else(|| {
                if !self.endgame {
                    return None;
                }
                self.requested_by
                    .range((piece, 0)..=(piece, u16::MAX))
                    .find(|(_, owners)| !owners.contains(&conn))
                    .map(|(key, _)| key.1)
            });
            let b = match block {
                Some(b) => b,
                None => {
                    if let Some(p) = self.peers.get_mut(&conn) {
                        p.current_piece = None;
                    }
                    continue;
                }
            };
            let begin = (b as u32) * BLOCK_LEN;
            let len = core::cmp::min(BLOCK_LEN, piece_len - begin);
            let avail = self.download_limit.available(ctx.now);
            if avail < len as u64 {
                break;
            }
            // Shared per-tick global download budget (refilled once per
            // engine tick; every session draws from the same pool).
            if ctx.cache.tick_down_budget() < len as u64 {
                break;
            }
            if !ctx
                .cache
                .reserve_piece(self.info_hash, piece, piece_len, ctx.now)
            {
                // A peer can help finish any reserved piece it has, even if all
                // free slots belong to other peers or tasks.
                let peer = &self.peers[&conn];
                let next = ctx
                    .cache
                    .piece_reservations(self.info_hash)
                    .map(|(p, _)| p)
                    .find(|&p| {
                        self.webseed.piece != Some(p)
                            && !self.verifying.contains(&p)
                            && self.piece_priorities[p as usize] > 0
                            && (peer.have_all || peer.have.get(p))
                            && Picker::pick_block(&self.pieces, p, self.block_count(p), true)
                                .is_some()
                    });
                if let Some(p) = self.peers.get_mut(&conn) {
                    p.current_piece = next;
                }
                if next.is_none() {
                    break;
                }
                continue;
            }
            self.download_limit.consume(len as u64, ctx.now);
            ctx.cache.tick_down_consume(len as u64);
            self.pieces.mark_block_requested(piece, b, total_blocks);
            self.requested_by.entry((piece, b)).or_default().push(conn);
            self.requested_at.entry((piece, b)).or_insert(ctx.now);
            ctx.cache.inflight_inc();
            if let Some(p) = self.peers.get_mut(&conn) {
                p.requests_in_flight += 1;
                p.send(&Message::Request {
                    index: piece,
                    begin,
                    length: len,
                });
            }
        }
    }

    /// Mechanism 2 — per-request timeout, release and reassign, with
    /// punishment for repeat offenders.
    ///
    /// A block request left unanswered for `request_timeout_ms` is released:
    /// the block returns to the pool of pickable blocks, every peer that had
    /// it outstanding is sent a `Cancel` (best effort) and its pipeline slot
    /// is freed, and one global in-flight slot is returned. Each timeout is
    /// counted against the peer; a peer that times out
    /// `max_request_timeouts` times **consecutively** (i.e. without ever
    /// delivering a block in between) is disconnected and blacklisted —
    /// the released block is then re-issued to a healthy peer on the very
    /// next pipeline fill.
    fn sweep_request_timeouts<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        let now = ctx.now;
        let max_timeouts = self.cfg.max_request_timeouts.max(1);
        if self.requested_at.is_empty() {
            return;
        }
        // Per-request timeout is pipeline-aware (Issue 2 resilience): a
        // peer with N outstanding requests legitimately answers the LAST
        // request after every earlier one has been served. Using a flat
        // timeout here burned healthy-but-deep-pipeline seeds as "too slow",
        // the swarm emptied mid-download and only a restart (which clears
        // the in-memory ban list) made it work again.
        let effective_timeout = self
            .cfg
            .request_timeout_ms
            .max(1_000)
            .saturating_add(self.cfg.request_pipeline as u64 * PIPELINE_TIMEOUT_GRACE_MS);
        let stale: Vec<(u32, u16)> = self
            .requested_at
            .iter()
            .filter(|(_, t)| now.saturating_sub(**t) >= effective_timeout)
            .map(|((p, b), _)| (*p, *b))
            .collect();
        if stale.is_empty() {
            return;
        }
        let mut to_ban: Vec<ConnId> = Vec::new();
        for (piece, block) in stale {
            let Some(reqs) = self.requested_by.get(&(piece, block)) else {
                continue;
            };
            let begin = (block as u32) * BLOCK_LEN;
            let len = self
                .torrent
                .as_ref()
                .and_then(|t| t.piece_info(piece).ok())
                .map(|pi| core::cmp::min(BLOCK_LEN, pi.len - begin))
                .unwrap_or(BLOCK_LEN);
            let conns: Vec<ConnId> = reqs.clone();
            for &c in &conns {
                if let Some(p) = self.peers.get_mut(&c) {
                    p.send(&Message::Cancel {
                        index: piece,
                        begin,
                        length: len,
                    });
                    p.requests_in_flight = p.requests_in_flight.saturating_sub(1);
                    // `requests_timed_out` is reset to 0 whenever the peer
                    // delivers ANY block, so this counter is strictly
                    // "consecutive timeouts with zero delivery in between".
                    p.requests_timed_out = p.requests_timed_out.saturating_add(1);
                    if p.requests_timed_out >= max_timeouts {
                        to_ban.push(c);
                    }
                }
                ctx.cache.inflight_dec();
            }
            self.requested_by.remove(&(piece, block));
            self.requested_at.remove(&(piece, block));
            self.pieces
                .clear_block_requested(piece, block, self.block_count(piece));
        }
        // Disconnect + blacklist repeat offenders (dedup by conn id).
        to_ban.sort_unstable();
        to_ban.dedup();
        for c in to_ban {
            let (addr, peer_id) = match self.peers.get(&c) {
                Some(p) => (p.addr, p.peer_id),
                None => continue,
            };
            // Remember the offense across disconnects/sessions.
            self.reputation.note_violation(addr, peer_id.as_ref(), now);
            self.ban_peer(c, addr, BanReason::Timeout, ctx);
        }
    }

    /// Resilience: a download that just lost its last ready peer must refill
    /// its swarm quickly instead of sitting out the announce interval
    /// (which can be 30 s+). Bounded to once per
    /// [`SWARM_EMPTY_REANNOUNCE_MS`].
    fn maybe_reannounce_empty_swarm<H: Host>(&mut self, ctx: &'_ mut SessionCtx<'_, H>) {
        if self.status != SessionStatus::Downloading
            && self.status != SessionStatus::FetchingMetadata
        {
            return;
        }
        if self.peers.values().any(|p| p.phase == PeerPhase::Ready) {
            return;
        }
        let now = ctx.now;
        if now.saturating_sub(self.last_swarm_empty_at) < SWARM_EMPTY_REANNOUNCE_MS {
            return;
        }
        self.last_swarm_empty_at = now;
        self.announce_at = now;
        self.announce_to_tracker(ctx, TrackerEvent::None);
        self.start_dht_lookup(ctx);
    }

    /// A block (piece message) arrived.
    ///
    /// Validation is deliberately **lenient**: the block must lie fully
    /// inside the piece and be no larger than [`BLOCK_LEN`] — we do NOT
    /// require the canonical 16 KiB sizing or 16 KiB alignment. Some
    /// real-world clients send the exact tail remainder or odd-sized blocks;
    /// strict checks turned those into protocol violations, dropped healthy
    /// seeds mid-download, and (with block-level accounting) could leave a
    /// piece permanently unverifiable. **Byte-exact assembly** (see
    /// [`crate::piece::PieceBytes`]) makes any valid window safe:
    ///   * only previously-missing bytes are written (a hostile peer cannot
    ///     rewrite bytes another supplier already delivered);
    ///   * a piece is "data-complete" only when EVERY byte is present, so a
    ///     zero-filled hole can never reach the hasher (this is what made
    ///     large-piece — e.g. 16 MiB — torrents fail their integrity check
    ///     forever);
    ///   * a standard block slot is marked received only once fully covered,
    ///     so a partial block is transparently re-requested until it is.
    fn on_piece<H: Host>(
        &mut self,
        conn: ConnId,
        index: u32,
        begin: u32,
        data: Vec<u8>,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        let t = match &self.torrent {
            Some(t) => t,
            None => return Err(Error::Protocol),
        };
        let pi = t.piece_info(index)?;
        let total_blocks = block_count_for(pi.len);
        let blen = data.len();
        if blen == 0
            || blen > BLOCK_LEN as usize
            || u64::from(begin) + blen as u64 > u64::from(pi.len)
        {
            return Err(Error::Protocol);
        }
        // Standard block slots overlapped by `[begin, begin+blen)` (at most
        // two, since a block is ≤ BLOCK_LEN).
        let first_block = begin / BLOCK_LEN;
        let last_block = (begin + blen as u32 - 1) / BLOCK_LEN;
        if last_block as u16 >= total_blocks {
            return Err(Error::Protocol);
        }
        if self.pieces.is_have(index)
            || self.piece_priorities[index as usize] == 0
            || !(first_block..=last_block).all(|b| {
                self.requested_by
                    .get(&(index, b as u16))
                    .is_some_and(|peers| peers.contains(&conn))
            })
        {
            self.discarded_bytes = self.discarded_bytes.saturating_add(blen as u64);
            return Ok(());
        }
        // Resolve every outstanding request for the overlapped standard
        // blocks: the delivering peer's request lands, the others (endgame
        // duplicates) are cancelled. Each resolved request releases one
        // global in-flight slot (mechanism 3).
        for b in first_block..=last_block {
            let b = b as u16;
            if let Some(reqs) = self.requested_by.remove(&(index, b)) {
                let request_start = u32::from(b) * BLOCK_LEN;
                for c in reqs {
                    if let Some(p) = self.peers.get_mut(&c) {
                        p.requests_in_flight = p.requests_in_flight.saturating_sub(1);
                        if c != conn {
                            p.send(&Message::Cancel {
                                index,
                                begin: request_start,
                                length: BLOCK_LEN.min(pi.len - request_start),
                            });
                        }
                    }
                    ctx.cache.inflight_dec();
                }
            }
            self.requested_at.remove(&(index, b));
            self.pieces.clear_block_requested(index, b, total_blocks);
        }
        if let Some(p) = self.peers.get_mut(&conn) {
            p.last_real_at = ctx.now;
            // The peer actually delivered: its consecutive-timeout ledger
            // resets (mechanism 2).
            p.requests_timed_out = 0;
        }
        let assembly = self.assembling.entry(index).or_default();
        let newly = assembly.insert(pi.len, begin, data)?;
        self.downloaded_bytes += blen as u64;
        if newly == 0 {
            // Fully duplicate / out-of-window: the bytes are discarded.
            self.discarded_bytes = self.discarded_bytes.saturating_add(blen as u64);
            return Ok(());
        }
        ctx.cache.touch_piece(self.info_hash, index, ctx.now);
        *self
            .piece_suppliers
            .entry(index)
            .or_default()
            .entry(conn)
            .or_default() += newly as u32;
        if let Some(peer) = self.peers.get_mut(&conn) {
            peer.last_data_in = ctx.now;
            peer.snubbed = false;
        }
        // A standard block slot is "received" only once fully covered.
        for b in first_block..=last_block {
            let b_begin = b * BLOCK_LEN;
            let b_len = core::cmp::min(BLOCK_LEN, pi.len - b_begin);
            if assembly.received.covers(b_begin, b_begin + b_len) {
                self.pieces
                    .mark_block_received(index, b as u16, total_blocks);
            }
        }
        // Byte-exact completion: every byte present (not merely every
        // standard block slot "marked").
        self.queue_complete_piece(index, pi.len);
        Ok(())
    }

    fn queue_complete_piece(&mut self, piece: u32, len: u32) {
        if self
            .assembling
            .get(&piece)
            .is_some_and(|a| a.received.total() == u64::from(len))
        {
            let buf = self.assembling.remove(&piece).unwrap();
            self.pieces.set_in_flight(piece, true);
            self.verifying.insert(piece);
            self.pending_verify.insert(piece, buf.into_bytes());
        }
    }

    /// Drain pieces that finished assembling and await verification
    /// (engine calls once per tick).
    pub fn take_pending_verify(&mut self) -> BTreeMap<u32, Vec<u8>> {
        core::mem::take(&mut self.pending_verify)
    }

    /// Build a verification job for an assembled piece (reads the torrent).
    /// Returns the bytes back when the job cannot be built, so the caller
    /// can fall back to inline verification.
    pub fn build_verify_job(&self, piece: u32, data: Vec<u8>) -> (Option<VerifyJob>, Vec<u8>) {
        let t = match self.torrent.as_ref() {
            Some(t) => t,
            None => return (None, data),
        };
        let pi = match t.piece_info(piece) {
            Ok(pi) => pi,
            Err(_) => return (None, data),
        };
        let expect = match t.piece_hash(piece) {
            Some(h) => h.to_vec(),
            None => return (None, data),
        };
        let job = VerifyJob {
            torrent: self.info_hash,
            piece,
            len: pi.len,
            kind: t.hash_kind_for_file(pi.file as usize),
            expect,
            data,
        };
        (Some(job), Vec::new())
    }

    /// Verify a piece inline (single-threaded fallback; shares the same
    /// pure checker as the worker pool).
    pub fn verify_inline(&self, piece: u32, data: Vec<u8>) -> (bool, Vec<u8>) {
        let t = match &self.torrent {
            Some(t) => t,
            None => return (false, data),
        };
        let ok = t.verify_piece(piece, &data).is_ok();
        (ok, data)
    }

    pub(crate) fn on_worker_verified<H: Host>(
        &mut self,
        generation: u64,
        result: crate::verify::VerifyResult,
        ctx: &mut SessionCtx<'_, H>,
    ) -> Result<()> {
        if self.verify_generation != generation {
            return Ok(());
        }
        self.on_verified(result.piece, result.ok, result.data, ctx)
    }

    /// Apply a verification outcome (from the pool or inline).
    pub fn on_verified<H: Host>(
        &mut self,
        piece: u32,
        ok: bool,
        data: Vec<u8>,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        if !self.verifying.remove(&piece) {
            return Ok(());
        }
        ctx.cache.release_piece(self.info_hash, piece);
        if !self.is_active()
            || self.pieces.is_have(piece)
            || self
                .piece_priorities
                .get(piece as usize)
                .copied()
                .unwrap_or(0)
                == 0
        {
            self.pieces.reset_piece(piece);
            self.assembling.remove(&piece);
            self.piece_suppliers.remove(&piece);
            return Ok(());
        }
        if ok {
            if let Err(error) = self.complete_piece_verified(piece, data, ctx) {
                self.pieces.reset_piece(piece);
                self.assembling.remove(&piece);
                self.piece_suppliers.remove(&piece);
                self.status = SessionStatus::Failed;
                self.cancel_transfers(ctx);
                ctx.events.push(EngineEvent::Error {
                    code: 2,
                    detail: "piece_write_failed",
                });
                return Err(error);
            }
            Ok(())
        } else {
            self.complete_piece_failed(piece, data.len() as u32, ctx);
            Ok(())
        }
    }

    /// Success path for a verified piece: write, mark have, announce.
    fn complete_piece_verified<H: Host>(
        &mut self,
        index: u32,
        buf: Vec<u8>,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        // write to disk cache (piece may span files)
        let t = self.torrent.as_ref().ok_or(Error::NotFound)?;
        let abs = t.piece_abs_offset(index)?;
        let len = buf.len() as u64;
        let sample = crate::crypto::Sha256::digest(&buf[..buf.len().min(4096)]);
        self.write_abs(ctx, abs, buf)?;
        self.pieces.mark_piece_have(index);
        self.selected_have += 1;
        self.verified_bytes += len;
        self.monitor.record_verified(ctx.now);
        if let Some(suppliers) = self.piece_suppliers.remove(&index) {
            for (conn, bytes) in suppliers {
                if let Some(peer) = self.peers.get_mut(&conn) {
                    peer.on_data_in(bytes as usize, ctx.now);
                }
            }
        }
        self.assembling.remove(&index);
        for p in self.peers.values_mut() {
            if p.phase == PeerPhase::Ready {
                p.send(&Message::Have(index));
            }
        }
        self.receipt_book.record_range(abs, abs + len);
        self.receipt_book.record_sample(abs, sample);
        ctx.events.push(EngineEvent::PieceVerified {
            info_hash: self.info_hash,
            piece: index,
        });
        if self.selected_have == self.selected_piece_count {
            self.refresh_completion();
            self.announce_at = ctx.now;
            if self.is_active() && self.pieces.have_count() == self.pieces.piece_count() {
                self.announce_to_tracker(ctx, TrackerEvent::Completed);
            }
            ctx.events.push(EngineEvent::TorrentComplete {
                info_hash: self.info_hash,
            });
        }
        Ok(())
    }

    /// Failure path for a piece: reset, attribute blame, penalize/ban.
    fn complete_piece_failed<H: Host>(
        &mut self,
        index: u32,
        total_bytes: u32,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        self.pieces.reset_piece(index);
        self.assembling.remove(&index);
        self.monitor.record_hash_failure(index);
        self.scheduler.mark_suspicious(index);
        self.punish_corrupt_suppliers(index, total_bytes, ctx);
        ctx.events.push(EngineEvent::HashFailure {
            info_hash: self.info_hash,
            piece: index,
        });
    }

    /// Attribute a failed piece to its suppliers, penalize them, and ban
    /// peers that cross the corruption threshold.
    fn punish_corrupt_suppliers<H: Host>(
        &mut self,
        piece: u32,
        total_bytes: u32,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) {
        let sups = match self.piece_suppliers.remove(&piece) {
            Some(s) => s,
            None => return,
        };
        let penalties = leech::attribute_corruption(&sups, total_bytes);
        let threshold = self.cfg.leech.corrupt_ban_threshold;
        let mut to_ban: Vec<(ConnId, NetAddr)> = Vec::new();
        for (c, pen) in penalties {
            if let Some(p) = self.peers.get_mut(&c) {
                p.rep.corrupt_blocks = p.rep.corrupt_blocks.saturating_add(pen);
                let pid = p.peer_id;
                self.reputation
                    .note_corrupt(p.addr, pid.as_ref(), pen, ctx.now);
                if p.rep.corrupt_blocks >= threshold {
                    to_ban.push((c, p.addr));
                }
            }
        }
        for (c, addr) in to_ban {
            self.ban_peer(c, addr, BanReason::Corrupt, ctx);
        }
    }

    /// Serving: a peer requests a block from us.
    fn on_request<H: Host>(
        &mut self,
        conn: ConnId,
        index: u32,
        begin: u32,
        length: u32,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        let t = match &self.torrent {
            Some(t) => t,
            None => return Ok(()),
        };
        let piece = t.piece_info(index);
        let valid = piece.as_ref().is_ok_and(|pi| {
            // v2 peers can include the alignment padding at the end of a file
            // in their last block request. It occupies wire space only.
            let wire_len = if t.kind == crate::metainfo::TorrentKind::V1 {
                pi.len
            } else {
                t.piece_length
            };
            (1..=BLOCK_LEN).contains(&length)
                && begin.is_multiple_of(BLOCK_LEN)
                && begin.checked_add(length).is_some_and(|end| end <= wire_len)
        });
        if !valid {
            let spam = {
                let p = match self.peers.get_mut(&conn) {
                    Some(p) => p,
                    None => return Ok(()),
                };
                p.invalid_requests += 1;
                p.invalid_requests >= self.cfg.leech.invalid_request_threshold
            };
            if spam {
                return Err(Error::Protocol);
            }
            // politely reject (fast extension) and stay connected
            if let Some(p) = self.peers.get_mut(&conn) {
                if p.fast {
                    p.send(&Message::Reject {
                        index,
                        begin,
                        length,
                    });
                }
            }
            return Ok(());
        }
        // anti-leech: any *valid* request shows intent — remember when they
        // last asked (drives the idle-slot detection).
        if let Some(p) = self.peers.get_mut(&conn) {
            p.last_request_at = ctx.now;
            p.last_real_at = ctx.now;
        }
        let (have, am_choking) = {
            let peer = match self.peers.get(&conn) {
                Some(p) => p,
                None => return Ok(()),
            };
            (self.pieces.is_have(index), peer.am_choking)
        };
        if !have || am_choking {
            // we don't have it or we're choking them → reject if fast
            if let Some(p) = self.peers.get_mut(&conn) {
                if p.fast {
                    p.send(&Message::Reject {
                        index,
                        begin,
                        length,
                    });
                }
            }
            return Ok(());
        }
        // anti-leech: bound the per-peer outgoing queue so a fast requester
        // cannot balloon memory or monopolize upload when throttled.
        if let Some(p) = self.peers.get(&conn) {
            if p.out.len() >= Self::MAX_PEER_OUT_BUF {
                if p.fast {
                    if let Some(p) = self.peers.get_mut(&conn) {
                        p.send(&Message::Reject {
                            index,
                            begin,
                            length,
                        });
                    }
                }
                return Ok(());
            }
        }
        // read the block from disk cache (absolute offset)
        let data_len = piece?.len.saturating_sub(begin).min(length) as usize;
        let mut buf = vec![0u8; length as usize];
        if data_len > 0 {
            let abs = t.piece_abs_offset(index)? + u64::from(begin);
            if self.read_abs(ctx, abs, &mut buf[..data_len])? != data_len {
                return Ok(());
            }
        }
        self.uploaded_bytes += data_len as u64;
        if let Some(p) = self.peers.get_mut(&conn) {
            p.served_requests = p.served_requests.saturating_add(1);
            p.on_data_out(length as usize, ctx.now);
            p.send(&Message::Piece {
                index,
                begin,
                data: buf,
            });
        }
        Ok(())
    }

    fn release_rejected_request<H: Host>(
        &mut self,
        conn: ConnId,
        index: u32,
        begin: u32,
        ctx: &'_ mut SessionCtx<'_, H>,
    ) -> Result<()> {
        let block = (begin / BLOCK_LEN) as u16;
        let outstanding = self
            .requested_by
            .get(&(index, block))
            .map(|reqs| reqs.contains(&conn))
            .unwrap_or(false);
        if !outstanding {
            return Ok(());
        }
        if let Some(reqs) = self.requested_by.get_mut(&(index, block)) {
            if let Some(pos) = reqs.iter().position(|c| *c == conn) {
                reqs.remove(pos);
                // One resolved (cancelled) request → one global slot back
                // (mechanism 3).
                ctx.cache.inflight_dec();
            }
            if reqs.is_empty() {
                self.requested_by.remove(&(index, block));
                self.requested_at.remove(&(index, block));
                self.pieces
                    .clear_block_requested(index, block, self.block_count(index));
            }
        }
        if let Some(p) = self.peers.get_mut(&conn) {
            p.requests_in_flight = p.requests_in_flight.saturating_sub(1);
        }
        Ok(())
    }

    // ---------- disk helpers ----------

    /// Rebuild the verified bitfield from existing payload files one block at a time.
    pub(crate) fn recheck<H: Host>(&mut self, ctx: &mut SessionCtx<'_, H>) -> Result<u32> {
        if self.torrent.is_none() {
            return Err(Error::NotFound);
        }
        if !self.verifying.is_empty() {
            return Err(Error::WouldBlock);
        }
        let running = self.is_active();
        if running {
            self.pause(ctx);
        }
        self.sync_files(ctx.host, ctx.cache)?;
        for disk in self.files.drain(..).flatten() {
            ctx.cache.invalidate_clean(disk, 0, u64::MAX);
            ctx.host.disk_close(disk);
        }
        let t = self.torrent.as_ref().ok_or(Error::NotFound)?;
        let mut pieces = PieceTracker::new(t.piece_count(), t.piece_length);
        let mut piece = 0;
        let mut buffer = vec![0u8; (4 * BLOCK_LEN) as usize];
        let mut sha1 = crate::crypto::Sha1::new();
        let mut leaves = Vec::new();
        let mut piece_offset = 0;
        let v1 = t.kind == crate::metainfo::TorrentKind::V1;
        let mut valid = true;
        let mut verified_bytes = 0;
        for (index, file) in t.files.iter().enumerate().filter(|(_, f)| f.length > 0) {
            let disk = match ctx.host.disk_open_read(&self.file_path(file)) {
                Ok(id) => Some(id),
                Err(Error::NotFound) => None,
                Err(err) => return Err(err),
            };
            let kind = t.hash_kind_for_file(index);
            let result = (|| -> Result<()> {
                let mut offset = 0;
                while offset < file.length {
                    let remaining = if v1 {
                        t.total_size - u64::from(piece) * u64::from(t.piece_length)
                    } else {
                        file.length - offset + piece_offset
                    };
                    let length = remaining.min(u64::from(t.piece_length));
                    let n = (file.length - offset)
                        .min(length - piece_offset)
                        .min(buffer.len() as u64) as usize;
                    if let Some(id) = disk {
                        let mut read = 0;
                        while valid && read < n {
                            let len = ctx.host.disk_read(
                                id,
                                offset + read as u64,
                                &mut buffer[read..n],
                            )?;
                            if len > n - read {
                                return Err(Error::Io);
                            }
                            valid = len > 0;
                            read += len;
                        }
                    } else {
                        valid = false;
                    }
                    if valid {
                        if v1 {
                            sha1.update(&buffer[..n]);
                        } else {
                            // v2 pieces and leaves end at the file boundary.
                            leaves.extend(
                                buffer[..n]
                                    .chunks(BLOCK_LEN as usize)
                                    .map(crate::crypto::Sha256::digest),
                            );
                        }
                    }
                    offset += n as u64;
                    piece_offset += n as u64;
                    if piece_offset == length {
                        let expect = t.piece_hash(piece).ok_or(Error::MetaInfo)?;
                        let matches = if v1 {
                            let hash = core::mem::take(&mut sha1);
                            valid && hash.finalize() == expect
                        } else {
                            let hashes = core::mem::take(&mut leaves);
                            valid && crate::verify::matches_merkle(kind, hashes, expect)
                        };
                        if matches {
                            pieces.mark_piece_have(piece);
                            verified_bytes += length;
                        }
                        piece += 1;
                        valid = true;
                        piece_offset = 0;
                    }
                }
                Ok(())
            })();
            if let Some(id) = disk {
                ctx.host.disk_close(id);
            }
            result?;
        }
        self.pieces = pieces;
        self.assembling.clear();
        self.piece_suppliers.clear();
        self.verified_bytes = verified_bytes;
        self.recompute_priorities();
        if running {
            self.start(ctx)?;
        }
        Ok(self.pieces.have_count())
    }

    /// Read `len` payload bytes at absolute offset (walking files).
    fn read_abs<H: Host>(
        &mut self,
        ctx: &'_ mut SessionCtx<'_, H>,
        abs: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let t = match &self.torrent {
            Some(t) => t,
            None => return Err(Error::NotFound),
        };
        let mut got = 0usize;
        let mut pos = abs;
        while got < buf.len() {
            let (file_idx, file_off) = t.locate_offset(pos)?;
            let f = &t.files[file_idx as usize];
            let take = core::cmp::min((buf.len() - got) as u64, f.length - file_off);
            if take == 0 {
                break;
            }
            let target = &mut buf[got..got + take as usize];
            let n = match self.files.get(file_idx as usize).and_then(|o| *o) {
                Some(disk) => ctx.cache.read(ctx.host, disk, file_off, target)?,
                None => {
                    let disk = ctx.host.disk_open_read(&self.file_path(f))?;
                    let result = ctx.host.disk_read(disk, file_off, target);
                    ctx.host.disk_close(disk);
                    result?
                }
            };
            if n > target.len() {
                return Err(Error::Io);
            }
            got += n;
            pos += n as u64;
            if n == 0 {
                break;
            }
        }
        Ok(got)
    }

    /// Write payload bytes at absolute offset (walking files) via the cache.
    fn write_abs<H: Host>(
        &mut self,
        ctx: &'_ mut SessionCtx<'_, H>,
        abs: u64,
        data: Vec<u8>,
    ) -> Result<()> {
        let t = match &self.torrent {
            Some(t) => t,
            None => return Err(Error::NotFound),
        };
        let mut pos = abs;
        let mut off = 0usize;
        while off < data.len() {
            let (file_idx, file_off) = t.locate_offset(pos)?;
            let f = &t.files[file_idx as usize];
            let take = core::cmp::min((data.len() - off) as u64, f.length - file_off);
            if take == 0 {
                return Err(Error::Range);
            }
            let disk = match self.files.get(file_idx as usize).and_then(|o| *o) {
                Some(d) => d,
                // Skipped file: no handle was ever opened. Writes only ever
                // target verified (selected) pieces, so this is defensive.
                None => return Err(Error::NotFound),
            };
            if take == data.len() as u64 {
                ctx.cache
                    .write_page(ctx.host, disk, file_off, alloc::borrow::Cow::Owned(data))?;
                return ctx.cache.flush_disk(ctx.host, disk);
            }
            ctx.cache
                .write(ctx.host, disk, file_off, &data[off..off + take as usize])?;
            ctx.cache.flush_disk(ctx.host, disk)?;
            off += take as usize;
            pos += take;
        }
        Ok(())
    }

    // ---------- availability ----------

    /// Recompute per-piece peer counts from connected peers.
    pub fn recompute_availability(&mut self) {
        let n = self.pieces.piece_count() as usize;
        if n == 0 {
            return;
        }
        self.availability.resize(n, 0);
        self.availability.fill(0);
        for p in self.peers.values() {
            if p.have_all {
                for a in self.availability.iter_mut() {
                    *a += 1;
                }
                continue;
            }
            let mut i = p.have.first_set();
            while let Some(b) = i {
                if (b as usize) < n {
                    self.availability[b as usize] += 1;
                }
                i = p.have.next_set_from(b + 1);
            }
        }
        self.scheduler.update_availability(&self.availability);
    }
}

// ---------- free helpers ----------

/// Map per-file priorities onto per-piece priority multipliers.
///
/// Returns `(piece_priorities, selected_piece_count)`. A piece is *selected*
/// (multiplier > 0) when it overlaps at least one non-skipped file. For v1
/// torrents a piece may straddle file boundaries; downloading it is then
/// still required to satisfy the wanted file, so Skip only ever wins when
/// *every* overlapping file is skipped. The multiplier is the maximum of the
/// overlapping files (High = 4, Normal = 1).
fn compute_piece_priorities(t: &Torrent, file_priorities: &[FilePriority]) -> (Vec<u8>, u32) {
    let mut priorities = Vec::new();
    let selected = fill_piece_priorities(t, file_priorities, &mut priorities);
    (priorities, selected)
}

fn fill_piece_priorities(t: &Torrent, file_priorities: &[FilePriority], prio: &mut Vec<u8>) -> u32 {
    let n = t.piece_count() as usize;
    prio.resize(n, 0);
    if n == 0 {
        return 0;
    }
    prio.fill(0);
    for (fi, range) in t.file_piece_ranges().enumerate() {
        let fp = file_priorities
            .get(fi)
            .copied()
            .unwrap_or(FilePriority::Normal);
        for p in &mut prio[range] {
            *p = (*p).max(fp.multiplier() as u8);
        }
    }
    prio.iter().filter(|p| **p > 0).count() as u32
}

/// 20-byte tracker/DHT hash from an infohash (v2 truncated).
pub fn tracker_hash_of(ih: &InfoHash) -> [u8; 20] {
    let mut h = [0u8; 20];
    let b = ih.as_bytes();
    let n = b.len().min(20);
    h[..n].copy_from_slice(&b[..n]);
    h
}

fn detect_tracker_kind(url: &[u8]) -> TrackerKind {
    if url.starts_with(b"udp://") {
        TrackerKind::Udp
    } else {
        TrackerKind::Http
    }
}

/// Parse a `udp://host:port/announce` endpoint. IPv4 literals are decoded
/// directly; hostnames (the common case for public UDP trackers — e.g.
/// `udp://tracker.opentrackr.org:1337`) are resolved through the host's
/// `resolve_host_all`, which returns **every** DNS record so a tracker with
/// multiple addresses is tried record-by-record instead of pinning to the
/// first.
fn parse_udp_tracker_addr<F>(url: &[u8], resolve: F) -> Result<Vec<NetAddr>>
where
    F: FnOnce(&str, u16) -> Result<Vec<NetAddr>>,
{
    let (host, port) = core::str::from_utf8(url)
        .ok()
        .and_then(tracker::udp_endpoint)
        .ok_or(Error::Tracker)?;
    if let Ok(ip) = host.parse::<core::net::IpAddr>() {
        return Ok(vec![match ip {
            core::net::IpAddr::V4(ip) => NetAddr::V4(ip.octets(), port),
            core::net::IpAddr::V6(ip) => NetAddr::V6(ip.octets(), port),
        }]);
    }
    resolve(host, port)
}

/// Build the per-session tracker list: torrent-declared URLs first, then
/// config extras, then the curated `FALLBACK_TRACKERS` merged into every
/// session (so a torrent with dead/blocked trackers still finds peers);
/// only when nothing at all was declared do we fall back to the full
/// built-in public list (qBittorrent/BitComet compatible).
fn seed_trackers<I: IntoIterator<Item = (u32, Vec<u8>)>>(
    from: I,
    cfg: &SessionConfig,
    private: bool,
) -> Vec<TrackerState> {
    // Proxy mode is outbound-only: UDP trackers would announce from the
    // real IP and leak it, so they are dropped at load time.
    let anonymous = cfg.proxy.is_some();
    let mut out: Vec<TrackerState> = Vec::new();
    // BEP-12: tiers from the torrent first; config extras and community
    // fallbacks share the tier after the highest declared one so the
    // torrent's OWN trackers are always announced before the extras.
    let mut next_tier = 0u32;
    for (tier, url) in from {
        next_tier = core::cmp::max(next_tier, tier.saturating_add(1));
        push_tracker_if_allowed(&mut out, url, tier, anonymous);
    }
    if private {
        out.sort_by_key(|t| t.tier);
        return out;
    }
    for url in &cfg.trackers {
        push_tracker_if_allowed(&mut out, url.as_bytes().to_vec(), next_tier, anonymous);
    }
    // Always give every torrent a few reliable extra announce targets
    // (unless the user explicitly disabled default trackers).
    let use_full_list = out.is_empty() && cfg.use_default_trackers;
    if cfg.use_default_trackers {
        for url in crate::trackerlist::FALLBACK_TRACKERS {
            push_tracker_if_allowed(&mut out, url.as_bytes().to_vec(), next_tier, anonymous);
        }
    }
    if use_full_list {
        for url in crate::trackerlist::DEFAULT_TRACKERS {
            push_tracker_if_allowed(&mut out, url.as_bytes().to_vec(), next_tier, anonymous);
        }
    }
    // Stable tier-major order: primary trackers always come first.
    out.sort_by_key(|t| t.tier);
    out
}

fn push_tracker_if_allowed(out: &mut Vec<TrackerState>, url: Vec<u8>, tier: u32, anonymous: bool) {
    if !(url.starts_with(b"http://")
        || url.starts_with(b"https://")
        || (!anonymous && url.starts_with(b"udp://")))
    {
        return;
    }
    push_tracker(out, url, tier);
}

fn push_tracker(out: &mut Vec<TrackerState>, url: Vec<u8>, tier: u32) {
    if out.iter().any(|t| t.url == url) {
        return;
    }
    let kind = detect_tracker_kind(&url);
    out.push(TrackerState {
        url,
        kind,
        tier,
        interval: 1800,
        next_announce: 0,
        http_pending_until: 0,
        http_job_id: 0,
        failure: None,
        fails: 0,
        udp: UdpTrackerState::default(),
    });
}

fn with_port(a: NetAddr, port: u16) -> NetAddr {
    match a {
        NetAddr::V4(ip, _) => NetAddr::V4(ip, port),
        NetAddr::V6(ip, _) => NetAddr::V6(ip, port),
    }
}

/// Canonical subnet key: the /24 prefix for IPv4, the /64 prefix for IPv6.
/// Used to bound how many peers from one address range we admit.
fn subnet_key(addr: &NetAddr) -> [u8; 8] {
    match *addr {
        NetAddr::V4(ip, _) => {
            let mut k = [0u8; 8];
            k[..3].copy_from_slice(&ip[..3]);
            k
        }
        NetAddr::V6(ip, _) => {
            let mut k = [0u8; 8];
            k.copy_from_slice(&ip[..8]);
            k
        }
    }
}

/// Cheap deterministic random u32 from the clock (for tids only).
fn tracker_transaction_id(host: &mut impl Host) -> u32 {
    let mut bytes = [0; 4];
    host.fill_random(&mut bytes);
    u32::from_be_bytes(bytes)
}

// Small helper extension for Peer out buffer.
trait SendRaw {
    fn send_raw(&mut self, data: &[u8]);
}

impl SendRaw for Peer {
    fn send_raw(&mut self, data: &[u8]) {
        self.out.extend_from_slice(data);
    }
}

// (re-export) compact peer helpers used by PEX.
/// Encode IPv4 peers as compact 6-byte entries (BEP-23).
pub fn pex_compact4(list: &[NetAddr]) -> Vec<u8> {
    crate::wire::compact_peers4(list)
}

// (re-export) compact peer helpers used by PEX.
/// Encode IPv6 peers as compact 18-byte entries (BEP-23).
pub fn pex_compact6(list: &[NetAddr]) -> Vec<u8> {
    crate::wire::compact_peers6(list)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metainfo::{FileEntry, Torrent, TorrentKind};
    use crate::platform::DiskId;
    use alloc::string::ToString;

    /// A 2-file v1 torrent: piece 0 lives in file 0, pieces 1–2 in file 1.
    fn test_torrent() -> Torrent {
        let pl = 256 * 1024u32;
        Torrent {
            name: String::from("ws"),
            piece_length: pl,
            total_size: pl as u64 * 2 + 100,
            files: vec![
                FileEntry {
                    path: vec![b"dir".to_vec(), b"a.bin".to_vec()],
                    length: pl as u64,
                    root: None,
                },
                FileEntry {
                    path: vec![b"b.bin".to_vec()],
                    length: pl as u64 + 100,
                    root: None,
                },
            ],
            kind: TorrentKind::V1,
            info_hash: InfoHash::v1([1u8; 20]),
            v1_hashes: Some(vec![[0u8; 20]; 3]),
            v2_hashes: None,
            announce: None,
            announce_list: Vec::new(),
            web_seeds: vec![b"http://seed.example/base/".to_vec()],
            private: false,
            piece_layers: Vec::new(),
            info_raw: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: None,
        }
    }

    fn session() -> TorrentSession {
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            ..Default::default()
        };
        TorrentSession::from_torrent(test_torrent(), cfg, 0).expect("session")
    }

    /// A host that records every UDP datagram it sends and resolves one
    /// fake tracker hostname — enough to exercise the UDP tracker path.
    struct UdpTrackerHost {
        sent: Vec<NetAddr>,
    }

    impl crate::platform::Host for UdpTrackerHost {
        fn now_ms(&self) -> u64 {
            1_000_000
        }
        fn fill_random(&mut self, _b: &mut [u8]) {}
        fn log(&mut self, _l: crate::platform::LogLevel, _m: &str) {}
        fn http_get(&mut self, _u: &str, _t: u64, _o: &mut Vec<u8>) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn resolve_host(&self, host: &str, port: u16) -> Option<NetAddr> {
            if host == "tracker.example.com" {
                Some(NetAddr::V4([192, 0, 2, 10], port))
            } else {
                None
            }
        }
        fn tcp_connect(&mut self, _a: &NetAddr) -> crate::error::Result<ConnId> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_connect_done(&mut self, _id: ConnId) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_send(&mut self, _id: ConnId, _d: &[u8]) -> crate::error::Result<usize> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_recv(&mut self, _id: ConnId, _b: &mut [u8]) -> crate::error::Result<usize> {
            Err(crate::error::Error::WouldBlock)
        }
        fn tcp_close(&mut self, _id: ConnId) {}
        fn udp_open(&mut self, _p: u16) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_send(&mut self, addr: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            self.sent.push(*addr);
            Ok(())
        }
        fn udp_recv(&mut self, _b: &mut [u8]) -> crate::error::Result<(NetAddr, usize)> {
            Err(crate::error::Error::WouldBlock)
        }
        fn disk_open(&mut self, _p: &str) -> crate::error::Result<DiskId> {
            Ok(1)
        }
        fn disk_read(
            &mut self,
            _id: DiskId,
            _o: u64,
            _b: &mut [u8],
        ) -> crate::error::Result<usize> {
            Ok(0)
        }
        fn disk_write(&mut self, _id: DiskId, _o: u64, _d: &[u8]) -> crate::error::Result<()> {
            Ok(())
        }
        fn disk_prealloc(&mut self, _id: DiskId, _s: u64) -> crate::error::Result<()> {
            Ok(())
        }
        fn disk_flush(&mut self, _id: DiskId) -> crate::error::Result<()> {
            Ok(())
        }
        fn disk_close(&mut self, _id: DiskId) {}
    }

    /// A host whose sockets are inert (no data ever arrives) — enough to
    /// construct a `SessionCtx` for pure in-memory session tests.
    struct NoopHost;

    impl crate::platform::Host for NoopHost {
        fn now_ms(&self) -> u64 {
            1_000_000
        }
        fn fill_random(&mut self, _b: &mut [u8]) {}
        fn log(&mut self, _l: crate::platform::LogLevel, _m: &str) {}
        fn http_get(&mut self, _u: &str, _t: u64, _o: &mut Vec<u8>) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_connect(&mut self, _a: &NetAddr) -> crate::error::Result<ConnId> {
            Ok(1)
        }
        fn tcp_connect_done(&mut self, _id: ConnId) -> crate::error::Result<()> {
            Ok(())
        }
        fn tcp_send(&mut self, _id: ConnId, d: &[u8]) -> crate::error::Result<usize> {
            Ok(d.len())
        }
        fn tcp_recv(&mut self, _id: ConnId, _b: &mut [u8]) -> crate::error::Result<usize> {
            Err(crate::error::Error::WouldBlock)
        }
        fn tcp_close(&mut self, _id: ConnId) {}
        fn udp_open(&mut self, _p: u16) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn udp_send(&mut self, _a: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn udp_recv(&mut self, _b: &mut [u8]) -> crate::error::Result<(NetAddr, usize)> {
            Err(crate::error::Error::WouldBlock)
        }
        fn disk_open(&mut self, _p: &str) -> crate::error::Result<DiskId> {
            Ok(1)
        }
        fn disk_read(
            &mut self,
            _id: DiskId,
            _o: u64,
            _b: &mut [u8],
        ) -> crate::error::Result<usize> {
            Ok(0)
        }
        fn disk_write(&mut self, _id: DiskId, _o: u64, _d: &[u8]) -> crate::error::Result<()> {
            Ok(())
        }
        fn disk_prealloc(&mut self, _id: DiskId, _s: u64) -> crate::error::Result<()> {
            Ok(())
        }
        fn disk_flush(&mut self, _id: DiskId) -> crate::error::Result<()> {
            Ok(())
        }
        fn disk_close(&mut self, _id: DiskId) {}
    }

    /// Craft the wire bytes of a remote peer that sends its handshake and
    /// its first messages (bitfield + unchoke) inside ONE TCP segment — the
    /// common case, since TCP coalesces a seed's first burst.
    fn remote_handshake_plus_first_messages(info_hash: [u8; 20], have_all: bool) -> Vec<u8> {
        let mut reserved = [0u8; 8];
        reserved[5] = 0x10; // extension (BEP-10)
        reserved[7] = 0x04 | 0x08; // fast + metadata (BEP-6/BEP-9)
        let mut b = Vec::new();
        b.push(19);
        b.extend_from_slice(b"BitTorrent protocol");
        b.extend_from_slice(&reserved);
        b.extend_from_slice(&info_hash);
        b.extend_from_slice(&[9u8; 20]); // peer id
                                         // first messages in the same segment
        b.extend_from_slice(&Message::Unchoke.encode());
        if have_all {
            b.extend_from_slice(&Message::HaveAll.encode());
        } else {
            b.extend_from_slice(&Message::Bitfield(vec![0b111]).encode());
        }
        b
    }

    #[test]
    fn queued_dials_preserve_new_and_productive_peers_under_pressure() {
        let mut s = session();
        s.status = SessionStatus::Downloading;
        let mut ctx = SessionCtx {
            host: &mut NoopHost,
            cache: &mut crate::disk_cache::DiskCache::new(1024 * 1024),
            peer_id: [7; 20],
            port: 6881,
            now: 100_000,
            dht: None,
            events: &mut Vec::new(),
        };
        for conn in 1..=3 {
            let addr = NetAddr::v4(192, 0, 2, conn as u8, 6881);
            s.attach_peer(conn, addr, true, DiscoverySource::Tracker, &mut ctx);
            let p = s.peers.get_mut(&conn).unwrap();
            p.phase = PeerPhase::Ready;
            if conn != 1 {
                p.connected_at = 1;
            }
            if conn == 2 {
                p.down_rate = 30_000;
            }
        }
        s.evict_worst(&mut ctx);
        assert!(!s.peers.contains_key(&3));
        s.evict_worst(&mut ctx);
        assert_eq!(s.peers.len(), 2);
        s.peers.get_mut(&2).unwrap().rep.corrupt_blocks = 1;
        s.evict_worst(&mut ctx);
        assert!(s.peers.contains_key(&1) && !s.peers.contains_key(&2));
    }

    #[test]
    fn bep5_port_exchange_probes_one_endpoint_only_for_public_dht_peers() {
        for (private, remote_supports_dht) in [(false, true), (true, true), (false, false)] {
            let mut s = session();
            s.torrent.as_mut().unwrap().private = private;
            let mut rng = crate::crypto::rng::Rng::from_seed([42; 32]);
            let mut dht = Dht::new(crate::dht::NodeId([3; 20]), 6888, &mut rng);
            let mut ctx = SessionCtx {
                host: &mut NoopHost,
                cache: &mut crate::disk_cache::DiskCache::new(1024 * 1024),
                peer_id: [7; 20],
                port: 6881,
                now: 1000,
                dht: Some(&mut dht),
                events: &mut Vec::new(),
            };
            let remote = NetAddr::v4(192, 0, 2, 55, 50000);
            s.attach_peer(1, remote, true, DiscoverySource::Tracker, &mut ctx);
            let mut reserved = [0; 8];
            if remote_supports_dht {
                reserved[wire_reserved::DHT.0] |= wire_reserved::DHT.1;
            }
            let mut packet = Handshake {
                reserved,
                info_hash: s.tracker_hash,
                peer_id: [9; 20],
            }
            .encode();
            for port in [0, 5777, 5777, 5888] {
                packet.extend(Message::Port(port).encode());
            }
            s.on_data(1, &packet, &mut ctx);
            let mut frames = crate::wire::MessageStream::new();
            frames.feed(&s.peers[&1].out[crate::wire::HANDSHAKE_LEN..]);
            let mut advertised = Vec::new();
            while let Some(frame) = frames.poll().unwrap() {
                if let Message::Port(port) = frame {
                    advertised.push(port);
                }
            }
            let sent = dht.outgoing();
            if !private && remote_supports_dht {
                assert_eq!(advertised, [6888]);
                assert_eq!(sent.len(), 1);
                assert_eq!(sent[0].0, with_port(remote, 5777));
                assert!(matches!(
                    crate::dht::decode(&sent[0].1).unwrap().body,
                    crate::dht::KrpcBody::Query { q: "ping", .. }
                ));
                assert_eq!(dht.table().size(), 0);
            } else {
                assert!(advertised.is_empty() && sent.is_empty());
            }
        }
    }

    #[test]
    fn handshake_and_first_messages_in_one_segment_keep_peer() {
        let mut s = session();
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        s.attach_peer(
            1,
            NetAddr::V4([93, 184, 216, 34], 6881),
            true,
            DiscoverySource::Tracker,
            &mut ctx,
        );
        assert!(s.peers.contains_key(&1));
        // one segment: handshake + unchoke + have_all
        let seg = remote_handshake_plus_first_messages([1u8; 20], true);
        s.on_data(1, &seg, &mut ctx);
        let p = s.peers.get(&1).expect("peer was dropped after handshake");
        assert_eq!(p.phase, PeerPhase::Ready);
        assert!(!p.peer_choking, "unchoke was not processed");
        assert!(p.have_all, "have_all was not processed");
        assert!(p.is_seed);
    }

    #[test]
    fn interested_is_sent_to_a_choking_seed_with_missing_pieces() {
        let mut s = session();
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        s.attach_peer(
            1,
            NetAddr::V4([93, 184, 216, 34], 6881),
            true,
            DiscoverySource::Tracker,
            &mut ctx,
        );
        let mut seg = remote_handshake_plus_first_messages([1u8; 20], true);
        seg.drain(crate::wire::HANDSHAKE_LEN..crate::wire::HANDSHAKE_LEN + 5);
        s.on_data(1, &seg, &mut ctx);
        let p = s.peers.get(&1).expect("peer was dropped after handshake");
        assert!(p.am_interested, "no Interested sent to a choking seed");
        assert!(p.peer_choking);
        assert!(p
            .out
            .windows(Message::Interested.encode().len())
            .any(|w| w == Message::Interested.encode().as_slice()));
    }

    /// Selective download: of 3 files the user keeps only the middle one.
    /// The engine must (a) derive per-piece priorities that exclude every
    /// piece of the skipped files, (b) never offer a skipped piece to the
    /// picker — even from a have_all seed — and (c) never send a block
    /// request for a skipped piece through the real pipeline.
    #[test]
    fn selective_download_picks_only_the_selected_file() {
        use crate::picker::{PickOptions, Picker};
        // 3 files × 4 pieces (64 KiB each) → 12 pieces, contiguous v1 layout:
        // file 0 = pieces 0..4, file 1 = pieces 4..8, file 2 = pieces 8..12.
        let pl = 64 * 1024u32;
        let mut hashes = Vec::new();
        for _ in 0..12 {
            hashes.push([0xAAu8; 20]);
        }
        let t = Torrent {
            name: String::from("sel"),
            piece_length: pl,
            total_size: pl as u64 * 12,
            files: vec![
                FileEntry {
                    path: vec![b"a.bin".to_vec()],
                    length: pl as u64 * 4,
                    root: None,
                },
                FileEntry {
                    path: vec![b"b.bin".to_vec()],
                    length: pl as u64 * 4,
                    root: None,
                },
                FileEntry {
                    path: vec![b"c.bin".to_vec()],
                    length: pl as u64 * 4,
                    root: None,
                },
            ],
            kind: TorrentKind::V1,
            info_hash: InfoHash::v1([9u8; 20]),
            v1_hashes: Some(hashes),
            v2_hashes: None,
            announce: None,
            announce_list: Vec::new(),
            web_seeds: Vec::new(),
            private: false,
            piece_layers: Vec::new(),
            info_raw: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: None,
        };
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            file_priorities: vec![FilePriority::Skip, FilePriority::Normal, FilePriority::Skip],
            ..Default::default()
        };
        let mut s = TorrentSession::from_torrent(t, cfg, 1_000_000).expect("session");
        // Only file b (4 pieces) is selected.
        assert_eq!(s.selected_piece_count(), 4);
        for p in 0..12 {
            let prio = s.piece_priorities.get(p as usize).copied().unwrap_or(1);
            let expected = if (4..8).contains(&p) { 1 } else { 0 };
            assert_eq!(prio, expected, "piece {p} priority");
        }
        // (b) The picker must never offer a skipped piece, even from a
        // have_all seed whose bitfield covers everything.
        let mut peer = Bitfield::new(12);
        peer.set_all();
        let util = vec![0i64; 12];
        let avail = vec![1u32; 12];
        let opts = PickOptions::default();
        let mut picked = alloc::collections::BTreeSet::new();
        for _ in 0..12 {
            let p = Picker::pick_with_priorities(
                &s.pieces,
                &util,
                &avail,
                &peer,
                true,
                &s.piece_priorities,
                opts,
            );
            match p {
                Some(p) => {
                    assert!((4..8).contains(&p), "picker returned a skipped piece {p}");
                    picked.insert(p);
                    s.pieces.set_in_flight(p, true);
                }
                None => break,
            }
        }
        assert_eq!(picked.len(), 4, "only the selected pieces are pickable");

        // (c) The real pipeline must never request a skipped piece.
        let mut s2 = TorrentSession::from_torrent(
            {
                // rebuild (s was mutated above)
                let mut hashes = Vec::new();
                for _ in 0..12 {
                    hashes.push([0xAAu8; 20]);
                }
                Torrent {
                    name: String::from("sel"),
                    piece_length: pl,
                    total_size: pl as u64 * 12,
                    files: vec![
                        FileEntry {
                            path: vec![b"a.bin".to_vec()],
                            length: pl as u64 * 4,
                            root: None,
                        },
                        FileEntry {
                            path: vec![b"b.bin".to_vec()],
                            length: pl as u64 * 4,
                            root: None,
                        },
                        FileEntry {
                            path: vec![b"c.bin".to_vec()],
                            length: pl as u64 * 4,
                            root: None,
                        },
                    ],
                    kind: TorrentKind::V1,
                    info_hash: InfoHash::v1([9u8; 20]),
                    v1_hashes: Some(hashes),
                    v2_hashes: None,
                    announce: None,
                    announce_list: Vec::new(),
                    web_seeds: Vec::new(),
                    private: false,
                    piece_layers: Vec::new(),
                    info_raw: Vec::new(),
                    comment: None,
                    created_by: None,
                    creation_date: None,
                }
            },
            SessionConfig {
                save_dir: String::from("/tmp"),
                file_priorities: vec![FilePriority::Skip, FilePriority::Normal, FilePriority::Skip],
                ..Default::default()
            },
            1_000_000,
        )
        .expect("session2");
        s2.status = SessionStatus::Downloading;
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        cache.set_tick_down_budget(u64::MAX);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        // Handshake must carry THIS torrent's tracker hash ([9;20]) or the
        // seed is dropped as "unknown torrent".
        s2.attach_peer(
            1,
            NetAddr::V4([93, 184, 216, 34], 6881),
            true,
            DiscoverySource::Tracker,
            &mut ctx,
        );
        let seg = remote_handshake_plus_first_messages([9u8; 20], true);
        s2.on_data(1, &seg, &mut ctx);
        assert!(s2.peers.contains_key(&1), "seed dropped during handshake");
        s2.peers.get_mut(&1).unwrap().am_interested = true;
        s2.fill_pipeline(1, &mut ctx);
        let requested: Vec<u32> = s2.requested_by.keys().map(|(p, _)| *p).collect();
        assert!(!requested.is_empty(), "pipeline must issue requests");
        assert!(
            requested.iter().all(|p| (4..8).contains(p)),
            "pipeline requested skipped pieces: {requested:?}"
        );
    }

    /// A one-piece, one-block v1 torrent whose sole piece is a known byte
    /// pattern (so its SHA-1 can be computed up front and the piece will
    /// verify when the seed sends it back).
    fn single_block_torrent() -> Torrent {
        use crate::crypto::Sha1;
        let pl = BLOCK_LEN; // 16 KiB → exactly one block
        let data: Vec<u8> = vec![0xAB; pl as usize];
        let hash = Sha1::digest(&data);
        Torrent {
            name: String::from("dl.bin"),
            piece_length: pl,
            total_size: pl as u64,
            files: vec![FileEntry {
                path: vec![b"dl.bin".to_vec()],
                length: pl as u64,
                root: None,
            }],
            kind: TorrentKind::V1,
            info_hash: InfoHash::v1([2u8; 20]),
            v1_hashes: Some(vec![hash]),
            v2_hashes: None,
            announce: None,
            announce_list: Vec::new(),
            web_seeds: Vec::new(),
            private: false,
            piece_layers: Vec::new(),
            info_raw: Vec::new(),
            comment: None,
            created_by: None,
            creation_date: None,
        }
    }

    #[test]
    fn full_download_from_have_all_seed() {
        use crate::crypto::Sha1;
        let t = single_block_torrent();
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            download_limit_bps: 0,
            upload_limit_bps: 0,
            ..Default::default()
        };
        let mut s = TorrentSession::from_torrent(t, cfg, 1_000_000).expect("session");
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        // Unlimited shared per-tick download budget for direct (non-engine)
        // test harnesses — the engine refills this each tick in production.
        cache.set_tick_down_budget(u64::MAX);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        s.start(&mut ctx).expect("start");
        s.attach_peer(
            1,
            NetAddr::V4([203, 0, 113, 9], 6881),
            true,
            DiscoverySource::Tracker,
            &mut ctx,
        );
        let seg = remote_handshake_plus_first_messages([2u8; 20], true);
        s.on_data(1, &seg, &mut ctx);
        {
            let p = s.peers.get(&1).expect("seed dropped after handshake");
            assert_eq!(s.peer_choke_view(p, ctx.now).given, 0);
            assert_eq!(p.phase, PeerPhase::Ready);
            assert!(!p.peer_choking, "seed unchoke not processed");
            assert!(p.am_interested, "not interested in a have_all seed");
        }
        s.tick_up_allowance = u64::MAX;
        s.fill_pipeline(1, &mut ctx);
        {
            let p = s.peers.get(&1).unwrap();
            let want = Message::Request {
                index: 0,
                begin: 0,
                length: BLOCK_LEN,
            }
            .encode();
            assert!(
                p.out.windows(want.len()).any(|w| w == want.as_slice()),
                "no block request sent to the have_all seed"
            );
        }
        // The seed answers with the piece block.
        let data = vec![0xABu8; BLOCK_LEN as usize];
        let invalid = Message::Piece {
            index: 0,
            begin: 0,
            data: vec![0; BLOCK_LEN as usize],
        };
        s.on_data(1, &invalid.encode(), &mut ctx);
        let invalid = s.take_pending_verify().remove(&0).unwrap();
        let (ok, invalid) = s.verify_inline(0, invalid);
        assert!(!ok);
        s.on_verified(0, ok, invalid, &mut ctx).unwrap();
        assert_eq!(s.peer_choke_view(&s.peers[&1], ctx.now).given, 0);
        assert!(s.peers[&1].rep.corrupt_blocks > 0);
        s.fill_pipeline(1, &mut ctx);
        let piece_msg = Message::Piece {
            index: 0,
            begin: 0,
            data: data.clone(),
        }
        .encode();
        s.on_data(1, &piece_msg, &mut ctx);
        assert_eq!(s.peers[&1].down_total, 0);
        s.on_data(1, &piece_msg, &mut ctx);
        // The piece is assembled and handed to the verifier.
        assert!(
            s.pending_verify.contains_key(&0),
            "assembled piece was not queued for verification"
        );
        let pending = s.take_pending_verify();
        let buf = pending.get(&0).cloned().expect("piece bytes");
        assert_eq!(Sha1::digest(&buf), Sha1::digest(&data));
        let (ok, buf) = s.verify_inline(0, buf);
        assert!(ok, "piece failed verification");
        s.on_verified(0, ok, buf, &mut ctx).expect("verify apply");
        assert_eq!(
            s.peer_choke_view(&s.peers[&1], ctx.now).given,
            u64::from(BLOCK_LEN)
        );
        assert!(s.pieces.is_have(0), "piece was not marked have");
        assert!(
            s.status == SessionStatus::Seeding,
            "one-piece torrent should complete"
        );
        assert!(s.progress() > 0.999);
    }

    #[test]
    fn udp_tracker_resolves_hostname_and_retransmits_after_timeout() {
        let mut t = test_torrent();
        t.announce_list = vec![vec![b"udp://tracker.example.com:1337/announce".to_vec()]];
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            ..Default::default()
        };
        let mut s = TorrentSession::from_torrent(t, cfg, 1_000_000).expect("session");
        let mut host = UdpTrackerHost { sent: Vec::new() };
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            s.announce_to_tracker(&mut ctx, TrackerEvent::Started);
        }
        assert_eq!(host.sent.len(), 1, "one connect request on first announce");
        assert_eq!(host.sent[0], NetAddr::V4([192, 0, 2, 10], 1337));
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_016_000,
                dht: None,
                events: &mut events,
            };
            s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        }
        assert_eq!(host.sent.len(), 2, "connect request re-sent after timeout");
        assert_eq!(host.sent[1], NetAddr::V4([192, 0, 2, 10], 1337));
    }

    #[test]
    fn private_udp_tracker_replies_require_current_source_and_transaction() {
        let mut t = test_torrent();
        t.private = true;
        t.announce_list = vec![vec![
            b"udp://tracker.example.com:1337/announce".to_vec(),
            b"udp://tracker.example.com:1338/announce".to_vec(),
        ]];
        let mut s = TorrentSession::from_torrent(t, SessionConfig::default(), 0).unwrap();
        let mut host = UdpTrackerHost { sent: Vec::new() };
        let mut cache = DiskCache::new(1024);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [0; 20],
            port: 1,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        s.announce_to_tracker(&mut ctx, TrackerEvent::Started);
        let a = ctx.host.sent[0];
        let b = NetAddr::V4([192, 0, 2, 10], 1338);
        let tid = s.trackers[0].udp.tid;
        let mut reply = vec![0; 16];
        reply[4..8].copy_from_slice(&tid.wrapping_add(1).to_be_bytes());
        s.on_udp_tracker_datagram(a, &reply, &mut ctx);
        reply[4..8].copy_from_slice(&tid.to_be_bytes());
        s.on_udp_tracker_datagram(b, &reply, &mut ctx);
        assert_eq!(ctx.host.sent, [a]);
        s.on_udp_tracker_datagram(a, &reply, &mut ctx);
        assert_eq!(ctx.host.sent, [a, a]);
        let mut response = vec![0; 20];
        response[3] = tracker::udp::ACTION_ERROR as u8;
        response[4..8].copy_from_slice(&s.trackers[0].udp.tid.to_be_bytes());
        s.on_udp_tracker_datagram(a, &response, &mut ctx);
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        assert_eq!(ctx.host.sent, [a, a, b]);
        response[3] = tracker::udp::ACTION_ANNOUNCE as u8;
        response.extend_from_slice(&[127, 0, 0, 1, 0, 10]);
        s.on_udp_tracker_datagram(a, &response, &mut ctx);
        assert!(s.connect_queue.is_empty());
        reply[4..8].copy_from_slice(&s.trackers[1].udp.tid.to_be_bytes());
        s.on_udp_tracker_datagram(b, &reply, &mut ctx);
        response[4..8].copy_from_slice(&s.trackers[1].udp.tid.to_be_bytes());
        s.on_udp_tracker_datagram(b, &response, &mut ctx);
        assert_eq!(
            ctx.events
                .iter()
                .filter(|e| matches!(e, EngineEvent::TrackerAnnounced { peers: 1, .. }))
                .count(),
            1
        );
        assert_eq!(
            s.connect_queue,
            [(NetAddr::V4([127, 0, 0, 1], 10), DiscoverySource::Tracker)]
        );
    }

    #[test]
    fn udp_tracker_dns_returns_all_records() {
        let urls = parse_udp_tracker_addr(b"udp://multi.tracker.example:1337/announce", |_h, p| {
            Ok(vec![
                NetAddr::V4([203, 0, 113, 1], p),
                NetAddr::V4([203, 0, 113, 2], p),
                NetAddr::V4([203, 0, 113, 3], p),
            ])
        })
        .unwrap();
        assert_eq!(
            urls,
            vec![
                NetAddr::V4([203, 0, 113, 1], 1337),
                NetAddr::V4([203, 0, 113, 2], 1337),
                NetAddr::V4([203, 0, 113, 3], 1337),
            ]
        );
    }

    #[test]
    fn external_port_requires_two_distinct_witnesses() {
        let mut t = test_torrent();
        t.announce_list = vec![];
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            listen_port: 6881,
            ..Default::default()
        };
        let mut s = TorrentSession::from_torrent(t, cfg, 1_000_000).expect("session");
        // One witness → not confirmed.
        s.observe_external_port(61234, NetAddr::V4([1, 2, 3, 4], 6881), 1_000_000);
        assert_eq!(s.confirmed_external_port(1_000_000), None);
        // Second distinct witness on the same port → confirmed.
        s.observe_external_port(61234, NetAddr::V4([5, 6, 7, 8], 6881), 1_000_100);
        assert_eq!(s.confirmed_external_port(1_000_200), Some(61234));
        // A single witness on a different port must not steal the result.
        s.observe_external_port(40000, NetAddr::V4([9, 9, 9, 9], 6881), 1_000_300);
        assert_eq!(s.confirmed_external_port(1_000_400), Some(61234));
        // Observations expire after the TTL.
        assert_eq!(s.confirmed_external_port(1_000_000 + 16 * 60 * 1000), None);
    }

    #[test]
    fn web_seed_path_percent_encodes() {
        let f = FileEntry {
            path: vec![b"a b".to_vec(), b"c%2Fd.txt".to_vec()],
            length: 1,
            root: None,
        };
        assert_eq!(web_seed_path(&f), "a%20b/c%252Fd.txt");
    }

    #[test]
    fn webseed_picks_first_fetchable_piece() {
        let s = session();
        let t = test_torrent();
        // piece 0 is whole within file 0; priorities all Normal.
        assert_eq!(s.pick_webseed_piece(&t), Some((0, 256 * 1024)));
        // nothing left once everything is have
        let mut s = s;
        for p in 0..3 {
            s.pieces.mark_piece_have(p);
        }
        assert_eq!(s.pick_webseed_piece(&t), None);
    }

    #[test]
    fn webseed_block_resolves_url_and_file_relative_range() {
        let s = session();
        let t = test_torrent();
        let (url, start, end, len) = s.webseed_block(&t, 0, 0, 0).unwrap();
        assert_eq!(url, "http://seed.example/base/dir/a.bin");
        assert_eq!(start, 0);
        assert_eq!(end, (BLOCK_LEN - 1) as u64);
        assert_eq!(len, BLOCK_LEN as u64);
        let (url, start, end, len) = s.webseed_block(&t, 2, 0, 0).unwrap();
        assert_eq!(url, "http://seed.example/base/b.bin");
        assert_eq!(start, 256 * 1024u64);
        assert_eq!(end, 256 * 1024u64 + 99);
        assert_eq!(len, 100);
        assert!(s.webseed_block(&t, 2, 1, 0).is_none());
    }

    #[test]
    fn webseed_skips_cross_file_pieces() {
        let mut t = test_torrent();
        t.files[0].length = BLOCK_LEN as u64 + 100; // piece 0 now spans files
        t.total_size = t.files[0].length + t.files[1].length; // keep consistent
        let s = session();
        assert_eq!(s.pick_webseed_piece(&t), Some((1, 16584)));
    }

    /// A host exposing the async HTTP worker seam: accepts jobs, records
    /// URLs, and returns whatever `done` has been primed with.
    struct AsyncHttpHost {
        next_job: u64,
        urls: Vec<String>,
        done: Vec<(u64, Result<Vec<u8>>)>,
    }

    impl crate::platform::Host for AsyncHttpHost {
        fn now_ms(&self) -> u64 {
            1_000_000
        }
        fn fill_random(&mut self, _b: &mut [u8]) {}
        fn log(&mut self, _l: crate::platform::LogLevel, _m: &str) {}
        fn http_get(&mut self, _u: &str, _t: u64, _o: &mut Vec<u8>) -> Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn http_get_async(&mut self, url: &str, _timeout_ms: u64) -> u64 {
            self.next_job += 1;
            self.urls.push(String::from(url));
            self.next_job
        }
        fn http_get_range_async(&mut self, url: &str, _s: u64, _e: u64, _t: u64) -> u64 {
            self.next_job += 1;
            self.urls.push(String::from(url));
            self.next_job
        }
        fn submit_range_get(
            &mut self,
            url: &str,
            start: u64,
            end: u64,
            timeout: u64,
        ) -> Result<u64> {
            if self.done.len() >= 16 {
                return Err(Error::WouldBlock);
            }
            Ok(self.http_get_range_async(url, start, end, timeout))
        }
        fn http_take_done(&mut self) -> alloc::vec::Vec<(u64, Result<Vec<u8>>)> {
            core::mem::take(&mut self.done)
        }
        fn tcp_connect(&mut self, _a: &NetAddr) -> Result<ConnId> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_connect_done(&mut self, _id: ConnId) -> Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_send(&mut self, _id: ConnId, _d: &[u8]) -> Result<usize> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_recv(&mut self, _id: ConnId, _b: &mut [u8]) -> Result<usize> {
            Err(crate::error::Error::WouldBlock)
        }
        fn tcp_close(&mut self, _id: ConnId) {}
        fn udp_open(&mut self, _p: u16) -> Result<()> {
            Ok(())
        }
        fn udp_send(&mut self, _a: &NetAddr, _d: &[u8]) -> Result<()> {
            Ok(())
        }
        fn udp_recv(&mut self, _b: &mut [u8]) -> Result<(NetAddr, usize)> {
            Err(crate::error::Error::WouldBlock)
        }
        fn disk_open(&mut self, _p: &str) -> Result<DiskId> {
            Ok(1)
        }
        fn disk_read(&mut self, _id: DiskId, _o: u64, _b: &mut [u8]) -> Result<usize> {
            Ok(0)
        }
        fn disk_write(&mut self, _id: DiskId, _o: u64, _d: &[u8]) -> Result<()> {
            Ok(())
        }
        fn disk_prealloc(&mut self, _id: DiskId, _s: u64) -> Result<()> {
            Ok(())
        }
        fn disk_flush(&mut self, _id: DiskId) -> Result<()> {
            Ok(())
        }
        fn disk_close(&mut self, _id: DiskId) {}
    }

    #[test]
    fn async_http_tracker_fires_without_blocking_and_applies_result() {
        let mut s = session();
        s.trackers.clear();
        s.trackers.push(TrackerState {
            url: b"http://tracker.example.com/announce".to_vec(),
            kind: TrackerKind::Http,
            tier: 0,
            interval: 1800,
            next_announce: 0,
            http_pending_until: 0,
            http_job_id: 0,
            failure: None,
            fails: 0,
            udp: UdpTrackerState::default(),
        });
        s.status = SessionStatus::Downloading;
        let mut host = AsyncHttpHost {
            next_job: 0,
            urls: Vec::new(),
            done: Vec::new(),
        };
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        // Phase 1: fire the announce (async job, no blocking).
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            s.announce_to_tracker(&mut ctx, TrackerEvent::Started);
        }
        assert_eq!(host.urls.len(), 1, "async job must be enqueued");
        assert_eq!(s.trackers[0].http_job_id, 1, "job id recorded");
        assert!(host.urls[0].contains("info_hash="), "announce URL built");
        // Phase 2: the worker completes the job; route the result back.
        host.done
            .push((1, Ok(b"d8:intervali1800e5:peers0:e".to_vec())));
        let jobs = host.http_take_done();
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            for (id, res) in jobs {
                s.on_http_job_done(id, res, &mut ctx);
            }
        }
        assert_eq!(s.trackers[0].http_job_id, 0, "job released after result");
        assert_eq!(s.trackers[0].fails, 0, "success clears the failure counter");
        assert_eq!(s.trackers[0].interval, 1800);
        assert!(s.announce_at >= 1_000_000 + 1800 * 1000);
    }

    #[test]
    fn async_http_tracker_failure_marks_tracker() {
        let mut s = session();
        s.trackers.clear();
        s.trackers.push(TrackerState {
            url: b"http://tracker.example.com/announce".to_vec(),
            kind: TrackerKind::Http,
            tier: 0,
            interval: 1800,
            next_announce: 0,
            http_pending_until: 0,
            http_job_id: 0,
            failure: None,
            fails: 0,
            udp: UdpTrackerState::default(),
        });
        s.status = SessionStatus::Downloading;
        let mut host = AsyncHttpHost {
            next_job: 0,
            urls: Vec::new(),
            done: Vec::new(),
        };
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            s.announce_to_tracker(&mut ctx, TrackerEvent::Started);
        }
        // The worker reports a timeout → the tracker takes a failure.
        host.done.push((1, Err(crate::error::Error::Timeout)));
        let jobs = host.http_take_done();
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            for (id, res) in jobs {
                s.on_http_job_done(id, res, &mut ctx);
            }
        }
        assert_eq!(s.trackers[0].http_job_id, 0);
        assert_eq!(s.trackers[0].fails, 1, "failure recorded");
        assert!(s.announce_at > 1_000_000, "re-announce scheduled");
    }

    #[test]
    fn public_tracker_batches_preserve_events_and_independent_deadlines() {
        let mut s = session();
        s.trackers.clear();
        for i in 0..6 {
            assert!(s.add_tracker(&alloc::format!("http://tracker-{i}.test/announce")));
        }
        let mut host = AsyncHttpHost {
            next_job: 0,
            urls: Vec::new(),
            done: Vec::new(),
        };
        let mut cache = DiskCache::new(1024);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [0; 20],
            port: 6881,
            now: 1000,
            dht: None,
            events: &mut events,
        };
        s.announce_to_tracker(&mut ctx, TrackerEvent::Started);
        assert_eq!(ctx.host.urls.len(), 4);
        s.on_http_job_done(1, Ok(b"d8:intervali60e5:peers0:e".to_vec()), &mut ctx);
        s.on_http_job_done(2, Err(Error::Timeout), &mut ctx);
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        assert_eq!(ctx.host.urls.len(), 6);
        assert!(ctx
            .host
            .urls
            .iter()
            .all(|url| url.contains("event=started")));
        s.on_http_job_done(5, Ok(b"d8:intervali60e5:peers6:abcdefe".to_vec()), &mut ctx);
        s.on_http_job_done(6, Ok(b"d8:intervali60e5:peers6:abcdefe".to_vec()), &mut ctx);
        assert_eq!(s.connect_queue.len(), 1);
        assert_eq!(s.trackers[0].next_announce, 61_000);
        assert_eq!(s.trackers[1].next_announce, 31_000);
        ctx.now = 1000 + HTTP_ANNOUNCE_TIMEOUT_MS;
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        s.on_http_job_done(3, Ok(b"d8:intervali60e5:peers6:ghijkle".to_vec()), &mut ctx);
        assert_eq!(s.connect_queue.len(), 1);
        assert_eq!(s.trackers[2].fails, 1);
    }

    #[test]
    fn async_webseed_fetches_blocks_in_parallel_and_releases_jobs() {
        let mut s = session();
        s.status = SessionStatus::Downloading;
        s.web_seeds = vec![String::from("http://seed.example/base/")];
        let mut host = AsyncHttpHost {
            next_job: 16,
            urls: Vec::new(),
            done: (1..=16).map(|id| (id, Ok(Vec::new()))).collect(),
        };
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        // A saturated host must defer the same range without using tokens.
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            ctx.cache.set_tick_down_budget(u64::from(BLOCK_LEN) * 4);
            s.drive_webseed(&mut ctx);
            assert_eq!(s.webseed.next_block, 0);
            assert_eq!(s.webseed.seed_fails, [0]);
            assert_eq!(s.assembly_bytes(), 0);
            assert_eq!(ctx.cache.tick_down_budget(), u64::from(BLOCK_LEN) * 4);
            assert_eq!(ctx.host.http_take_done().len(), 16);
            s.drive_webseed(&mut ctx);
            assert_eq!(ctx.cache.tick_down_budget(), 0);
        }
        let n = s.webseed.in_flight.len();
        assert_eq!(n, WebSeedState::MAX_INFLIGHT, "parallel window filled");
        assert_eq!(host.urls.len(), n, "range jobs enqueued");
        assert_eq!(
            s.webseed.next_block, n as u16,
            "block cursor advanced by the window"
        );
        // Phase 2: the worker returns every 16 KiB block.
        let jobs: Vec<u64> = s.webseed.in_flight.iter().map(|j| j.job_id).collect();
        let blen = BLOCK_LEN as usize;
        for id in jobs.iter().rev() {
            host.done.push((*id, Ok(vec![0x42u8; blen])));
        }
        let done = host.http_take_done();
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            for (id, res) in done {
                s.on_range_job_done(id, res, &mut ctx);
            }
        }
        assert!(
            s.webseed.in_flight.is_empty(),
            "all jobs released so the window refills"
        );
        assert_eq!(s.webseed.next_block, n as u16, "blocks advanced");
        let assembly = &s.assembling[&0];
        assert!(assembly.received.covers(0, (n * blen) as u32));
        assert_eq!(s.assembly_bytes(), (n * blen) as u64);
        s.set_file_priority(0, FilePriority::Skip).unwrap();
        assert_eq!(s.assembly_bytes(), 0);
        assert!(!s.pieces.is_in_flight(0));
    }

    /// Regression: with MULTIPLE web seeds that all fail, the session must
    /// back off once every seed has been tried. Previously the backoff only
    /// fired when `web_seeds.len() <= 1` (and `fails` was never reset on
    /// rotation), so an unreachable set of web seeds retried every tick
    /// forever — hammering DNS and starving the shared async HTTP worker
    /// that tracker announces depend on.
    #[test]
    fn webseed_backs_off_after_all_seeds_fail() {
        let mut s = session();
        s.status = SessionStatus::Downloading;
        s.web_seeds = vec![
            String::from("http://seed1.example/a/"),
            String::from("http://seed2.example/b/"),
        ];
        s.cfg.webseed.max_fails = 2;
        s.cfg.webseed.backoff_ms = 60_000;

        let prime_piece = |s: &mut TorrentSession| {
            s.webseed.piece = Some(0);
            s.webseed.next_block = 0;
            s.webseed.total_blocks = block_count_for(256 * 1024);
            s.webseed.seed_fails = vec![0u32; 2];
        };
        let mut host = AsyncHttpHost {
            next_job: 0,
            urls: Vec::new(),
            done: Vec::new(),
        };
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();

        let mut drive_then_fail_all = |s: &mut TorrentSession, host: &mut AsyncHttpHost| {
            {
                let mut ctx = SessionCtx {
                    host: &mut *host,
                    cache: &mut cache,
                    peer_id: [7u8; 20],
                    port: 6881,
                    now: 1_000_000,
                    dht: None,
                    events: &mut events,
                };
                s.drive_webseed(&mut ctx);
            }
            assert!(!s.webseed.in_flight.is_empty(), "jobs must be in flight");
            let jobs: Vec<u64> = s.webseed.in_flight.iter().map(|j| j.job_id).collect();
            for id in &jobs {
                host.done.push((*id, Err(crate::error::Error::Io)));
            }
            let done = host.http_take_done();
            {
                let mut ctx = SessionCtx {
                    host: &mut *host,
                    cache: &mut cache,
                    peer_id: [7u8; 20],
                    port: 6881,
                    now: 1_000_000,
                    dht: None,
                    events: &mut events,
                };
                for (id, res) in done {
                    s.on_range_job_done(id, res, &mut ctx);
                }
            }
        };

        // One parallel window: 4 blocks across 2 mirrors (2 per mirror, per
        // the MAX_INFLIGHT window). With max_fails = 2 both mirrors hit
        // their limit in a single round → the piece is aborted and the
        // session backs off (the OLD code never backed off with >1 mirror).
        prime_piece(&mut s);
        drive_then_fail_all(&mut s, &mut host);
        assert!(
            s.webseed.seed_fails.iter().all(|f| *f >= 2),
            "every mirror accumulated its failure limit: {:?}",
            s.webseed.seed_fails
        );
        assert!(s.webseed.piece.is_none(), "piece aborted during backoff");
        assert!(
            s.webseed.retry_at > 1_000_000,
            "backoff must be scheduled after ALL seeds failed (retry_at={})",
            s.webseed.retry_at
        );

        // While backing off, drive_webseed must NOT fire a new job.
        let before = host.urls.len();
        {
            let mut ctx = SessionCtx {
                host: &mut host,
                cache: &mut cache,
                peer_id: [7u8; 20],
                port: 6881,
                now: 1_000_000,
                dht: None,
                events: &mut events,
            };
            s.drive_webseed(&mut ctx);
        }
        assert_eq!(
            host.urls.len(),
            before,
            "no new web-seed job while backing off"
        );
    }

    #[test]
    #[cfg(feature = "std")]
    fn stale_verification_cannot_complete_a_reissued_piece() {
        let new_session = || {
            TorrentSession::from_torrent(
                single_block_torrent(),
                SessionConfig {
                    use_default_trackers: false,
                    ..Default::default()
                },
                0,
            )
            .unwrap()
        };
        let mut ctx = SessionCtx {
            host: &mut crate::disk_cache::tests::MemHost::new(),
            cache: &mut DiskCache::new(1 << 20),
            peer_id: [7; 20],
            port: 6881,
            now: 1,
            dht: None,
            events: &mut Vec::new(),
        };
        let pool = crate::verify::VerifyPool::spawn(1);
        let submit = |s: &mut TorrentSession, value| {
            let job = s
                .build_verify_job(0, vec![value; BLOCK_LEN as usize])
                .0
                .unwrap();
            s.pieces.set_in_flight(0, true);
            assert!(s.verifying.insert(0));
            pool.submit_for(job, &mut s.verify_generation).unwrap();
        };
        for replace in [false, true] {
            ctx.events.clear();
            let mut s = new_session();
            s.start(&mut ctx).unwrap();
            submit(&mut s, 0xab);
            if replace {
                s.stop(&mut ctx).unwrap();
                s = new_session();
                s.start(&mut ctx).unwrap();
            } else {
                s.pause(&mut ctx);
                assert!(!s.pieces.is_in_flight(0));
                assert!(s.verifying.is_empty());
                s.resume(&mut ctx);
            }
            // The valid result belongs to the old run. Only the new, corrupt
            // piece should affect the current session, even with the same hash.
            submit(&mut s, 0);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while pool.buffered_bytes() != 0 {
                assert!(std::time::Instant::now() < deadline);
                if let Some((generation, result)) = pool.poll_tagged() {
                    s.on_worker_verified(generation, result, &mut ctx).unwrap();
                } else {
                    std::thread::yield_now();
                }
            }
            assert!(!s.pieces.is_have(0));
            assert!(s.verifying.is_empty());
            assert!(ctx
                .events
                .iter()
                .any(|e| matches!(e, EngineEvent::HashFailure { piece: 0, .. })));
        }
    }

    #[test]
    fn cross_file_write_failure_preserves_dirty_tail_and_withholds_have() {
        let mut t = single_block_torrent();
        t.files[0].length = 13;
        t.files.push(FileEntry {
            path: vec![b"tail".to_vec()],
            length: t.total_size - 13,
            root: None,
        });
        let mut s = TorrentSession::from_torrent(
            t,
            SessionConfig {
                use_default_trackers: false,
                ..Default::default()
            },
            0,
        )
        .unwrap();
        let mut host = crate::disk_cache::tests::MemHost::new();
        let mut cache = crate::disk_cache::DiskCache::new(1 << 20);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [0; 20],
            port: 1,
            now: 1,
            dht: None,
            events: &mut events,
        };
        s.start(&mut ctx).unwrap();
        let (head, tail) = (s.files[0].unwrap(), s.files[1].unwrap());
        ctx.host.fail_writes_to = Some(tail);
        let data = vec![0xab; BLOCK_LEN as usize];
        s.verifying.insert(0);
        assert_eq!(
            s.on_verified(0, true, data.clone(), &mut ctx),
            Err(Error::Io)
        );
        assert_eq!(s.status, SessionStatus::Failed);
        assert_eq!(s.pieces.have_count(), 0);
        assert_eq!(ctx.host.data(head), &data[..13]);
        assert_eq!(ctx.cache.dirty_bytes(tail), (data.len() - 13) as u64);
        assert!(!ctx
            .events
            .iter()
            .any(|e| matches!(e, EngineEvent::PieceVerified { .. })));
        assert_eq!(s.stop(&mut ctx), Err(Error::Io));
        assert_eq!(s.files[1], Some(tail));
        assert_eq!(ctx.cache.dirty_bytes(tail), (data.len() - 13) as u64);
        ctx.host.fail_writes_to = None;
        s.start(&mut ctx).unwrap();
        s.verifying.insert(0);
        s.on_verified(0, true, data.clone(), &mut ctx).unwrap();
        assert_eq!(s.status, SessionStatus::Seeding);
        assert_eq!(ctx.host.data(tail), &data[13..]);
    }

    #[test]
    fn changing_selection_counts_only_selected_have_and_preserves_pause() {
        let mut s = session();
        s.apply_saved_state(&[0x80], &[], &[], 0, 0, &[], 0)
            .unwrap();
        s.set_file_priorities(&[FilePriority::Normal, FilePriority::Skip])
            .unwrap();
        assert_eq!(s.progress(), 1.0);
        assert_eq!(s.status, SessionStatus::Stopped);
        s.status = SessionStatus::Seeding;
        s.set_file_priorities(&[FilePriority::Skip, FilePriority::High])
            .unwrap();
        assert_eq!(s.status, SessionStatus::Downloading);
        assert_eq!(s.progress(), 0.0);
        s.status = SessionStatus::Paused;
        s.set_file_priority(0, FilePriority::High).unwrap();
        assert_eq!(s.status, SessionStatus::Paused);
        assert_eq!(s.progress(), 1.0 / 3.0);
    }

    #[test]
    fn private_metadata_cancels_discovery_and_tracker_failover_drops_peers() {
        let mut t = test_torrent();
        t.private = true;
        let first = "http://first.test/announce";
        let second = "http://second.test/announce";
        t.announce_list = vec![vec![first.as_bytes().to_vec(), second.as_bytes().to_vec()]];
        let mut from_file =
            TorrentSession::from_torrent(t.clone(), SessionConfig::default(), 0).unwrap();
        assert_eq!(from_file.tracker_urls(), [first, second]);
        assert!(!from_file.add_tracker("http://extra.test"));
        let uri = alloc::format!(
            "magnet:?xt=urn:btih:{}&tr={first}&tr={second}&x.pe=127.0.0.1:1234",
            t.info_hash.to_hex()
        );
        let mut s =
            TorrentSession::from_magnet(&Magnet::parse(&uri).unwrap(), SessionConfig::default(), 0)
                .unwrap();
        let mut host = AsyncHttpHost {
            next_job: 0,
            urls: Vec::new(),
            done: Vec::new(),
        };
        let mut cache = crate::disk_cache::DiskCache::new(1 << 20);
        let mut events = Vec::new();
        let mut rng = crate::crypto::rng::Rng::from_seed([5; 32]);
        let mut dht = crate::dht::Dht::new(crate::dht::NodeId([7; 20]), 1, &mut rng);
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [0; 20],
            port: 1,
            now: 1,
            dht: Some(&mut dht),
            events: &mut events,
        };
        let peer = NetAddr::V4([127, 0, 0, 1], 10);
        s.start(&mut ctx).unwrap();
        assert!(s.dht_started);
        s.enqueue_peer(peer, DiscoverySource::Dht, 1);
        s.attach_peer(1, peer, true, DiscoverySource::Dht, &mut ctx);
        s.install_torrent(t, &mut ctx).unwrap();
        assert_eq!(s.tracker_urls(), [first, second]);
        assert!(!s.dht_started && s.peers.is_empty() && s.connect_queue.is_empty());
        assert!(s.magnet_peers.is_empty());
        s.enqueue_peer(peer, DiscoverySource::Libp2p, 1);
        s.enqueue_peer(peer, DiscoverySource::Pex, 1);
        assert!(s.connect_queue.is_empty());
        s.announce_to_tracker(&mut ctx, TrackerEvent::Started);
        assert_eq!(ctx.host.urls.len(), 1);
        assert!(ctx.host.urls[0].starts_with(first));
        s.attach_peer(2, peer, true, DiscoverySource::Tracker, &mut ctx);
        assert!(!Handshake::parse(&s.peers[&2].out).unwrap().has_dht());
        s.on_http_job_done(1, Ok(b"d8:intervali60e5:peers0:e".to_vec()), &mut ctx);
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        assert!(ctx.host.urls[1].starts_with(first));
        s.on_http_job_done(2, Err(Error::Timeout), &mut ctx);
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        assert!(ctx.host.urls[2].starts_with(second));
        assert!(s.peers.is_empty());
        ctx.now += HTTP_ANNOUNCE_TIMEOUT_MS;
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        assert!(ctx.host.urls[3].starts_with(first));
        s.on_http_job_done(3, Ok(b"d8:intervali60e5:peers6:abcdefe".to_vec()), &mut ctx);
        assert!(s.connect_queue.is_empty());
        ctx.now += HTTP_ANNOUNCE_TIMEOUT_MS;
        s.on_http_job_done(4, Ok(b"d8:intervali60e5:peers6:abcdefe".to_vec()), &mut ctx);
        assert!(s.connect_queue.is_empty());
        s.announce_to_tracker(&mut ctx, TrackerEvent::None);
        assert!(ctx.host.urls[4].starts_with(second));
    }

    #[test]
    fn magnet_hold_blocks_data_until_priorities_commit() {
        let mut s = session();
        // 3 pieces total: piece 0 -> file 0, pieces 1-2 -> file 1.
        assert_eq!(s.piece_priorities.len(), 3);
        assert_eq!(s.selected_piece_count, 3, "default: every piece selected");

        // Hold: request nothing even though every file is Normal by default.
        s.set_hold_data(true);
        assert!(s.holding_data(), "hold flag set");
        assert_eq!(
            s.selected_piece_count, 0,
            "hold forces zero selected pieces"
        );
        assert!(
            s.piece_priorities.iter().all(|p| *p == 0),
            "hold zeroes every piece priority"
        );

        let peer = Bitfield::new(3);
        let picked = Picker::pick_with_priorities(
            &s.pieces,
            s.scheduler.utilities(),
            &s.availability,
            &peer,
            true,
            &s.piece_priorities,
            PickOptions::default(),
        );
        assert_eq!(picked, None, "no piece may be requested while held");

        s.set_file_priorities(&[FilePriority::Normal, FilePriority::Skip])
            .expect("commit priorities");
        assert!(!s.holding_data(), "commit releases the hold");
        assert_eq!(s.selected_piece_count, 1, "only file 0 (piece 0) selected");
        assert_eq!(s.piece_priorities[0], 1);
        assert_eq!(s.piece_priorities[1], 0);
        assert_eq!(s.piece_priorities[2], 0);

        s.set_file_priorities(&[FilePriority::Skip, FilePriority::Normal])
            .expect("commit priorities");
        assert_eq!(
            s.selected_piece_count, 2,
            "only file 1 (pieces 1-2) selected"
        );
        assert_eq!(s.piece_priorities[0], 0);
        assert!(s.piece_priorities[1] > 0 && s.piece_priorities[2] > 0);
    }

    // ---------- mechanism 1/2/3: request pipeline, timeout, global window ----------

    /// Attach a peer, complete the handshake (unchoke + have_all) and mark it
    /// interested in us — the minimal state for `fill_pipeline` to issue.
    fn attach_ready_seed(s: &mut TorrentSession, conn: ConnId, ctx: &mut SessionCtx<'_, NoopHost>) {
        s.attach_peer(
            conn,
            NetAddr::V4([93, 184, 216, 34], 6881),
            true,
            DiscoverySource::Tracker,
            ctx,
        );
        let mut seg = remote_handshake_plus_first_messages(s.tracker_hash, true);
        let peer_id = crate::wire::HANDSHAKE_LEN - 20;
        seg[peer_id..peer_id + 4].copy_from_slice(&conn.to_be_bytes());
        s.on_data(conn, &seg, ctx);
        // We lack every piece and the seed has everything → interested.
        s.peers.get_mut(&conn).unwrap().am_interested = true;
    }

    #[test]
    fn shared_piece_budget_survives_peer_handoff_pause_and_timeout() {
        let make_session = |id| {
            let mut torrent = test_torrent();
            torrent.info_hash = InfoHash::v1([id; 20]);
            torrent.piece_length = 1 << 20;
            torrent.files[0].length = 1 << 20;
            torrent.files[1].length = (1 << 20) + 100;
            torrent.total_size = (2 << 20) + 100;
            TorrentSession::from_torrent(
                torrent,
                SessionConfig {
                    request_pipeline: 2,
                    use_default_trackers: false,
                    ..Default::default()
                },
                0,
            )
            .unwrap()
        };
        let mut ctx = SessionCtx {
            host: &mut NoopHost,
            cache: &mut DiskCache::new(1 << 20),
            peer_id: [7; 20],
            port: 6881,
            now: 1,
            dht: None,
            events: &mut Vec::new(),
        };
        let (mut first, mut second) = (make_session(1), make_session(2));
        first.start(&mut ctx).unwrap();
        second.start(&mut ctx).unwrap();
        attach_ready_seed(&mut first, 1, &mut ctx);
        attach_ready_seed(&mut first, 2, &mut ctx);
        attach_ready_seed(&mut second, 3, &mut ctx);
        first.fill_pipeline(1, &mut ctx);
        assert!(first.pieces.block_requested(0, 0));
        first.fill_pipeline(2, &mut ctx);
        assert!(first.pieces.block_requested(0, 2));
        assert!(!first.pieces.is_in_flight(1));
        second.fill_pipeline(3, &mut ctx);
        assert_eq!(second.peers[&3].requests_in_flight, 0);

        first
            .on_piece(1, 0, 0, vec![1; BLOCK_LEN as usize], &mut ctx)
            .unwrap();
        first.pause(&mut ctx);
        assert_eq!(first.assembly_bytes(), 0);
        assert_eq!(ctx.cache.inflight_blocks(), 0);
        assert_eq!(ctx.cache.piece_reservations(first.info_hash).count(), 0);
        second.fill_pipeline(3, &mut ctx);
        assert!(second.pieces.block_requested(0, 0));
        second
            .on_piece(3, 0, 0, vec![2; BLOCK_LEN as usize], &mut ctx)
            .unwrap();
        ctx.now += PIECE_IDLE_MS;
        second.reap_piece_reservations(&mut ctx);
        assert_eq!(second.assembly_bytes(), 0);
        assert_eq!(ctx.cache.inflight_blocks(), 0);
        assert_eq!(ctx.cache.piece_reservations(second.info_hash).count(), 0);
        assert!(!second.pieces.block_received(0, 0));
    }

    #[test]
    fn small_cache_reassigns_pieces_when_the_last_peer_disconnects() {
        let mut torrent = test_torrent();
        torrent.piece_length = 1 << 20;
        torrent.files[0].length = 1 << 20;
        torrent.files[1].length = (1 << 20) + 100;
        torrent.total_size = (2 << 20) + 100;
        let mut s = TorrentSession::from_torrent(
            torrent,
            SessionConfig {
                request_pipeline: 2,
                use_default_trackers: false,
                ..Default::default()
            },
            0,
        )
        .unwrap();
        let mut ctx = SessionCtx {
            host: &mut NoopHost,
            cache: &mut DiskCache::new(1 << 20),
            peer_id: [7; 20],
            port: 6881,
            now: 100_000,
            dht: None,
            events: &mut Vec::new(),
        };
        ctx.cache.set_tick_down_budget(u64::MAX);
        s.start(&mut ctx).unwrap();
        for (conn, piece) in [(1, 0), (2, 1), (3, 0)] {
            attach_ready_seed(&mut s, conn, &mut ctx);
            let peer = s.peers.get_mut(&conn).unwrap();
            peer.have_all = false;
            peer.have = crate::bitfield::Bitfield::new(3);
            peer.have.set(piece);
            s.fill_pipeline(conn, &mut ctx);
            assert!(s.pieces.block_requested(piece, 0));
            s.on_piece(conn, piece, 0, vec![1; BLOCK_LEN as usize], &mut ctx)
                .unwrap();
            assert_eq!(s.assembly_bytes(), u64::from(BLOCK_LEN));
            s.on_disconnect(conn, &mut ctx);
            assert_eq!(ctx.cache.inflight_blocks(), 0);
            assert!(!s.pieces.is_in_flight(piece));
        }
    }

    #[test]
    fn per_peer_pipeline_uses_configured_depth() {
        // Mechanism 1: the configured `request_pipeline` must actually bound
        // how many blocks a single peer may have outstanding (the old code
        // ignored the config and always used the 256-block crate constant).
        let mut s = session();
        s.cfg.request_pipeline = 3;
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        // Unlimited shared per-tick download budget for direct (non-engine)
        // test harnesses — the engine refills this each tick in production.
        cache.set_tick_down_budget(u64::MAX);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        attach_ready_seed(&mut s, 1, &mut ctx);
        s.fill_pipeline(1, &mut ctx);
        let p = s.peers.get(&1).expect("peer");
        assert_eq!(p.max_pipeline(), 3, "configured depth is enforced");
        assert_eq!(
            p.requests_in_flight, 3,
            "pipeline fills exactly to the configured depth"
        );
        assert_eq!(
            cache.inflight_blocks(),
            3,
            "every issued request is counted in the global window"
        );
    }

    #[test]
    fn request_timeout_releases_block_and_counts_peer() {
        // Mechanism 2: a block unanswered past `request_timeout_ms` is
        // released (returns to the pickable pool, its global slot freed),
        // and the peer's consecutive-timeout ledger is incremented.
        let mut s = session();
        s.cfg.request_pipeline = 2;
        s.cfg.request_timeout_ms = 5_000;
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        // Unlimited shared per-tick download budget for direct (non-engine)
        // test harnesses — the engine refills this each tick in production.
        cache.set_tick_down_budget(u64::MAX);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        attach_ready_seed(&mut s, 1, &mut ctx);
        s.fill_pipeline(1, &mut ctx);
        let issued = s.peers.get(&1).unwrap().requests_in_flight;
        assert!(issued > 0);
        assert_eq!(ctx.cache.inflight_blocks(), issued as usize);
        assert_eq!(s.requested_at.len(), issued as usize);

        ctx.now = 1_000_000 + 6_000; // past the 5 s timeout
        s.sweep_request_timeouts(&mut ctx);
        assert!(s.requested_at.is_empty(), "stale requests are released");
        assert_eq!(
            ctx.cache.inflight_blocks(),
            0,
            "global window slots are returned"
        );
        let p = s.peers.get(&1).unwrap();
        assert_eq!(p.requests_in_flight, 0);
        assert_eq!(
            p.requests_timed_out, issued,
            "each outstanding request counts one timeout"
        );
        assert!(s.peers.contains_key(&1), "a single timeout does not ban");

        // The released blocks are pickable again → the pipeline refills.
        s.fill_pipeline(1, &mut ctx);
        assert_eq!(s.peers.get(&1).unwrap().requests_in_flight, issued);
    }

    #[test]
    fn peer_banned_after_max_request_timeouts() {
        // Mechanism 2's punishment limit: a peer that times out
        // `max_request_timeouts` times in a row (never delivering) is
        // disconnected and blacklisted.
        let mut s = session();
        s.cfg.request_pipeline = 1;
        s.cfg.request_timeout_ms = 5_000;
        s.cfg.max_request_timeouts = 2;
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        // Unlimited shared per-tick download budget for direct (non-engine)
        // test harnesses — the engine refills this each tick in production.
        cache.set_tick_down_budget(u64::MAX);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        let addr = NetAddr::V4([93, 184, 216, 34], 6881);
        attach_ready_seed(&mut s, 1, &mut ctx);
        s.fill_pipeline(1, &mut ctx);

        ctx.now = 1_000_000 + 6_000;
        s.sweep_request_timeouts(&mut ctx);
        assert!(s.peers.contains_key(&1), "one timeout is not enough to ban");
        assert_eq!(s.peers.get(&1).unwrap().requests_timed_out, 1);

        // The released block is re-issued to the same (only) peer.
        s.fill_pipeline(1, &mut ctx);
        ctx.now = 1_000_000 + 12_000;
        s.sweep_request_timeouts(&mut ctx);

        assert!(
            !s.peers.contains_key(&1),
            "peer is disconnected after repeated timeouts"
        );
        assert!(s.bans.is_banned(&addr, ctx.now), "peer is blacklisted");
        assert!(
            events
                .iter()
                .any(|e| matches!(e, EngineEvent::PeerBanned { .. })),
            "a ban event is surfaced"
        );
    }

    #[test]
    fn global_inflight_cap_stops_new_requests() {
        // Mechanism 3: the global in-flight window is derived from the
        // shared cache budget (budget / 16 KiB; the cache has a 1 MiB
        // floor, so the window is 64 blocks). When the window is exhausted
        // — here by 63 blocks simulated as already outstanding from other
        // sessions — no further requests are issued until blocks land.
        let mut s = session();
        s.cfg.request_pipeline = 8;
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        // Unlimited shared per-tick download budget for direct (non-engine)
        // test harnesses — the engine refills this each tick in production.
        cache.set_tick_down_budget(u64::MAX);
        assert_eq!(cache.max_inflight_blocks(), 64);
        for _ in 0..63 {
            cache.inflight_inc();
        }
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        attach_ready_seed(&mut s, 1, &mut ctx);
        s.fill_pipeline(1, &mut ctx);
        assert_eq!(ctx.cache.inflight_blocks(), 64, "global window is full");
        assert_eq!(
            s.peers.get(&1).unwrap().requests_in_flight,
            1,
            "only the single remaining slot is used, even though the per-peer depth is 8"
        );
    }

    #[test]
    fn global_inflight_window_recovers_after_block_arrives() {
        // Mechanism 3 end-to-end: after a block is delivered the global
        // window slot returns and a fresh request is issued.
        let mut s = session();
        s.cfg.request_pipeline = 8;
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        // Unlimited shared per-tick download budget for direct (non-engine)
        // test harnesses — the engine refills this each tick in production.
        cache.set_tick_down_budget(u64::MAX);
        // 62 blocks already outstanding → 2 free slots.
        for _ in 0..62 {
            cache.inflight_inc();
        }
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        attach_ready_seed(&mut s, 1, &mut ctx);
        s.fill_pipeline(1, &mut ctx);
        assert_eq!(ctx.cache.inflight_blocks(), 64, "window filled to the cap");

        // Deliver one requested block (16 KiB at the block's offset).
        let (piece, begin) = {
            let reqs: Vec<(u32, u16)> = s.requested_at.keys().copied().collect();
            let (p, b) = reqs[0];
            (p, (b as u32) * BLOCK_LEN)
        };
        let data = vec![0xABu8; BLOCK_LEN as usize];
        s.on_piece(1, piece, begin, data, &mut ctx)
            .expect("block accepted");
        assert_eq!(ctx.cache.inflight_blocks(), 63, "one slot returned");
        // The pipeline refills the freed slot.
        s.fill_pipeline(1, &mut ctx);
        assert_eq!(
            ctx.cache.inflight_blocks(),
            64,
            "window stays full but alive"
        );
    }

    // ---------- magnet metadata robustness ----------

    #[test]
    fn magnet_web_sources_become_web_seeds() {
        // A magnet's `ws=` (web-seed bases) and `as=` (exact sources) are
        // HTTP/FTP mirrors: they must become web seeds so the session
        // downloads from them in parallel with the swarm (multi-mirror).
        let magnet = crate::magnet::Magnet::parse(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567\
             &ws=https%3A%2F%2Fmirror.example%2Fbase%2F\
             &as=https%3A%2F%2Fdirect.example%2Ffile.iso\
             &ws=http%3A%2F%2Fftp.example%2Fmirror",
        )
        .expect("magnet");
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            use_default_trackers: false,
            ..Default::default()
        };
        let s = TorrentSession::from_magnet(&magnet, cfg, 1_000_000).expect("session");
        assert_eq!(s.web_seeds.len(), 3, "ws + as URLs become web seeds");
        assert!(s
            .web_seeds
            .contains(&"https://mirror.example/base/".to_string()));
        assert!(s
            .web_seeds
            .contains(&"https://direct.example/file.iso".to_string()));
        assert!(s
            .web_seeds
            .contains(&"http://ftp.example/mirror".to_string()));
    }

    #[test]
    fn magnet_web_sources_dedupe() {
        // Duplicate mirrors (identical ws values) collapse to one.
        let magnet = crate::magnet::Magnet::parse(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567\
             &ws=https%3A%2F%2Fmirror.example%2Fbase%2F\
             &as=https%3A%2F%2Fmirror.example%2Fbase%2F",
        )
        .expect("magnet");
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            use_default_trackers: false,
            ..Default::default()
        };
        let s = TorrentSession::from_magnet(&magnet, cfg, 1_000_000).expect("session");
        assert_eq!(s.web_seeds.len(), 1, "identical mirrors are deduped");
    }

    #[test]
    fn metadata_requests_release_on_disconnect_and_timeout() {
        // The "metadata never loads" stall: a `ut_metadata` piece asked from
        // a peer that never answers (or disconnects) used to stay `requested`
        // forever, and since kick_metadata only picks un-requested pieces,
        // the magnet froze. Disconnects and the timeout window must release
        // the ask so a fresh peer can re-request it.
        let magnet = crate::magnet::Magnet::parse(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
        )
        .expect("magnet");
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            use_default_trackers: false,
            ..Default::default()
        };
        let mut s = TorrentSession::from_magnet(&magnet, cfg, 1_000_000).expect("session");
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        // Simulate the direct piece-0 ask that `on_extended` issues for the
        // first ut_metadata peer (requested bitfield sized to 1 with bit 0
        // set, outstanding 1) — the post-handshake state of a real magnet.
        s.metadata = Some(MetadataFetch {
            size: 0,
            pieces: BTreeMap::new(),
            requested: {
                let mut b = Bitfield::new(1);
                b.set(0);
                b
            },
            outstanding: 1,
        });
        s.last_metadata_request_at = 1_000_000;
        // Peer 1 supports ut_metadata.
        s.attach_peer(
            1,
            NetAddr::V4([93, 184, 216, 34], 6881),
            true,
            DiscoverySource::Tracker,
            &mut ctx,
        );
        s.peers.get_mut(&1).unwrap().ext_metadata = Some(3);
        s.peers.get_mut(&1).unwrap().phase = PeerPhase::Ready;

        s.kick_metadata(&mut ctx);
        assert_eq!(
            s.metadata.as_ref().unwrap().outstanding,
            1,
            "piece 0 already outstanding"
        );
        assert!(
            s.metadata.as_ref().unwrap().requested.get(0),
            "piece 0 marked requested"
        );

        // Peer 1 disconnects without answering → its ask must be released so
        // a fresh peer can re-request piece 0.
        s.drop_peer(1, FailureCategory::Timeout, &mut ctx);
        let m = s.metadata.as_ref().unwrap();
        assert_eq!(m.outstanding, 0, "dead peer's asks released");
        assert!(!m.requested.get(0), "piece 0 requestable again");

        // Peer 2 connects → piece 0 is re-requested immediately.
        s.attach_peer(
            2,
            NetAddr::V4([93, 184, 216, 35], 6881),
            true,
            DiscoverySource::Tracker,
            &mut ctx,
        );
        s.peers.get_mut(&2).unwrap().ext_metadata = Some(3);
        s.peers.get_mut(&2).unwrap().phase = PeerPhase::Ready;
        s.kick_metadata(&mut ctx);
        assert_eq!(
            s.metadata.as_ref().unwrap().outstanding,
            1,
            "piece 0 re-requested from peer 2"
        );
        assert!(s.metadata.as_ref().unwrap().requested.get(0));

        // A peer that stays connected but never answers: past the timeout
        // window the stale ask is swept back into the requestable pool.
        ctx.now = 1_000_000 + 31_000;
        s.sweep_metadata_requests(&ctx);
        let m = s.metadata.as_ref().unwrap();
        assert_eq!(m.outstanding, 0, "timeout releases the stale ask");
        assert!(!m.requested.get(0), "stale ask returned to the pool");
    }

    #[test]
    fn metadata_assembly_preserves_received_blocks_across_late_rejections() {
        use crate::bencode::{bytes, dict, encode_to_vec, int};
        let info = encode_to_vec(&dict(vec![
            (b"length", int(1)),
            (b"name", bytes("x")),
            (b"piece length", int(16384)),
            (b"pieces", bytes([1; 20])),
            (b"extra", bytes(vec![2; 32768])),
        ]));
        let hash = InfoHash::v1(crate::crypto::Sha1::digest(&info));
        let link = crate::magnet::Magnet::parse(&hash.to_typebit_uri()).unwrap();
        let mut s = TorrentSession::from_magnet(
            &link,
            SessionConfig {
                use_default_trackers: false,
                ..Default::default()
            },
            0,
        )
        .unwrap();
        let mut ctx = SessionCtx {
            host: &mut NoopHost,
            cache: &mut DiskCache::new(1 << 20),
            peer_id: [7; 20],
            port: 6881,
            now: 1,
            dht: None,
            events: &mut Vec::new(),
        };
        s.start(&mut ctx).unwrap();
        let messages: Vec<_> = info
            .chunks(16384)
            .enumerate()
            .map(|(i, data)| MetadataMsg::Data {
                piece: i as u32,
                total_size: info.len() as u32,
                data: data.to_vec(),
            })
            .collect();
        s.on_metadata_msg(1, messages[0].clone(), &mut ctx).unwrap();
        s.on_metadata_msg(2, MetadataMsg::Reject { piece: 0 }, &mut ctx)
            .unwrap();
        assert_eq!(
            s.metadata.as_ref().unwrap().requested.next_clear_from(0),
            Some(1)
        );
        s.on_metadata_msg(2, messages[2].clone(), &mut ctx).unwrap();
        assert!(s.torrent.is_none());
        s.on_metadata_msg(1, messages[1].clone(), &mut ctx).unwrap();
        assert_eq!(s.torrent.as_ref().unwrap().info_raw, info);
        assert_eq!(s.status, SessionStatus::Downloading);
    }

    #[test]
    fn metadata_hash_failure_retries_then_fails() {
        // A lying peer that feeds corrupt metadata must not permanently
        // poison the magnet: the session retries (fresh fetch) up to the
        // cap, then fails.
        let magnet = crate::magnet::Magnet::parse(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567",
        )
        .expect("magnet");
        let cfg = SessionConfig {
            save_dir: String::from("/tmp"),
            use_default_trackers: false,
            ..Default::default()
        };
        let mut s = TorrentSession::from_magnet(&magnet, cfg, 1_000_000).expect("session");
        let mut host = NoopHost;
        let mut cache = crate::disk_cache::DiskCache::new(1024 * 1024);
        let mut events = Vec::new();
        let mut ctx = SessionCtx {
            host: &mut host,
            cache: &mut cache,
            peer_id: [7u8; 20],
            port: 6881,
            now: 1_000_000,
            dht: None,
            events: &mut events,
        };
        s.start(&mut ctx).unwrap();
        for id in 1..=2 {
            s.attach_peer(
                id,
                NetAddr::V4([192, 0, 2, id as u8], 6881),
                true,
                DiscoverySource::Tracker,
                &mut ctx,
            );
            let peer = s.peers.get_mut(&id).unwrap();
            peer.phase = PeerPhase::Ready;
            peer.ext_metadata = Some(3);
            peer.out.clear();
        }
        for attempt in 0..MAX_METADATA_HASH_FAILS {
            s.kick_metadata(&mut ctx);
            let conn = 1 + attempt % 2;
            let peer = s.peers.get_mut(&conn).unwrap();
            assert_eq!(
                core::mem::take(&mut peer.out),
                Message::Extended {
                    id: 3,
                    payload: MetadataMsg::Request { piece: 0 }.encode(),
                }
                .encode()
            );
            s.on_metadata_msg(
                conn,
                MetadataMsg::Data {
                    piece: 0,
                    total_size: 3,
                    data: vec![0xde, 0xad, 0xbe],
                },
                &mut ctx,
            )
            .unwrap();
            assert_eq!(s.metadata_hash_fails, attempt + 1);
        }
        assert_eq!(s.status, SessionStatus::Failed);
        assert!(s.metadata.is_none());
        assert!(s.peers.is_empty());
        assert_eq!(
            ctx.events
                .iter()
                .filter(|e| matches!(e, EngineEvent::MetadataFailed { .. }))
                .count(),
            1
        );
        s.start(&mut ctx).unwrap();
        assert_eq!(s.status, SessionStatus::FetchingMetadata);
        assert_eq!(s.metadata_hash_fails, 0);
        assert_eq!(
            s.metadata.as_ref().unwrap().requested.next_clear_from(0),
            Some(0)
        );
    }
}
