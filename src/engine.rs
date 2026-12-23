//! The top-level engine: owns the host, all torrent sessions, the shared
//! disk cache and the DHT, and drives the non-blocking event loop. The host
//! calls [`Engine::tick`] on a fixed cadence and drains [`Engine::take_events`].

use crate::consts::DEFAULT_PORT;
use crate::crypto::Rng;
use crate::dht::{DatagramOutcome, Dht, NodeId};
use crate::disk_cache::DiskCache;
use crate::error::{Error, Result};
use crate::magnet::Magnet;
use crate::metainfo::{InfoHash, Torrent};
use crate::monitoring::DiscoverySource;
use crate::platform::{ConnId, Host, LogLevel, NetAddr};
use crate::portmap::{PortMapConfig, PortMapManager, PortMapPhase};
use crate::ratelimit::TokenBucket;
use crate::session::{FilePriority, SessionConfig, SessionCtx, TorrentSession, TrackerKind};
use crate::socks::{ProxyConfig, Socks5Client, SocksStatus, SocksTarget};
use crate::verify::VerifyPool;
use crate::wire::Handshake;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;
pub use engine_events::EngineEvent;

#[cfg(feature = "libp2p")]
pub mod discovery;

/// Per-tick disk-cache flush budget
const CACHE_FLUSH_BUDGET_BYTES: u64 = 8 * 1024 * 1024;

/// Engine-wide configuration.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Listen port advertised to the swarm / DHT.
    pub listen_port: u16,
    /// Disk cache budget.
    pub cache_bytes: u64,
    /// DHT enabled.
    pub dht_enabled: bool,
    /// Global upload limit in bytes/second across all torrents (0 = unlimited).
    pub global_upload_limit_bps: u64,
    /// Global download limit in bytes/second across all torrents (0 = unlimited).
    pub global_download_limit_bps: u64,
    /// Hard cap on total open peer connections (all torrents).
    pub global_max_connections: usize,
    /// Hard cap on connections from one IP address (anti-flood).
    pub max_connections_per_ip: u32,
    /// Try to open a NAT/firewall port mapping (NAT-PMP, falling back to
    /// UPnP IGD) for the listen port. Needs a host that reports a default
    /// gateway; UPnP additionally needs HTTP POST + a LAN IP.
    pub port_mapping: bool,
    /// Local Service Discovery (BEP-14): announce active swarms on the LAN
    /// and discover same-LAN peers. Off disables both the multicast
    /// announce and the dedicated 6771 receive socket.
    pub lsd_enabled: bool,
    /// LSD announce interval (ms, mechanism 4). One infohash per interval,
    /// round-robin over active torrents. Clamped to a hard floor
    /// ([`crate::lsd::LSD_INTERVAL_MIN_MS`]) so a config can never turn the
    /// LAN broadcast into a storm. 60_000 matches BEP-14's once-per-minute
    /// rule (~5 min per torrent with 5 active torrents).
    pub lsd_interval_ms: u64,
    /// Piece-verification worker threads. `0` = auto-detect under `std`
    /// (one per core minus one, capped at 8) and inline under `no_std`.
    /// Saturation falls back to inline hashing. Explicit counts are capped at 32.
    pub verify_workers: usize,
    /// SOCKS5 proxy for anonymous operation (Tor / I2P). When set, the
    /// engine runs **outbound-only**: no inbound connections, no DHT, no
    /// UDP trackers, no port mapping, and the advertised listen port is 0.
    pub proxy: Option<ProxyConfig>,
    /// Deadline (ms) for a TCP connect to complete. A dead proxy or a host
    /// that never reports connect completion must not hold a connection
    /// slot forever.
    pub connect_timeout_ms: u64,
    /// Per-torrent defaults.
    pub session: SessionConfig,
    /// Optional node identity (Ed25519 seed, 32 bytes) for
    /// proof-of-download receipts. `None` = mint a fresh one at
    /// construction (and persist it via [`Engine::save_state`]).
    pub node_secret: Option<[u8; 32]>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        EngineConfig {
            listen_port: DEFAULT_PORT,
            cache_bytes: crate::consts::DEFAULT_CACHE_BYTES,
            dht_enabled: true,
            global_upload_limit_bps: 0,
            global_download_limit_bps: 0,
            global_max_connections: 512,
            max_connections_per_ip: 8,
            port_mapping: false,
            lsd_enabled: true,
            lsd_interval_ms: crate::lsd::LSD_INTERVAL_MS,
            verify_workers: 0,
            proxy: None,
            connect_timeout_ms: 30_000,
            session: SessionConfig::default(),
            node_secret: None,
        }
    }
}

/// How often the engine retries DHT bootstrap while the routing table is
/// still tiny. Fast retry keeps the DHT searching from app launch and
/// recovers quickly if the table is ever evicted.
const BOOTSTRAP_RETRY_MS: u64 = 5_000;

/// Re-bootstrap while the routing table has fewer than this many nodes.
///
/// A table that only ever reached 1 node (e.g. a single ZERO placeholder
/// whose ping was dropped) would otherwise NEVER re-run
/// [`Engine::bootstrap_dht`] — the guard only fired at exactly `size()==0`.
/// The seeds the async DNS resolver has since produced would sit unused in
/// `dht_seeds` and the DHT would stay dormant forever, which surfaces as
/// "magnet stuck at metadata while qBittorrent succeeds" (DHT is the main
/// peer-discovery source for trackers-less magnets). A small-table
/// threshold re-injects the resolved seeds every retry window until the
/// bootstrap pings snowball the table past the threshold.
const DHT_REBOOTSTRAP_THRESHOLD: usize = 8;

/// Snapshot of engine-wide counters, surfaced to the UI (qBittorrent-style
/// stats dialog). Every field is a real counter — nothing is fabricated.
#[derive(Debug, Clone, Copy, Default)]
pub struct EngineStats {
    /// Disk-cache counters (read hits, read/write ops, …).
    pub cache: crate::disk_cache::CacheStats,
    /// Total bytes buffered in the disk cache (dirty + clean).
    pub cache_bytes: u64,
    /// Disk-cache byte budget.
    pub cache_budget: u64,
    /// Bytes in the clean read-through LRU.
    pub cache_clean: u64,
    /// Clean read-through LRU budget (for the read-overload ratio).
    pub cache_clean_budget: u64,
    /// Dirty blocks awaiting flush (write-back queue depth).
    pub cache_dirty_entries: usize,
    /// Payload capacity held by verification workers and their queues.
    pub verification_bytes: u64,
    /// Payload capacity held by piece assembly and awaiting verifier submission.
    pub assembly_bytes: u64,
    /// Payload bytes received but discarded this session.
    pub discarded_bytes: u64,
    /// Live peer connections across all sessions (non-Closed).
    pub connected_peers: usize,
}

/// The engine. Generic over the host.
pub struct Engine<H: Host> {
    /// Host.
    pub host: H,
    /// Config.
    pub cfg: EngineConfig,
    peer_id: [u8; 20],
    /// Node identity (Ed25519 seed) for proof-of-download receipts.
    node_secret: [u8; 32],
    sessions: BTreeMap<InfoHash, TorrentSession>,
    conn_owner: BTreeMap<ConnId, InfoHash>,
    cache: DiskCache,
    dht: Option<Dht>,
    events: Vec<EngineEvent>,
    udp_open: bool,
    /// A UDP open attempt failed; DHT/UDP-trackers have been disabled.
    udp_failed: bool,
    /// Last time a (re-)bootstrap of the DHT was attempted (ms).
    last_bootstrap_at: u64,
    /// Resolved DHT bootstrap seed endpoints (cached — DNS is never repeated
    /// once it succeeds, so a slow resolver cannot stall the engine loop).
    dht_seeds: Vec<NetAddr>,
    /// DHT routers using the host's polling resolver.
    dht_dns_poll: Vec<(String, u16)>,
    next_dns_poll: u64,
    /// Last time async DHT seed resolution was (re-)kicked (ms).
    dht_resolve_kicked_at: u64,
    dht_unresolved_since: Option<u64>,
    /// Whether the "no DHT router resolvable" notice was already emitted.
    dht_no_seed_emitted: bool,
    /// Connections still establishing (outbound).
    connecting: Vec<ConnId>,
    /// TCP probes paired with pending outbound uTP handles. None means the
    /// TCP attempt already failed while the UDP path is still viable.
    tcp_probes: BTreeMap<ConnId, Option<ConnId>>,
    /// Inbound connections whose handshake has not revealed an infohash.
    inbound: BTreeMap<ConnId, InboundPeer>,
    /// Active SOCKS5 handshakes on outbound connections (proxy mode only).
    socks: BTreeMap<ConnId, Socks5Client>,
    /// Intended peer endpoint for each outbound connection in proxy mode.
    socks_target: BTreeMap<ConnId, SocksTarget>,
    /// Absolute deadline (ms) by which each outbound TCP connect must
    /// complete; enforced in `drive_tcp`.
    connect_deadline: BTreeMap<ConnId, u64>,
    last_cache_flush: u64,
    /// Global upload rate bucket.
    global_up: TokenBucket,
    /// Global download rate bucket.
    global_down: TokenBucket,
    last_download_turn: Option<InfoHash>,
    last_upload_turn: Option<ConnId>,
    /// Port mapping (NAT-PMP / UPnP IGD), when enabled.
    portmap: Option<PortMapManager>,
    /// Last reported port-map phase (for change events).
    last_pm_phase: PortMapPhase,
    /// Local Service Discovery (BEP-14) announce scheduler.
    lsd: crate::lsd::LsdScheduler,
    /// Last unicast LSD reply per source address (mechanism 4,
    /// anti-amplification): we answer a neighbour's `BT-SEARCH` at most once
    /// per [`crate::lsd::LSD_REPLY_GAP_MS`], so a spoofed-source flood
    /// cannot turn us into a multicast reflector.
    lsd_last_reply: BTreeMap<crate::platform::NetAddr, u64>,
    /// The last active-torrent set we announced. When it changes (a torrent
    /// started or just completed), all active hashes are announced
    /// immediately (bounded burst) so LAN neighbours find the new seed
    /// within seconds instead of waiting for the round-robin.
    lsd_last_active: Vec<[u8; 20]>,
    /// LSD (BEP-14) diagnostics: announces multicast out, BT-SEARCH
    /// datagrams received, peers discovered via LSD. Surfaces in the
    /// snapshot so LAN discovery is verifiable (not a black box).
    lsd_sent: u64,
    lsd_received: u64,
    lsd_discovered: u64,
    /// Wall-clock (ms) of the last valid LAN announce received. Drives the
    /// **LAN-aware adaptive pacing**: while a neighbour is live the LSD
    /// round-robin runs at [`crate::lsd::LSD_ACTIVE_INTERVAL_MS`], so a
    /// freshly-added torrent reaches the listening neighbour within
    /// seconds; a quiet LAN falls back to the configured interval.
    lsd_last_recv_at: u64,
    /// LAN sources promoted into the DHT routing table (addr → last
    /// promotion time). **Discover → route**: a valid LSD announce proves
    /// the source is a live BT node on our LAN, so it becomes a DHT
    /// neighbour (low-latency, high-uptime) — a real discovery win on
    /// networks where the public bootstrap routers are slow or blocked.
    /// Bounded and TTL'd ([`crate::lsd::LSD_NEIGHBOR_WINDOW_MS`]) so a
    /// chatty neighbour cannot bloat the table.
    lsd_dht_promoted: BTreeMap<crate::platform::NetAddr, u64>,
    /// Last time a spontaneous `find_node` (bucket refresh) was started.
    last_dht_find_node: u64,
    /// Counter for deriving refresh targets (cheap deterministic random).
    dht_refresh_serial: u64,
    /// Piece-verification worker pool (real threads under `std`; `None`
    /// means inline verification).
    verify_pool: Option<VerifyPool>,
    #[cfg(feature = "libp2p")]
    discovery: Option<alloc::boxed::Box<discovery::Discovery>>,
    /// BEP-29 uTP transport — shares the UDP socket with DHT/LSD.
    utp: crate::utp::UtpManager,
}

/// An inbound connection before we know its infohash.
struct InboundPeer {
    addr: NetAddr,
    buf: Vec<u8>,
    deadline: u64,
}

impl<H: Host> Engine<H> {
    /// Cap on unhandshaken inbound connections (flood bound).
    const MAX_INBOUND: usize = 1024;
    /// Cap on buffered bytes per unhandshaken inbound connection.
    const MAX_INBOUND_BUF: usize = 64 * 1024;

    /// Create the engine; seeds entropy from the host.
    ///
    /// When [`EngineConfig::proxy`] is set, the engine immediately applies
    /// anonymity hardening: DHT, port mapping and the UDP socket are
    /// disabled and inbound connections are rejected — the configuration
    /// the caller sees afterwards reflects that.
    pub fn new(host: H, mut cfg: EngineConfig) -> Self {
        if cfg.proxy.is_some() {
            cfg.dht_enabled = false;
            cfg.port_mapping = false;
        }
        let mut seed = [0u8; 32];
        let mut h = host;
        let now = h.now_ms();
        h.fill_random(&mut seed);
        let mut rng = Rng::from_seed(seed);
        let peer_id = crate::peer_id::generate(&mut rng);
        let node_secret = cfg.node_secret.unwrap_or_else(|| {
            let mut k = [0u8; 32];
            rng.fill(&mut k);
            k
        });
        let mut lsd_cookie = [0u8; 8];
        rng.fill(&mut lsd_cookie);
        let dht = if cfg.dht_enabled {
            let id = NodeId::random(&mut rng);
            Some(Dht::new(id, cfg.listen_port, &mut rng))
        } else {
            None
        };
        // Upload bucket uses the tolerance-tight burst (any 1 s window stays
        // within `limit × (1 + tol)`); the download bucket keeps the classic
        // burst so a fresh download can legitimately fill the pipe.
        let global_up = TokenBucket::new_upload(cfg.global_upload_limit_bps, now);
        let global_down = TokenBucket::new(cfg.global_download_limit_bps, now);
        let portmap = if cfg.port_mapping {
            let pc = PortMapConfig {
                enabled: true,
                udp_port: cfg.listen_port,
                tcp_port: cfg.listen_port,
                ..Default::default()
            };
            Some(PortMapManager::new(pc))
        } else {
            None
        };
        let verify_pool = {
            #[cfg(feature = "std")]
            {
                let workers = if cfg.verify_workers == 0 {
                    std::thread::available_parallelism()
                        .map(|n| n.get().saturating_sub(1))
                        .unwrap_or(1)
                        .clamp(1, 8)
                } else {
                    cfg.verify_workers
                };
                Some(VerifyPool::with_budget(
                    workers,
                    cfg.cache_bytes.clamp(1 << 20, 64 << 20),
                ))
            }
            #[cfg(not(feature = "std"))]
            {
                None
            }
        };
        let lsd_interval = cfg.lsd_interval_ms;
        Engine {
            host: h,
            peer_id,
            node_secret,
            sessions: BTreeMap::new(),
            conn_owner: BTreeMap::new(),
            cache: DiskCache::new(cfg.cache_bytes),
            cfg,
            dht,
            events: Vec::new(),
            udp_open: false,
            udp_failed: false,
            last_bootstrap_at: 0,
            dht_seeds: Vec::new(),
            dht_dns_poll: Vec::new(),
            next_dns_poll: 0,
            dht_resolve_kicked_at: 0,
            dht_unresolved_since: None,
            dht_no_seed_emitted: false,
            connecting: Vec::new(),
            tcp_probes: BTreeMap::new(),
            inbound: BTreeMap::new(),
            socks: BTreeMap::new(),
            socks_target: BTreeMap::new(),
            connect_deadline: BTreeMap::new(),
            last_cache_flush: 0,
            global_up,
            global_down,
            last_download_turn: None,
            last_upload_turn: None,
            portmap,
            last_pm_phase: PortMapPhase::Idle,
            lsd: crate::lsd::LsdScheduler::new(lsd_cookie, now, lsd_interval),
            lsd_last_reply: BTreeMap::new(),
            lsd_last_active: Vec::new(),
            lsd_sent: 0,
            lsd_received: 0,
            lsd_discovered: 0,
            lsd_last_recv_at: 0,
            lsd_dht_promoted: BTreeMap::new(),
            last_dht_find_node: now,
            dht_refresh_serial: 0,
            verify_pool,
            #[cfg(feature = "libp2p")]
            discovery: None,
            utp: crate::utp::UtpManager::new(),
        }
    }

    /// Our peer id.
    pub fn peer_id(&self) -> &[u8; 20] {
        &self.peer_id
    }

    /// The DHT (for inspection).
    pub fn dht(&self) -> Option<&Dht> {
        self.dht.as_ref()
    }

    /// The externally-confirmed DHT address (BEP-42): `(ip16, udp_port)`; port is 0 until confirmed.
    pub fn dht_external(&self) -> Option<([u8; 16], u16)> {
        let d = self.dht.as_ref()?;
        let ip = d.confirmed_external_ip()?;
        Some((ip, d.confirmed_external_port().unwrap_or(0)))
    }

    /// Number of active torrents.
    pub fn torrent_count(&self) -> usize {
        self.sessions.len()
    }

    /// Add a torrent from `.torrent` bytes.
    pub fn add_torrent(&mut self, data: &[u8], save_dir: &str) -> Result<InfoHash> {
        let torrent = Torrent::from_bytes(data)?;
        self.add_torrent_obj(torrent, save_dir)
    }

    /// Add a torrent from a parsed object.
    pub fn add_torrent_obj(&mut self, torrent: Torrent, save_dir: &str) -> Result<InfoHash> {
        let hash = torrent.info_hash;
        if self.sessions.contains_key(&hash) {
            return Err(Error::InvalidInput);
        }
        let mut cfg = self.cfg.session.clone();
        cfg.save_dir = String::from(save_dir);
        cfg.proxy = self.cfg.proxy.clone();
        cfg.listen_port = self.cfg.listen_port;
        let session = TorrentSession::from_torrent(torrent, cfg, self.host.now_ms())?;
        self.sessions.insert(hash, session);
        Ok(hash)
    }

    /// Add a magnet or TypeBit URI. Metadata is fetched after `start`.
    pub fn add_magnet(&mut self, uri: &str, save_dir: &str) -> Result<InfoHash> {
        let (magnet, native) = Magnet::parse_link(uri)?;
        self.add_parsed_link(magnet, native, save_dir)
    }

    /// Add a torrent link, including Thunder, QQDL and FlashGet wrappers.
    /// TypeBit links omit built-in trackers. Explicit trackers are retained.
    pub fn add_link(&mut self, uri: &str, save_dir: &str) -> Result<InfoHash> {
        let (magnet, native) = crate::links::torrent_link(uri)?;
        self.add_parsed_link(magnet, native, save_dir)
    }

    fn add_parsed_link(
        &mut self,
        magnet: Magnet,
        native: bool,
        save_dir: &str,
    ) -> Result<InfoHash> {
        let hash = magnet.info_hash.ok_or(Error::Magnet)?;
        if self.sessions.contains_key(&hash) {
            return Err(Error::InvalidInput);
        }
        let mut cfg = self.cfg.session.clone();
        cfg.use_default_trackers &= !native;
        cfg.save_dir = String::from(save_dir);
        cfg.proxy = self.cfg.proxy.clone();
        cfg.listen_port = self.cfg.listen_port;
        let session = TorrentSession::from_magnet(&magnet, cfg, self.host.now_ms())?;
        self.sessions.insert(hash, session);
        Ok(hash)
    }

    /// Share a public torrent without exposing tracker credentials, file
    /// names or local addresses. Requires resolved, non-private metadata.
    pub fn typebit_uri(&self, hash: &InfoHash) -> Result<String> {
        let torrent = self.metainfo(hash).ok_or(Error::NotFound)?;
        if torrent.private {
            return Err(Error::NotSupported);
        }
        Ok(hash.to_typebit_uri())
    }

    /// Start a torrent.
    pub fn start(&mut self, hash: &InfoHash) -> Result<()> {
        let now = self.host.now_ms();
        self.start_udp_if_needed(now);
        let mut ctx = SessionCtx {
            host: &mut self.host,
            cache: &mut self.cache,
            peer_id: self.peer_id,
            port: self.cfg.listen_port,
            now,
            dht: self.dht.as_mut(),
            events: &mut self.events,
        };
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        s.start(&mut ctx)?;
        // LSD presence is announced by `announce_lsd` on the next tick: the
        // active-set-change burst fires immediately when this torrent enters
        // the active set, so no eager send here (it would duplicate the v4
        // half of the burst).
        if self
            .dht
            .as_ref()
            .map(|d| d.table().real_size() == 0)
            .unwrap_or(false)
        {
            self.bootstrap_dht(now);
        }
        Ok(())
    }

    /// Collect resolved DHT bootstrap seeds without ever blocking the engine
    /// on DNS. Async-capable hosts resolve on their own thread (results are
    /// drained here every tick); hosts without the async seam fall back to
    /// the blocking resolver, bounded to the bootstrapping path only.
    fn collect_dht_seeds(&mut self, now: u64) {
        let resolved = self.host.take_resolved_hosts();
        for (_, _, addr) in resolved {
            if !self.dht_seeds.contains(&addr) {
                self.dht_seeds.push(addr);
            }
        }
        if self.dht_seeds.is_empty()
            && (self.dht_resolve_kicked_at == 0
                || now.saturating_sub(self.dht_resolve_kicked_at) >= BOOTSTRAP_RETRY_MS)
        {
            self.dht_resolve_kicked_at = now.max(1);
            self.dht_unresolved_since.get_or_insert(now);
            for (host, port) in crate::consts::DHT_BOOTSTRAP {
                if !self.host.resolve_host_async(host, *port)
                    && !self
                        .dht_dns_poll
                        .iter()
                        .any(|(h, p)| h == host && p == port)
                {
                    self.dht_dns_poll.push((String::from(*host), *port));
                }
            }
        }
        if !self.dht_dns_poll.is_empty() && now >= self.next_dns_poll {
            self.next_dns_poll = now.saturating_add(100);
            self.dht_dns_poll
                .retain(|(host, port)| match self.host.poll_resolve(host, *port) {
                    Err(Error::WouldBlock) => true,
                    Ok(addrs) => {
                        for addr in addrs {
                            if !self.dht_seeds.contains(&addr) {
                                self.dht_seeds.push(addr);
                            }
                        }
                        false
                    }
                    Err(_) => false,
                });
        }
        if !self.dht_seeds.is_empty() {
            self.dht_no_seed_emitted = false;
            self.dht_unresolved_since = None;
        }
    }

    /// Resolve bootstrap routers and request contacts with `find_node`.
    fn bootstrap_dht(&mut self, now: u64) {
        self.last_bootstrap_at = now;
        self.collect_dht_seeds(now);
        let Some(dht) = self.dht.as_mut() else {
            return;
        };
        if !self.dht_seeds.is_empty() {
            dht.bootstrap(&self.dht_seeds, now);
            self.dht_no_seed_emitted = false;
        } else if !self.dht_no_seed_emitted
            && self
                .dht_unresolved_since
                .is_some_and(|start| now.saturating_sub(start) >= 10_000)
        {
            self.dht_no_seed_emitted = true;
            self.host.log(
                LogLevel::Warn,
                "DHT bootstrap: no router hostname resolvable",
            );
            self.events.push(EngineEvent::Error {
                code: 1,
                detail: "dht_no_seeds",
            });
        }
    }

    /// Pause a torrent.
    pub fn pause(&mut self, hash: &InfoHash) {
        let now = self.host.now_ms();
        let mut ctx = SessionCtx {
            host: &mut self.host,
            cache: &mut self.cache,
            peer_id: self.peer_id,
            port: self.cfg.listen_port,
            now,
            dht: self.dht.as_mut(),
            events: &mut self.events,
        };
        if let Some(s) = self.sessions.get_mut(hash) {
            s.pause(&mut ctx);
        }
    }

    /// Resume a paused torrent.
    pub fn resume(&mut self, hash: &InfoHash) {
        let now = self.host.now_ms();
        let mut ctx = SessionCtx {
            host: &mut self.host,
            cache: &mut self.cache,
            peer_id: self.peer_id,
            port: self.cfg.listen_port,
            now,
            dht: self.dht.as_mut(),
            events: &mut self.events,
        };
        if let Some(s) = self.sessions.get_mut(hash) {
            s.resume(&mut ctx);
        }
    }

    /// Stop and remove a torrent.
    pub fn remove_torrent(&mut self, hash: &InfoHash) -> Result<()> {
        let now = self.host.now_ms();
        let mut ctx = SessionCtx {
            host: &mut self.host,
            cache: &mut self.cache,
            peer_id: self.peer_id,
            port: self.cfg.listen_port,
            now,
            dht: self.dht.as_mut(),
            events: &mut self.events,
        };
        self.sessions
            .get_mut(hash)
            .ok_or(Error::NotFound)?
            .stop(&mut ctx)?;
        self.sessions.remove(hash);
        #[cfg(feature = "libp2p")]
        self.untrack_libp2p(hash);
        let conns: Vec<ConnId> = self
            .conn_owner
            .iter()
            .filter(|(_, h)| *h == hash)
            .map(|(c, _)| *c)
            .collect();
        for c in conns {
            self.close_probe(c);
            self.socks.remove(&c);
            self.socks_target.remove(&c);
            self.connect_deadline.remove(&c);
            self.stream_close(c);
            self.conn_owner.remove(&c);
        }
        Ok(())
    }

    /// Synchronously verify existing files and return the number of matching pieces.
    /// Running sessions pause during disk I/O and resume after a successful scan.
    /// A host must implement `disk_open_read`. `WouldBlock` means outstanding hash jobs must finish first.
    pub fn recheck(&mut self, hash: &InfoHash) -> Result<u32> {
        let now = self.host.now_ms();
        self.sessions
            .get_mut(hash)
            .ok_or(Error::NotFound)?
            .recheck(&mut SessionCtx {
                host: &mut self.host,
                cache: &mut self.cache,
                peer_id: self.peer_id,
                port: self.cfg.listen_port,
                now,
                dht: self.dht.as_mut(),
                events: &mut self.events,
            })
    }

    /// Current state of a loaded torrent, including a failed run.
    pub fn session_status(&self, hash: &InfoHash) -> Option<crate::session::SessionStatus> {
        self.sessions.get(hash).map(|s| s.status)
    }

    /// Progress of a torrent (0..=1).
    pub fn progress(&self, hash: &InfoHash) -> f64 {
        self.sessions.get(hash).map(|s| s.progress()).unwrap_or(0.0)
    }

    /// Bytes downloaded.
    pub fn downloaded(&self, hash: &InfoHash) -> u64 {
        self.sessions
            .get(hash)
            .map(|s| s.downloaded_bytes)
            .unwrap_or(0)
    }

    /// Bytes uploaded for a torrent.
    pub fn uploaded(&self, hash: &InfoHash) -> u64 {
        self.sessions
            .get(hash)
            .map(|s| s.uploaded_bytes)
            .unwrap_or(0)
    }

    /// Whether all selected pieces are verified, including when paused or stopped.
    pub fn is_complete(&self, hash: &InfoHash) -> bool {
        self.sessions
            .get(hash)
            .is_some_and(TorrentSession::selection_complete)
    }

    // ---------- task management ----------

    /// Manually add a tracker URL to a torrent. Returns whether it was added.
    pub fn add_tracker(&mut self, hash: &InfoHash, url: &str) -> Result<bool> {
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        Ok(s.add_tracker(url))
    }

    /// Manually remove a tracker URL from a torrent.
    pub fn remove_tracker(&mut self, hash: &InfoHash, url: &str) -> Result<bool> {
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        Ok(s.remove_tracker(url))
    }

    /// Current tracker URLs of a torrent.
    pub fn trackers(&self, hash: &InfoHash) -> Option<Vec<String>> {
        self.sessions.get(hash).map(|s| s.tracker_urls())
    }

    /// Set the priority of one file in a torrent (selective download).
    pub fn set_file_priority(
        &mut self,
        hash: &InfoHash,
        file: u32,
        prio: FilePriority,
    ) -> Result<()> {
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        s.set_file_priority(file, prio)
    }

    /// Atomically replace the per-file priorities of a torrent and release
    /// any two-phase magnet hold.
    pub fn set_file_priorities(
        &mut self,
        hash: &InfoHash,
        priorities: &[FilePriority],
    ) -> Result<()> {
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        s.set_file_priorities(priorities)
    }

    /// Two-phase magnet support: hold off data downloads until per-file
    /// priorities are committed.
    pub fn set_hold_data(&mut self, hash: &InfoHash, hold: bool) -> Result<()> {
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        s.set_hold_data(hold);
        Ok(())
    }

    /// Whether a torrent session is currently holding off data downloads.
    pub fn holding_data(&self, hash: &InfoHash) -> Option<bool> {
        self.sessions.get(hash).map(|s| s.holding_data())
    }

    /// Priority of one file in a torrent.
    pub fn file_priority(&self, hash: &InfoHash, file: u32) -> Option<FilePriority> {
        self.sessions.get(hash).map(|s| s.file_priority(file))
    }

    /// Per-file priorities of a torrent.
    pub fn file_priorities(&self, hash: &InfoHash) -> Option<Vec<FilePriority>> {
        self.sessions
            .get(hash)
            .map(|s| s.file_priorities().to_vec())
    }

    /// Change the global upload/download limits (bytes/second; 0 = unlimited).
    pub fn set_global_limits(&mut self, down_bps: u64, up_bps: u64) {
        self.cfg.global_download_limit_bps = down_bps;
        self.cfg.global_upload_limit_bps = up_bps;
        let now = self.host.now_ms();
        self.global_down.set_rate(down_bps, now);
        self.global_up.set_rate(up_bps, now);
    }

    /// Change the per-task upload/download limits of one torrent.
    pub fn set_session_limits(
        &mut self,
        hash: &InfoHash,
        down_bps: u64,
        up_bps: u64,
    ) -> Result<()> {
        let now = self.host.now_ms();
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        s.set_upload_limit(up_bps, now);
        s.set_download_limit(down_bps, now);
        Ok(())
    }

    /// Add several `.torrent` blobs at once; each item gets its own result
    /// (a failure in one item never aborts the batch).
    pub fn add_torrents_batch(&mut self, items: &[(&[u8], &str)]) -> Vec<Result<InfoHash>> {
        items
            .iter()
            .map(|(data, dir)| self.add_torrent(data, dir))
            .collect()
    }

    /// Add several magnet links at once; each item gets its own result.
    pub fn add_magnets_batch(&mut self, items: &[(&str, &str)]) -> Vec<Result<InfoHash>> {
        items
            .iter()
            .map(|(uri, dir)| self.add_magnet(uri, dir))
            .collect()
    }

    /// Restore persisted per-torrent state onto an already re-added session
    /// (verified pieces, file priorities, per-task rate limits and reputation).
    /// The host re-adds torrents or magnets first, then calls this for
    /// each entry of a previously saved [`crate::state::SessionState`].
    pub fn restore_torrent(
        &mut self,
        hash: &InfoHash,
        st: &crate::state::TorrentState,
    ) -> Result<()> {
        let now = self.host.now_ms();
        if st.info_hash != hash.as_bytes() {
            return Err(Error::HashMismatch);
        }
        let s = self.sessions.get(hash).ok_or(Error::NotFound)?;
        if s.status != crate::session::SessionStatus::Stopped
            && s.status != crate::session::SessionStatus::Paused
        {
            return Err(Error::InvalidInput);
        }
        if s.torrent.is_none() && !st.info_raw.is_empty() {
            let layers = st
                .piece_layers
                .iter()
                .map(|(root, hashes)| (InfoHash::v2(*root), hashes.clone()))
                .collect();
            self.install_parsed_metadata(
                hash,
                crate::metainfo::Torrent::from_info_and_layers(&st.info_raw, layers, Some(*hash))?,
            )?;
        }
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        s.apply_saved_state(
            &st.have,
            &st.partial,
            &st.file_priorities,
            st.upload_limit_bps,
            st.download_limit_bps,
            &st.reputation,
            now,
        )?;
        if st.paused {
            s.status = crate::session::SessionStatus::Paused;
        }
        Ok(())
    }

    /// Install previously-fetched metadata into a magnet session. This is
    /// the persistence path: the bridge stores the raw info dict when the
    /// metadata arrives and re-installs it on restart. For multi-piece v2
    /// files use `restore_torrent` with the saved piece layers.
    pub fn install_metadata(&mut self, hash: &InfoHash, info_raw: &[u8]) -> Result<()> {
        if info_raw.is_empty() {
            return Err(Error::InvalidInput);
        }
        let t = crate::metainfo::Torrent::from_info_and_layers(info_raw, Vec::new(), Some(*hash))?;
        self.install_parsed_metadata(hash, t)
    }

    fn install_parsed_metadata(
        &mut self,
        hash: &InfoHash,
        t: crate::metainfo::Torrent,
    ) -> Result<()> {
        if t.info_hash != *hash {
            return Err(Error::HashMismatch);
        }
        let now = self.host.now_ms();
        let s = self.sessions.get_mut(hash).ok_or(Error::NotFound)?;
        if s.torrent.is_some() {
            return Ok(()); // already has metadata
        }
        let mut ctx = SessionCtx {
            host: &mut self.host,
            cache: &mut self.cache,
            peer_id: self.peer_id,
            port: self.cfg.listen_port,
            now,
            dht: self.dht.as_mut(),
            events: &mut self.events,
        };
        s.install_torrent(t, &mut ctx)
    }

    /// Best-effort removal of the active NAT/firewall port mapping.
    pub fn stop_port_mapping(&mut self) {
        if let Some(pm) = self.portmap.as_mut() {
            let now = self.host.now_ms();
            pm.unmap(now);
        }
    }

    /// Live UPnP/NAT-PMP port-mapping status (phase + granted external
    /// port), for hosts to surface in their UI. `None` when disabled.
    pub fn port_mapping_status(&self) -> Option<crate::portmap::PortMapStatus> {
        self.portmap.as_ref().map(|pm| pm.status())
    }

    /// Drain engine events (call frequently).
    pub fn take_events(&mut self) -> Vec<EngineEvent> {
        core::mem::take(&mut self.events)
    }

    /// Feed a completed inbound TCP connection.
    pub fn on_inbound_connection(&mut self, conn: ConnId, addr: NetAddr) {
        // connection flood bounds (global + per-IP)
        let total = self.open_connections();
        if self.cfg.proxy.is_some()
            || total >= self.cfg.global_max_connections
            || self.ip_count(&addr) >= self.cfg.max_connections_per_ip
            || self.inbound.len() >= Self::MAX_INBOUND
        {
            if crate::utp::is_utp_handle(conn) {
                self.utp.discard(conn);
            } else {
                self.host.tcp_close(conn);
            }
            return;
        }
        self.inbound.insert(
            conn,
            InboundPeer {
                addr,
                buf: Vec::new(),
                deadline: self
                    .host
                    .now_ms()
                    .saturating_add(self.cfg.connect_timeout_ms),
            },
        );
    }

    /// 16-byte key for an address (IPv4 normalized into the leading 4 bytes).
    fn ip_key(addr: &NetAddr) -> [u8; 16] {
        match *addr {
            NetAddr::V4(ip, _) => {
                let mut k = [0u8; 16];
                k[..4].copy_from_slice(&ip);
                k
            }
            NetAddr::V6(ip, _) => ip,
        }
    }

    /// Count of open connections (session peers + pending inbound) sharing
    /// the IP of `addr`. Derived each call, so it can never drift.
    fn ip_count(&self, addr: &NetAddr) -> u32 {
        let key = Self::ip_key(addr);
        let mut n = 0u32;
        for s in self.sessions.values() {
            for p in s.peers.values() {
                if Self::ip_key(&p.addr) == key {
                    n += 1;
                    n += u32::from(self.tcp_probes.get(&p.id).is_some_and(Option::is_some));
                }
            }
        }
        for ib in self.inbound.values() {
            if Self::ip_key(&ib.addr) == key {
                n += 1;
            }
        }
        n
    }

    fn ensure_udp(&mut self, now: u64) -> Result<()> {
        if self.cfg.proxy.is_some() {
            return Ok(());
        }
        if !self.udp_open {
            self.host.udp_open(self.cfg.listen_port)?;
            self.udp_open = true;
            // LSD (BEP-14) needs multicast membership so LAN announces
            // reach us; failure to join is best-effort (still announce out).
            if self.cfg.lsd_enabled {
                let _ = self.host.udp_join_multicast(crate::lsd::LSD_GROUP_V4);
                let _ = self.host.udp_join_multicast(crate::lsd::LSD_GROUP_V6);
                // BEP-14 datagrams arrive on the FIXED multicast port 6771,
                // but the shared UDP socket is bound to the BT listen port
                // and can NEVER receive them — LSD must listen on 6771 too.
                // Open a dedicated LSD socket and join the groups on it;
                // otherwise LAN discovery only half-works (we announce out
                // but never hear our neighbours). All best-effort.
                let _ = self.host.udp_open_lsd(crate::lsd::LSD_PORT);
                let _ = self.host.udp_join_multicast_lsd(crate::lsd::LSD_GROUP_V4);
                let _ = self.host.udp_join_multicast_lsd(crate::lsd::LSD_GROUP_V6);
            }
        }
        let _ = now;
        Ok(())
    }

    /// Whether the engine currently needs a UDP socket: DHT enabled, port
    /// mapping, any live UDP tracker across the sessions, or active torrents
    /// (LSD needs the socket to announce/receive on the LAN). In proxy mode
    /// the socket is never opened (outbound-only).
    fn wants_udp(&self) -> bool {
        if self.cfg.proxy.is_some() {
            return false;
        }
        if self.cfg.dht_enabled || self.cfg.port_mapping {
            return true;
        }
        if self.sessions.values().any(|s| s.is_active()) {
            return true;
        }
        self.sessions.values().any(|s| {
            s.trackers
                .iter()
                .any(|t| t.kind == TrackerKind::Udp && t.fails < 3)
        })
    }

    /// Open the UDP socket when it is actually needed. A failure here is
    /// **not fatal** to torrents: the engine degrades to HTTP-tracker-only
    /// operation (DHT and UDP trackers are disabled) and emits an
    /// [`EngineEvent::Error`] so the host knows exactly why, instead of
    /// surfacing a bare `-1`. Torrents with HTTP trackers keep working
    /// without any UDP socket.
    fn start_udp_if_needed(&mut self, now: u64) {
        if self.cfg.proxy.is_some() || self.udp_open || self.udp_failed {
            return;
        }
        if !self.wants_udp() {
            return;
        }
        if self.ensure_udp(now).is_err() {
            self.udp_failed = true;
            self.dht = None;
            self.cfg.dht_enabled = false;
            for s in self.sessions.values_mut() {
                for t in s.trackers.iter_mut() {
                    if t.kind == TrackerKind::Udp {
                        t.fails = t.fails.saturating_add(1).max(3);
                        if t.failure.is_none() {
                            t.failure = Some(String::from("udp unavailable"));
                        }
                    }
                }
            }
            self.host.log(
                LogLevel::Error,
                "udp_open failed: DHT and UDP trackers disabled; HTTP trackers still work",
            );
            self.events.push(EngineEvent::Error {
                code: 0,
                detail: "udp_open_failed",
            });
        }
    }

    // ---------- main tick ----------

    /// Advance the whole engine. Call on a fixed cadence.
    pub fn tick(&mut self) -> Result<()> {
        let now = self.host.now_ms();
        #[cfg(feature = "libp2p")]
        if self.cfg.proxy.is_some() {
            self.discovery = None;
        } else if let Some(d) = &mut self.discovery {
            d.drive(&mut self.sessions, now);
        }
        for _ in 0..16 {
            match self.host.tcp_accept() {
                Ok((conn, addr)) => self.on_inbound_connection(conn, addr),
                Err(Error::WouldBlock | Error::NotSupported) => break,
                Err(err) => return Err(err),
            }
        }
        self.start_udp_if_needed(now);
        let stale: Vec<ConnId> = self
            .conn_owner
            .iter()
            .filter(|(c, h)| {
                self.sessions
                    .get(h)
                    .map(|s| !s.peers.contains_key(c))
                    .unwrap_or(true)
            })
            .map(|(c, _)| *c)
            .collect();
        for c in stale {
            self.close_probe(c);
            self.socks.remove(&c);
            self.socks_target.remove(&c);
            self.connect_deadline.remove(&c);
            self.conn_owner.remove(&c);
            self.stream_close(c);
        }
        if let Some(pm) = self.portmap.as_mut() {
            if pm.status().phase == PortMapPhase::Idle {
                pm.start(now);
            }
            pm.tick(&mut self.host, now);
            let phase = pm.status().phase;
            if phase != self.last_pm_phase {
                self.last_pm_phase = phase;
                let status = pm.status();
                self.events.push(EngineEvent::PortMapping {
                    phase: status.phase,
                    external_port: status.external_port,
                });
            }
        }
        // Global budget distribution. The OLD code pre-sliced the per-tick
        // allowance by the number of active torrents (`up_avail / active`),
        // which had two defects:
        //   1. under-utilization — an active torrent with nothing to send
        //      still reserved its share, so a lone downloader never reached
        //      the configured limit;
        //   2. burstiness — the whole (up to one-second) allowance was
        //      handed to a session at once, producing a burst-then-stall
        //      pattern instead of a steady stream at the limit.
        // Now the GLOBAL buckets are the single authority:
        //   * upload — every active session gets an unlimited per-tick
        //     allowance, and `pump_connection` caps each send against
        //     `global_up.available()` (tolerance-tight burst);
        //   * download — the engine refills ONE shared per-tick budget on
        //     the disk cache, and every session's `fill_pipeline` draws
        //     from the same counter (no per-session slice, no waste).
        let down_budget = self.global_down.available(now);
        self.cache.set_tick_down_budget(down_budget);
        for s in self.sessions.values_mut() {
            if s.is_active() {
                s.tick_up_allowance = u64::MAX;
                s.tick_down_remaining = u64::MAX;
            } else {
                s.tick_up_allowance = 0;
                s.tick_down_remaining = 0;
            }
        }
        self.drive_udp(now);
        for (conn, addr) in self.utp.take_accepted() {
            self.on_inbound_connection(conn, addr);
        }
        self.drive_tcp(now);
        let dht_refresh_ready = self
            .dht
            .as_ref()
            .map(|d| {
                let real = d.table().real_size();
                let interval = if real < 32 {
                    5_000
                } else if real < 128 {
                    15_000
                } else {
                    60_000
                };
                real > 0 && now.saturating_sub(self.last_dht_find_node) >= interval
            })
            .unwrap_or(false);
        let dht_refresh_targets = if dht_refresh_ready {
            let mut out = Vec::with_capacity(3);
            for _ in 0..3 {
                self.dht_refresh_serial = self.dht_refresh_serial.wrapping_add(1);
                out.push(crate::dht::NodeId(self.dht_refresh_target(now)));
            }
            out
        } else {
            Vec::new()
        };
        if let Some(dht) = self.dht.as_mut() {
            dht.tick(now);
            for (addr, payload) in dht.outgoing() {
                if let Err(e) = self.host.udp_send(&addr, &payload) {
                    self.host.log(
                        LogLevel::Debug,
                        &alloc::format!("dht udp_send to {} failed: {}", addr, e),
                    );
                }
            }
            if !dht_refresh_targets.is_empty() {
                self.last_dht_find_node = now;
                for target in dht_refresh_targets {
                    dht.find_node(target, now);
                }
            }
        }
        let had_seeds = !self.dht_seeds.is_empty();
        if self.dht.is_some() {
            self.collect_dht_seeds(now);
        }
        let needs_bootstrap = self
            .dht
            .as_ref()
            .map(|d| {
                d.table().real_size() < DHT_REBOOTSTRAP_THRESHOLD
                    && ((!had_seeds && !self.dht_seeds.is_empty())
                        || now.saturating_sub(self.last_bootstrap_at) >= BOOTSTRAP_RETRY_MS)
            })
            .unwrap_or(false);
        if needs_bootstrap {
            self.bootstrap_dht(now);
        }
        self.pump_http_jobs(now);
        let mut io_result = Ok(());
        let mut hashes: Vec<InfoHash> = self.sessions.keys().copied().collect();
        if let Some(last) = self.last_download_turn {
            let start = hashes.partition_point(|h| *h <= last);
            hashes.rotate_left(start);
        }
        for h in hashes {
            self.drive_connect_queue(h, now);
            let budget = self.cache.tick_down_budget();
            let mut ctx = SessionCtx {
                host: &mut self.host,
                cache: &mut self.cache,
                peer_id: self.peer_id,
                port: self.cfg.listen_port,
                now,
                dht: self.dht.as_mut(),
                events: &mut self.events,
            };
            if let Some(s) = self.sessions.get_mut(&h) {
                io_result = io_result.and(s.tick_checked(&mut ctx));
            }
            if self.cache.tick_down_budget() < budget {
                self.last_download_turn = Some(h);
            }
        }
        // Transmit after piece selection. A newly freed request slot can
        // send its replacement in the same tick as the arriving block.
        let mut writable: Vec<_> = self
            .conn_owner
            .iter()
            .filter_map(|(&conn, &hash)| {
                if self.connect_deadline.contains_key(&conn) || self.socks.contains_key(&conn) {
                    return None;
                }
                self.sessions
                    .get(&hash)?
                    .peers
                    .get(&conn)
                    .filter(|p| !p.out.is_empty())
                    .map(|_| (conn, hash))
            })
            .collect();
        if let Some(last) = self.last_upload_turn {
            let start = writable.partition_point(|(conn, _)| *conn <= last);
            writable.rotate_left(start);
        }
        for (conn, hash) in writable {
            if self.flush_connection(conn, hash, now) != 0 {
                self.last_upload_turn = Some(conn);
            }
        }
        if self.udp_open {
            self.utp.tick(&mut self.host, now.saturating_mul(1000));
            for conn in self.utp.take_reaped() {
                let was_connecting = self.connecting.contains(&conn);
                self.cleanup_utp_conn(conn, now, was_connecting);
            }
        }
        self.global_down
            .consume(down_budget - self.cache.tick_down_budget(), now);
        {
            let mut ctx = SessionCtx {
                host: &mut self.host,
                cache: &mut self.cache,
                peer_id: self.peer_id,
                port: self.cfg.listen_port,
                now,
                dht: self.dht.as_mut(),
                events: &mut self.events,
            };
            if let Some(pool) = &self.verify_pool {
                while let Some((generation, res)) = pool.poll_tagged() {
                    if let Some(s) = self.sessions.get_mut(&res.torrent) {
                        io_result = io_result.and(s.on_worker_verified(generation, res, &mut ctx));
                    }
                }
            }
            for s in self.sessions.values_mut() {
                for (piece, buf) in s.take_pending_verify() {
                    let buf = if let Some(pool) = &self.verify_pool {
                        match s.build_verify_job(piece, buf) {
                            (Some(job), _) => {
                                match pool.submit_for(job, &mut s.verify_generation) {
                                    Ok(()) => continue,
                                    Err(job) => job.data,
                                }
                            }
                            (None, buf) => buf,
                        }
                    } else {
                        buf
                    };
                    let (ok, data) = s.verify_inline(piece, buf);
                    io_result = io_result.and(s.on_verified(piece, ok, data, &mut ctx));
                }
            }
        }
        if now.saturating_sub(self.last_cache_flush) >= 1_000 {
            io_result = io_result.and(
                self.cache
                    .flush_bounded(&mut self.host, CACHE_FLUSH_BUDGET_BYTES)
                    .map(|_| ()),
            );
            self.last_cache_flush = now;
        }
        // LSD (BEP-14): announce one active torrent to the LAN per minute.
        self.announce_lsd(now);
        if let Some(dht) = self.dht.as_ref() {
            self.events
                .push(EngineEvent::DhtNodeCount(dht.table().size()));
        }
        io_result
    }

    fn drive_connect_queue(&mut self, hash: InfoHash, now: u64) {
        let Some(s) = self.sessions.get(&hash) else {
            return;
        };
        if s.connect_queue.is_empty()
            || !s.is_active()
            || s.peers.len() >= s.cfg.max_peers as usize
            || self.open_connections() >= self.cfg.global_max_connections
        {
            return;
        }
        let queued: Vec<(NetAddr, DiscoverySource)> = self
            .sessions
            .get_mut(&hash)
            .filter(|s| s.is_active())
            .map(|s| s.take_connect_queue())
            .unwrap_or_default();
        let proxy = self.cfg.proxy.clone();
        let mut candidates = queued.into_iter();
        while let Some((addr, source)) = candidates.next() {
            if self.open_connections() >= self.cfg.global_max_connections
                || self.sessions[&hash].peers.len() >= self.sessions[&hash].cfg.max_peers as usize
            {
                let pending = &mut self.sessions.get_mut(&hash).unwrap().connect_queue;
                pending.push((addr, source));
                pending.extend(candidates);
                break;
            }
            // Some clients accept one pending handshake per source IP. Let
            // its first swarm handshake finish before dialing it for another.
            let handshaking = self.sessions.values().any(|s| {
                s.peers
                    .values()
                    .any(|p| p.addr == addr && p.phase == crate::swarm::PeerPhase::Handshake)
            });
            if handshaking || self.ip_count(&addr) >= self.cfg.max_connections_per_ip {
                self.sessions
                    .get_mut(&hash)
                    .unwrap()
                    .connect_queue
                    .push((addr, source));
                continue;
            }
            if self.cfg.proxy.is_none() && self.udp_open {
                let conn = self.utp.connect(addr, now.saturating_mul(1000));
                self.conn_owner.insert(conn, hash);
                self.connecting.push(conn);
                self.connect_deadline
                    .insert(conn, now.saturating_add(self.cfg.connect_timeout_ms));
                let mut ctx = SessionCtx {
                    host: &mut self.host,
                    cache: &mut self.cache,
                    peer_id: self.peer_id,
                    port: self.cfg.listen_port,
                    now,
                    dht: self.dht.as_mut(),
                    events: &mut self.events,
                };
                if let Some(s) = self.sessions.get_mut(&hash) {
                    s.attach_peer(conn, addr, true, source, &mut ctx);
                }
                continue;
            }
            let dial = match &proxy {
                Some(p) => p.socks5,
                None => addr,
            };
            if let Ok(conn) = self.host.tcp_connect(&dial) {
                if proxy.is_some() {
                    self.socks_target.insert(conn, SocksTarget::Ip(addr));
                }
                self.conn_owner.insert(conn, hash);
                self.connecting.push(conn);
                self.connect_deadline
                    .insert(conn, now.saturating_add(self.cfg.connect_timeout_ms));
                let mut ctx = SessionCtx {
                    host: &mut self.host,
                    cache: &mut self.cache,
                    peer_id: self.peer_id,
                    port: self.cfg.listen_port,
                    now,
                    dht: self.dht.as_mut(),
                    events: &mut self.events,
                };
                if let Some(s) = self.sessions.get_mut(&hash) {
                    s.attach_peer(conn, addr, true, source, &mut ctx);
                }
            } else if let Some(s) = self.sessions.get_mut(&hash) {
                s.monitor.record_failure(
                    Some(source),
                    crate::monitoring::FailureCategory::Unreachable,
                );
            }
        }
    }

    /// Route completed async HTTP jobs (tracker announces, web-seed range
    /// fetches) to their owning sessions. The host's worker performs the
    /// requests on its own thread — the engine thread never blocks on HTTP.
    fn pump_http_jobs(&mut self, now: u64) {
        for (id, result) in self.host.http_take_done() {
            let Some(s) = self.sessions.values_mut().find(|s| s.owns_http_job(id)) else {
                continue;
            };
            let mut ctx = SessionCtx {
                host: &mut self.host,
                cache: &mut self.cache,
                peer_id: self.peer_id,
                port: self.cfg.listen_port,
                now,
                dht: self.dht.as_mut(),
                events: &mut self.events,
            };
            s.apply_http_result(id, result, &mut ctx);
        }
    }

    /// Drive TCP reads/writes/connects for all connections.
    fn drive_tcp(&mut self, now: u64) {
        let mut still_connecting = Vec::new();
        for conn in core::mem::take(&mut self.connecting) {
            let hash = match self.conn_owner.get(&conn) {
                Some(h) => *h,
                None => continue,
            };
            if crate::utp::is_utp_handle(conn) {
                if self.utp.is_connected(conn) {
                    self.close_probe(conn);
                    self.connect_deadline.remove(&conn);
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.on_connect_done(conn, &mut ctx);
                    }
                } else {
                    let deadline = self
                        .connect_deadline
                        .get(&conn)
                        .copied()
                        .unwrap_or(u64::MAX);
                    if now > deadline {
                        self.connect_deadline.remove(&conn);
                        self.cleanup_utp_conn(conn, now, true); // TCP fallback
                    } else if let Some(tcp) = self.probe_tcp(conn, hash, now) {
                        self.utp.discard(conn);
                        self.connect_deadline.remove(&conn);
                        self.replace_pending_transport(hash, conn, tcp, now);
                    } else {
                        still_connecting.push(conn);
                    }
                }
                continue;
            }
            match self.host.tcp_connect_done(conn) {
                Err(Error::WouldBlock) => {
                    let deadline = self
                        .connect_deadline
                        .get(&conn)
                        .copied()
                        .unwrap_or(u64::MAX);
                    if now > deadline {
                        self.connect_deadline.remove(&conn);
                        self.socks.remove(&conn);
                        self.socks_target.remove(&conn);
                        let mut ctx = SessionCtx {
                            host: &mut self.host,
                            cache: &mut self.cache,
                            peer_id: self.peer_id,
                            port: self.cfg.listen_port,
                            now,
                            dht: self.dht.as_mut(),
                            events: &mut self.events,
                        };
                        if let Some(s) = self.sessions.get_mut(&hash) {
                            s.drop_peer(
                                conn,
                                crate::monitoring::FailureCategory::Timeout,
                                &mut ctx,
                            );
                        }
                    } else {
                        still_connecting.push(conn);
                    }
                }
                Err(_) => {
                    self.connect_deadline.remove(&conn);
                    self.socks.remove(&conn);
                    self.socks_target.remove(&conn);
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.drop_peer(
                            conn,
                            crate::monitoring::FailureCategory::Unreachable,
                            &mut ctx,
                        );
                    }
                }
                Ok(()) => {
                    self.connect_deadline.remove(&conn);
                    if let Some(target) = self.socks_target.get(&conn).cloned() {
                        let proxy = match &self.cfg.proxy {
                            Some(p) => p.clone(),
                            None => {
                                self.socks_target.remove(&conn);
                                continue;
                            }
                        };
                        self.socks
                            .insert(conn, Socks5Client::new(&target, &proxy, now));
                        continue; // conn now lives in `socks`; pump_socks drives it
                    }
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.on_connect_done(conn, &mut ctx);
                    }
                }
            }
        }
        self.connecting.extend(still_connecting);
        self.pump_socks(now);

        let conns: Vec<ConnId> = self.conn_owner.keys().copied().collect();
        for conn in conns {
            let hash = match self.conn_owner.get(&conn) {
                Some(h) => *h,
                None => continue,
            };
            if self.socks.contains_key(&conn) || self.connect_deadline.contains_key(&conn) {
                continue;
            }
            self.pump_connection(conn, hash, now);
        }

        // inbound connections awaiting handshake
        let inbound_conns: Vec<ConnId> = self.inbound.keys().copied().collect();
        for conn in inbound_conns {
            self.pump_inbound(conn, now);
        }
    }

    /// Advance SOCKS5 handshakes on outbound connections. A completed
    /// handshake hands the (now transparent) connection to its session; a
    /// failure or deadline drops it.
    fn pump_socks(&mut self, now: u64) {
        enum Drive {
            InProgress,
            Done,
            Failed,
        }
        let conns: Vec<ConnId> = self.socks.keys().copied().collect();
        for conn in conns {
            let hash = match self.conn_owner.get(&conn) {
                Some(h) => *h,
                None => {
                    self.socks.remove(&conn);
                    self.socks_target.remove(&conn);
                    continue;
                }
            };
            let drive = {
                let client = match self.socks.get_mut(&conn) {
                    Some(c) => c,
                    None => continue,
                };
                let ctx = SessionCtx {
                    host: &mut self.host,
                    cache: &mut self.cache,
                    peer_id: self.peer_id,
                    port: self.cfg.listen_port,
                    now,
                    dht: self.dht.as_mut(),
                    events: &mut self.events,
                };
                match client.pump(ctx.host, conn, now) {
                    Ok(SocksStatus::Done) => Drive::Done,
                    Ok(SocksStatus::InProgress) => {
                        if client.timed_out(now) {
                            Drive::Failed
                        } else {
                            Drive::InProgress
                        }
                    }
                    Err(_) => Drive::Failed,
                }
            };
            match drive {
                Drive::InProgress => {}
                Drive::Done => {
                    self.socks.remove(&conn);
                    self.socks_target.remove(&conn);
                    self.connect_deadline.remove(&conn);
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.on_connect_done(conn, &mut ctx);
                    }
                }
                Drive::Failed => {
                    self.socks.remove(&conn);
                    self.socks_target.remove(&conn);
                    self.connect_deadline.remove(&conn);
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.drop_peer(
                            conn,
                            crate::monitoring::FailureCategory::Unreachable,
                            &mut ctx,
                        );
                    }
                }
            }
        }
    }

    /// Read available data for one session-owned connection and dispatch it.
    fn pump_connection(&mut self, conn: ConnId, hash: InfoHash, now: u64) {
        if self.sessions[&hash].peers.get(&conn).is_some_and(|p| {
            p.phase == crate::swarm::PeerPhase::Handshake
                && now.saturating_sub(p.connected_at) > self.cfg.connect_timeout_ms
        }) {
            let mut ctx = SessionCtx {
                host: &mut self.host,
                cache: &mut self.cache,
                peer_id: self.peer_id,
                port: self.cfg.listen_port,
                now,
                dht: self.dht.as_mut(),
                events: &mut self.events,
            };
            self.sessions.get_mut(&hash).unwrap().drop_peer(
                conn,
                crate::monitoring::FailureCategory::Timeout,
                &mut ctx,
            );
            return;
        }
        let mut recv_buf = [0u8; 16 * 1024];
        loop {
            match self.stream_recv(conn, &mut recv_buf) {
                Ok(0) => {
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        let category = if s
                            .peers
                            .get(&conn)
                            .is_some_and(|p| p.phase == crate::swarm::PeerPhase::Handshake)
                        {
                            crate::monitoring::FailureCategory::Unreachable
                        } else {
                            crate::monitoring::FailureCategory::Closed
                        };
                        s.drop_peer(conn, category, &mut ctx);
                    }
                    return;
                }
                Ok(n) => {
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.on_data(conn, &recv_buf[..n], &mut ctx);
                    }
                }
                Err(Error::WouldBlock) => break,
                Err(_) => {
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.drop_peer(
                            conn,
                            crate::monitoring::FailureCategory::Unreachable,
                            &mut ctx,
                        );
                    }
                    return;
                }
            }
        }
    }

    fn flush_connection(&mut self, conn: ConnId, hash: InfoHash, now: u64) -> usize {
        let mut sent = 0;
        loop {
            let allowance = {
                let s = match self.sessions.get_mut(&hash) {
                    Some(s) => s,
                    None => break,
                };
                let own = s.upload_limit.available(now);
                let share = core::cmp::min(s.tick_up_allowance, own);
                core::cmp::min(share, self.global_up.available(now))
            };
            if allowance == 0 {
                break;
            }
            let (result, requested) = {
                let s = match self.sessions.get(&hash) {
                    Some(s) => s,
                    None => break,
                };
                let p = match s.peers.get(&conn) {
                    Some(p) => p,
                    None => break,
                };
                // Some clients switch their read callback after the handshake.
                // Flush our inbound reply before batching availability and extensions.
                let end = if p.handshake_reply_remaining == 0 {
                    p.out.len()
                } else {
                    p.handshake_reply_remaining
                };
                if sent == end {
                    break;
                }
                let take = (end - sent).min(allowance.min(64 * 1024) as usize);
                let chunk = &p.out[sent..sent + take];
                let result = if crate::utp::is_utp_handle(conn) {
                    self.utp.send(conn, chunk)
                } else {
                    self.host.tcp_send(conn, chunk)
                };
                (result, take)
            };
            match result {
                Ok(n) => {
                    sent += n;
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.tick_up_allowance = s.tick_up_allowance.saturating_sub(n as u64);
                        s.upload_limit.consume(n as u64, now);
                    }
                    self.global_up.consume(n as u64, now);
                    if n < requested {
                        break;
                    }
                }
                Err(Error::WouldBlock) => break,
                Err(_) => {
                    let mut ctx = SessionCtx {
                        host: &mut self.host,
                        cache: &mut self.cache,
                        peer_id: self.peer_id,
                        port: self.cfg.listen_port,
                        now,
                        dht: self.dht.as_mut(),
                        events: &mut self.events,
                    };
                    if let Some(s) = self.sessions.get_mut(&hash) {
                        s.drop_peer(
                            conn,
                            crate::monitoring::FailureCategory::Unreachable,
                            &mut ctx,
                        );
                    }
                    break;
                }
            }
        }
        if sent != 0 {
            if let Some(p) = self
                .sessions
                .get_mut(&hash)
                .and_then(|s| s.peers.get_mut(&conn))
            {
                p.out.drain(..sent);
                p.handshake_reply_remaining = p.handshake_reply_remaining.saturating_sub(sent);
            }
        }
        sent
    }

    // -------- transport routing (TCP vs uTP) --------

    /// Non-blocking read from either transport (TCP host or uTP manager).
    fn stream_recv(&mut self, conn: ConnId, buf: &mut [u8]) -> Result<usize> {
        if crate::utp::is_utp_handle(conn) {
            if !self.utp.is_live(conn) {
                return Ok(0); // reaped/closed → EOF
            }
            self.utp.recv(conn, buf)
        } else {
            self.host.tcp_recv(conn, buf)
        }
    }

    fn open_connections(&self) -> usize {
        self.conn_owner.len() + self.inbound.len() + self.tcp_probes.values().flatten().count()
    }

    fn close_probe(&mut self, utp: ConnId) {
        if let Some(Some(tcp)) = self.tcp_probes.remove(&utp) {
            self.host.tcp_close(tcp);
        }
    }

    // Give UDP a head start. On a path that drops UDP a reachable TCP peer
    // needn't wait for SYN retries. A failed TCP probe leaves uTP running.
    fn probe_tcp(&mut self, utp: ConnId, hash: InfoHash, now: u64) -> Option<ConnId> {
        if !self.tcp_probes.contains_key(&utp) {
            let peer = self.sessions.get(&hash)?.peers.get(&utp)?;
            if now.saturating_sub(peer.connected_at) < 250
                || self.open_connections() >= self.cfg.global_max_connections
                || self.ip_count(&peer.addr) >= self.cfg.max_connections_per_ip
            {
                return None;
            }
            self.tcp_probes
                .insert(utp, self.host.tcp_connect(&peer.addr).ok());
        }
        let tcp = (*self.tcp_probes.get(&utp)?)?;
        match self.host.tcp_connect_done(tcp) {
            Ok(()) => {
                self.tcp_probes.remove(&utp);
                Some(tcp)
            }
            Err(Error::WouldBlock) => None,
            Err(_) => {
                self.host.tcp_close(tcp);
                self.tcp_probes.insert(utp, None);
                None
            }
        }
    }

    /// Close either transport.
    fn stream_close(&mut self, conn: ConnId) {
        if crate::utp::is_utp_handle(conn) {
            self.utp.close(conn);
        } else {
            self.host.tcp_close(conn);
        }
    }

    fn replace_pending_transport(&mut self, hash: InfoHash, utp: ConnId, tcp: ConnId, now: u64) {
        self.conn_owner.remove(&utp);
        let session = self.sessions.get_mut(&hash).unwrap();
        let mut peer = session.peers.remove(&utp).unwrap();
        peer.id = tcp;
        peer.connected_at = now;
        session.peers.insert(tcp, peer);
        self.conn_owner.insert(tcp, hash);
    }

    /// Tear down a uTP connection (timeout / reap). With `tcp_fallback`, a
    /// peer whose uTP handshake never completed is retried over TCP.
    fn cleanup_utp_conn(&mut self, conn: ConnId, now: u64, tcp_fallback: bool) {
        self.utp.discard(conn);
        let probe = self.tcp_probes.remove(&conn);
        self.connect_deadline.remove(&conn);
        self.connecting.retain(|&c| c != conn);
        self.inbound.remove(&conn);
        if let Some(hash) = self.conn_owner.get(&conn).copied() {
            let peer_info = self
                .sessions
                .get(&hash)
                .and_then(|s| s.peers.get(&conn))
                .map(|p| (p.addr, p.source));
            let fallback_conn = if tcp_fallback && self.cfg.proxy.is_none() && peer_info.is_some() {
                probe.unwrap_or_else(|| {
                    peer_info.and_then(|(addr, _)| self.host.tcp_connect(&addr).ok())
                })
            } else {
                if let Some(Some(tcp)) = probe {
                    self.host.tcp_close(tcp);
                }
                None
            };
            if let Some(tcp) = fallback_conn {
                self.replace_pending_transport(hash, conn, tcp, now);
                self.connecting.push(tcp);
                self.connect_deadline
                    .insert(tcp, now.saturating_add(self.cfg.connect_timeout_ms));
                return;
            }
            self.conn_owner.remove(&conn);
            let mut ctx = SessionCtx {
                host: &mut self.host,
                cache: &mut self.cache,
                peer_id: self.peer_id,
                port: self.cfg.listen_port,
                now,
                dht: self.dht.as_mut(),
                events: &mut self.events,
            };
            if let Some(s) = self.sessions.get_mut(&hash) {
                s.drop_peer(conn, crate::monitoring::FailureCategory::Timeout, &mut ctx);
            }
        } else if let Some(Some(tcp)) = probe {
            self.host.tcp_close(tcp);
        }
    }

    /// Handle an inbound connection until its handshake reveals the hash.
    fn pump_inbound(&mut self, conn: ConnId, now: u64) {
        if self.inbound.get(&conn).is_some_and(|p| now >= p.deadline) {
            self.inbound.remove(&conn);
            self.stream_close(conn);
            return;
        }
        let mut recv_buf = [0u8; 16 * 1024];
        loop {
            match self.stream_recv(conn, &mut recv_buf) {
                Ok(0) => {
                    self.inbound.remove(&conn);
                    self.stream_close(conn);
                    return;
                }
                Ok(n) => {
                    let overflow = self
                        .inbound
                        .get(&conn)
                        .is_some_and(|p| p.buf.len() + n > Self::MAX_INBOUND_BUF);
                    if overflow {
                        self.inbound.remove(&conn);
                        self.stream_close(conn);
                        return;
                    }
                    if let Some(p) = self.inbound.get_mut(&conn) {
                        p.buf.extend_from_slice(&recv_buf[..n]);
                        if p.buf.len() >= crate::wire::HANDSHAKE_LEN {
                            break;
                        }
                    }
                }
                Err(Error::WouldBlock) => break,
                Err(_) => {
                    self.inbound.remove(&conn);
                    self.stream_close(conn);
                    return;
                }
            }
        }
        let infohash = {
            let p = match self.inbound.get(&conn) {
                Some(p) => p,
                None => return,
            };
            if p.buf.len() < crate::wire::HANDSHAKE_LEN {
                return;
            }
            match Handshake::parse(&p.buf[..crate::wire::HANDSHAKE_LEN]) {
                Ok(h) => h.info_hash,
                Err(_) => {
                    self.inbound.remove(&conn);
                    self.stream_close(conn);
                    return;
                }
            }
        };
        let session_hash = self.session_by_wire_hash(infohash);
        let session_hash = match session_hash.filter(|h| {
            self.sessions[h].is_active()
                && self.sessions[h].peers.len() < self.sessions[h].cfg.max_peers as usize
        }) {
            Some(h) => h,
            None => {
                // unknown torrent: drop
                self.inbound.remove(&conn);
                self.stream_close(conn);
                return;
            }
        };
        let inbound = self.inbound.remove(&conn).unwrap();
        self.conn_owner.insert(conn, session_hash);
        let mut ctx = SessionCtx {
            host: &mut self.host,
            cache: &mut self.cache,
            peer_id: self.peer_id,
            port: self.cfg.listen_port,
            now,
            dht: self.dht.as_mut(),
            events: &mut self.events,
        };
        if let Some(s) = self.sessions.get_mut(&session_hash) {
            s.attach_peer(conn, inbound.addr, false, DiscoverySource::Manual, &mut ctx);
            s.on_data(conn, &inbound.buf, &mut ctx);
        }
    }

    /// Receive UDP datagrams and route them.
    fn drive_udp(&mut self, now: u64) {
        if !self.udp_open {
            return;
        }
        let mut buf = [0u8; 64 * 1024];
        let mut budget = 256u32;
        loop {
            if budget == 0 {
                break;
            }
            budget -= 1;
            match self.host.udp_recv(&mut buf) {
                Ok((addr, n)) => {
                    let payload = &buf[..n];
                    if let Some(pm) = self.portmap.as_mut() {
                        if pm.handle_datagram(&addr, payload, now) {
                            continue;
                        }
                    }
                    // LSD (BEP-14) announces start with "BT-SEARCH".
                    if payload.starts_with(b"BT-SEARCH") {
                        self.handle_lsd_datagram(addr, payload, now);
                        continue;
                    }
                    if crate::utp::is_utp_datagram(payload) {
                        self.utp.handle_datagram(
                            &mut self.host,
                            addr,
                            payload,
                            now.saturating_mul(1000),
                        );
                        continue;
                    }
                    if payload.first() == Some(&b'd') {
                        if let Some(dht) = self.dht.as_mut() {
                            if let Ok(DatagramOutcome::Reply(reply)) =
                                dht.handle_datagram(addr, payload, now)
                            {
                                if let Err(e) = self.host.udp_send(&addr, &reply) {
                                    self.host.log(
                                        LogLevel::Debug,
                                        &alloc::format!("dht reply to {} failed: {}", addr, e),
                                    );
                                }
                            }
                        }
                    } else {
                        if n >= 8 {
                            let _tid = u32::from_be_bytes([
                                payload[4], payload[5], payload[6], payload[7],
                            ]);
                            for s in self.sessions.values_mut() {
                                let mut ctx = SessionCtx {
                                    host: &mut self.host,
                                    cache: &mut self.cache,
                                    peer_id: self.peer_id,
                                    port: self.cfg.listen_port,
                                    now,
                                    dht: self.dht.as_mut(),
                                    events: &mut self.events,
                                };
                                s.on_udp_tracker_datagram(addr, payload, &mut ctx);
                            }
                        }
                    }
                }
                Err(Error::WouldBlock) => break,
                Err(_) => break,
            }
        }

        if self.cfg.lsd_enabled {
            let mut lsd_buf = [0u8; 64 * 1024];
            let mut lsd_budget = 256u32;
            let mut drained = 0u32;
            loop {
                if lsd_budget == 0 {
                    break;
                }
                lsd_budget -= 1;
                match self.host.udp_recv_lsd(&mut lsd_buf) {
                    Ok((addr, n)) => {
                        drained += 1;
                        let payload = &lsd_buf[..n];
                        if payload.starts_with(b"BT-SEARCH") {
                            self.handle_lsd_datagram(addr, payload, now);
                        }
                        // Only LSD traffic is expected here; ignore
                        // everything else defensively.
                    }
                    Err(Error::WouldBlock) => break,
                    Err(_) => break,
                }
            }

            if drained >= 256 {
                self.host.log(
                    LogLevel::Warn,
                    "LSD multicast group flooded past the per-tick budget (256 datagrams); \
                     additional announces deferred to the next tick",
                );
            }
        }
    }

    /// Deterministic pseudo-random 20-byte target for spontaneous DHT bucket
    /// refresh (derived from the refresh serial + wall clock, so lookups
    /// walk different parts of the keyspace over time without needing an
    /// engine-owned RNG).
    fn dht_refresh_target(&self, now: u64) -> [u8; 20] {
        let mut buf = [0u8; 16];
        buf[..8].copy_from_slice(&now.to_be_bytes());
        buf[8..].copy_from_slice(&self.dht_refresh_serial.to_be_bytes());
        let h = crate::crypto::sha256::Sha256::digest(&buf);
        let mut out = [0u8; 20];
        out.copy_from_slice(&h[..20]);
        out
    }

    fn session_by_wire_hash(&self, hash: [u8; 20]) -> Option<InfoHash> {
        let v1 = InfoHash::v1(hash);
        if self.sessions.contains_key(&v1) {
            return Some(v1);
        }
        self.sessions
            .values()
            .find(|s| s.tracker_hash == hash)
            .map(|s| s.info_hash)
    }

    /// Public active sessions use the same 20-byte swarm identifier as the handshake.
    fn lsd_active_hashes(&self) -> Vec<[u8; 20]> {
        let mut out = Vec::new();
        for s in self.sessions.values() {
            if !s.is_active() || s.is_private() {
                continue;
            }
            out.push(s.tracker_hash);
        }
        out
    }

    /// Announce to the LAN (BEP-14).
    ///
    /// **State-change burst**: when the active-torrent set changes (a
    /// torrent started, resumed or just completed), every active hash is
    /// announced immediately (bounded) — so a seed that just finished on
    /// this device is discoverable by LAN neighbours (qBittorrent, this
    /// app, …) within seconds instead of waiting for the round-robin.
    /// **Steady state**: the scheduler allows one announce per interval,
    /// round-robin across torrents (BEP-14's once-per-minute rule).
    fn announce_lsd(&mut self, now: u64) {
        if !self.cfg.lsd_enabled || self.cfg.proxy.is_some() || !self.udp_open {
            return; // disabled, or outbound-only mode must not leak presence
        }
        let active = self.lsd_active_hashes();
        if active.is_empty() {
            self.lsd_last_active.clear();
            return;
        }
        if self.lsd_last_active != active {
            self.lsd_last_active = active.clone();
            self.lsd.last_announce_at = now; // hold the round-robin back
            for ih in active.iter().take(crate::lsd::LSD_ANNOUNCE_BURST_MAX) {
                self.send_lsd_announce(ih);
            }
            return;
        }
        // Steady state: one hash per interval. **LAN-aware adaptive
        // pacing**: while a live neighbour has been heard recently, the
        // effective interval drops to LSD_ACTIVE_INTERVAL_MS so a
        // freshly-added torrent reaches the listening neighbour within
        // seconds; on a quiet LAN the configured interval applies and we do
        // not spam a dead network.
        let effective_interval =
            if now.saturating_sub(self.lsd_last_recv_at) < crate::lsd::LSD_NEIGHBOR_WINDOW_MS {
                crate::lsd::LSD_ACTIVE_INTERVAL_MS
            } else {
                self.lsd.interval_ms
            };
        if !self.lsd.due_with(now, effective_interval) {
            return;
        }
        let Some(ih) = self
            .lsd
            .next_announce_with(&active, now, effective_interval)
        else {
            return;
        };
        self.send_lsd_announce(ih);
    }

    /// Build and multicast one LSD announce (v4 + v6 groups). Sends from
    /// the dedicated port-6771 socket when available (symmetric flow: the
    /// neighbour's unicast reply returns to 6771, which is always drained
    /// for LSD), falling back to the shared BT-port socket.
    fn send_lsd_announce(&mut self, ih: &[u8; 20]) {
        let port = self.cfg.listen_port;
        let cookie = self.lsd.cookie;
        let msg4 = crate::lsd::build_announce(ih, port, Some(&cookie), crate::lsd::LSD_GROUP_V4);
        let _ = self
            .host
            .udp_multicast_send_lsd(&crate::lsd::LSD_GROUP_V4, &msg4);
        let msg6 = crate::lsd::build_announce(ih, port, Some(&cookie), crate::lsd::LSD_GROUP_V6);
        let _ = self
            .host
            .udp_multicast_send_lsd(&crate::lsd::LSD_GROUP_V6, &msg6);
        self.lsd_sent = self.lsd_sent.saturating_add(1);
        self.host.log(
            LogLevel::Debug,
            &alloc::format!(
                "LSD announce {} ({} total)",
                crate::metainfo::InfoHash::v1(*ih).to_hex(),
                self.lsd_sent
            ),
        );
    }

    /// Handle one LSD datagram: either a neighbour announcing a torrent we
    /// have (reply with our presence + add them as a peer) or their reply
    /// to our announce (add them as a peer). Our own multicast echoes are
    /// dropped via the cookie.
    ///
    /// Mechanism 4 (anti-amplification): we unicast a reply to a given
    /// source at most once per [`crate::lsd::LSD_REPLY_GAP_MS`]. LSD
    /// multicast groups are shared and unauthenticated — without this gate,
    /// a hostile neighbour could spoof a victim's source address on a burst
    /// of `BT-SEARCH` datagrams and make us reflect traffic at them.
    fn handle_lsd_datagram(&mut self, addr: NetAddr, payload: &[u8], now: u64) {
        if !self.cfg.lsd_enabled {
            return;
        }
        self.lsd_received = self.lsd_received.saturating_add(1);
        let Some(ann) = crate::lsd::parse(payload) else {
            return;
        };
        if ann.cookie == Some(self.lsd.cookie) {
            return; // our own announce looped back
        }
        if ann.port == 0
            || ann.infohashes.iter().all(|ih| {
                self.session_by_wire_hash(*ih)
                    .is_some_and(|h| self.sessions[&h].is_private())
            })
        {
            return;
        }

        if self.lsd_last_reply.len() >= 1024 {
            self.lsd_last_reply
                .retain(|_, t| now.saturating_sub(*t) < crate::lsd::LSD_REPLY_GAP_MS);
        }
        let mut may_reply = self.lsd_last_reply.len() < 1024
            && self
                .lsd_last_reply
                .get(&addr)
                .is_none_or(|t| now.saturating_sub(*t) >= crate::lsd::LSD_REPLY_GAP_MS);
        // Use the LAN endpoint as a DHT bootstrap contact at most once per
        // neighbour window. Its find_node reply supplies the real node ID.
        self.lsd_last_recv_at = now;
        if self.lsd_dht_promoted.len() >= 1024 {
            self.lsd_dht_promoted
                .retain(|_, t| now.saturating_sub(*t) < crate::lsd::LSD_NEIGHBOR_WINDOW_MS);
        }
        if self.lsd_dht_promoted.len() < 1024
            && self
                .lsd_dht_promoted
                .get(&addr)
                .is_none_or(|t| now.saturating_sub(*t) >= crate::lsd::LSD_NEIGHBOR_WINDOW_MS)
        {
            let lan_peer = match addr {
                NetAddr::V4(ip, _) => Some(NetAddr::V4(ip, ann.port)),
                NetAddr::V6(..) => None, // DHT routing is IPv4-practical here
            };
            if let (Some(lan), Some(d)) = (lan_peer, self.dht.as_mut()) {
                d.bootstrap(&[lan], now);
                self.lsd_dht_promoted.insert(addr, now);
            }
        }
        let group = match addr {
            NetAddr::V4(..) => crate::lsd::LSD_GROUP_V4,
            NetAddr::V6(..) => crate::lsd::LSD_GROUP_V6,
        };
        for ih in ann.infohashes {
            let Some(hash) = self.session_by_wire_hash(ih) else {
                continue; // we don't have this torrent
            };
            let s = self.sessions.get_mut(&hash).unwrap();
            if !s.is_active() || s.is_private() {
                continue;
            }
            let peer_addr = match addr {
                NetAddr::V4(ip, _) => NetAddr::V4(ip, ann.port),
                NetAddr::V6(ip, _) => NetAddr::V6(ip, ann.port),
            };
            if may_reply {
                let resp = crate::lsd::build_announce(
                    &ih,
                    self.cfg.listen_port,
                    Some(&self.lsd.cookie),
                    group,
                );
                let _ = self.host.udp_send(&addr, &resp);
                self.lsd_last_reply.insert(addr, now);
                may_reply = false;
            }
            // And add them to the swarm for this torrent.
            let queued_before = s.connect_queue.len();
            s.enqueue_peer(peer_addr, crate::monitoring::DiscoverySource::Lsd, now);
            self.lsd_discovered = self
                .lsd_discovered
                .saturating_add(u64::from(s.connect_queue.len() != queued_before));
        }
    }

    /// LSD (BEP-14) diagnostics: `(announces_sent, datagrams_received,
    /// peers_discovered_via_lsd)`. Lets the UI show LAN discovery is alive.
    pub fn lsd_stats(&self) -> (u64, u64, u64) {
        (self.lsd_sent, self.lsd_received, self.lsd_discovered)
    }

    /// Number of distinct LAN sources promoted into the DHT routing table
    /// (discover → route). Bounded and TTL'd; a counter, not the table size
    /// (ZERO placeholders collapse in the routing table by id).
    pub fn lsd_dht_promotions(&self) -> usize {
        self.lsd_dht_promoted.len()
    }

    /// Number of trackers currently considered active across all sessions:
    /// a tracker that has not hit the failure back-off (`fails < 3`, no
    /// recorded failure) is counted. Live gauge for the UI status row.
    pub fn active_trackers(&self) -> usize {
        self.sessions
            .values()
            .map(|s| {
                s.trackers
                    .iter()
                    .filter(|t| t.fails < 3 && t.failure.is_none())
                    .count()
            })
            .sum()
    }

    /// Discovery, accepted handshakes, failure counts and verified-piece timing for one swarm.
    pub fn swarm_report(&self, hash: &InfoHash) -> Option<crate::monitoring::SwarmReport> {
        self.sessions
            .get(hash)
            .map(|s| s.monitor.report(self.host.now_ms()))
    }

    /// Live peer snapshot for one torrent (address, client tag, phase, seed
    /// flag, smoothed rates, in-flight requests). Best-effort: the engine
    /// knows every peer in its swarm, so the UI can show REAL peers instead
    /// of fabricating a table.
    pub fn peer_snapshot(&self, hash: &InfoHash) -> Vec<crate::session::PeerSnapshot> {
        match self.sessions.get(hash) {
            Some(s) => s
                .peers
                .values()
                .filter(|p| p.phase != crate::swarm::PeerPhase::Closed)
                .map(|p| crate::session::PeerSnapshot {
                    addr: p.addr.to_alloc_string(),
                    client: p
                        .rep
                        .client
                        .as_ref()
                        .map(|c| c.code_str())
                        .unwrap_or_else(|| String::from("未知")),
                    cc: match p.addr {
                        crate::platform::NetAddr::V4(ip, _) => crate::geo::ipv4_country(ip),
                        crate::platform::NetAddr::V6(..) => [0, 0],
                    },
                    phase: match p.phase {
                        crate::swarm::PeerPhase::Connecting => 0,
                        crate::swarm::PeerPhase::Handshake => 1,
                        crate::swarm::PeerPhase::Ready => 2,
                        crate::swarm::PeerPhase::Closed => 3,
                    },
                    is_seed: p.is_seed,
                    down_rate: p.down_rate,
                    up_rate: p.up_rate,
                    in_flight: p.requests_in_flight,
                })
                .collect(),
            None => Vec::new(),
        }
    }

    /// The parsed metainfo of a torrent, if its metadata is known (file
    /// torrents from add time; magnets once the metadata arrived). Lets the
    /// bridge mirror file tables and clean up staged files on removal.
    pub fn metainfo(&self, hash: &InfoHash) -> Option<&Torrent> {
        self.sessions.get(hash).and_then(|s| s.torrent.as_ref())
    }

    /// Aggregate engine statistics for the UI stats dialog.
    pub fn stats(&self) -> EngineStats {
        let mut discarded = 0u64;
        let mut peers = 0usize;
        for s in self.sessions.values() {
            discarded = discarded.saturating_add(s.discarded_bytes);
            peers += s
                .peers
                .values()
                .filter(|p| p.phase != crate::swarm::PeerPhase::Closed)
                .count();
        }
        EngineStats {
            cache: self.cache.stats,
            cache_bytes: self.cache.total_buffered(),
            cache_budget: self.cache.budget(),
            cache_clean: self.cache.clean_used(),
            cache_clean_budget: crate::disk_cache::DiskCache::CLEAN_BUDGET,
            cache_dirty_entries: self.cache.dirty_entries(),
            verification_bytes: self
                .verify_pool
                .as_ref()
                .map_or(0, VerifyPool::buffered_bytes),
            assembly_bytes: self
                .sessions
                .values()
                .map(TorrentSession::assembly_bytes)
                .sum(),
            discarded_bytes: discarded,
            connected_peers: peers,
        }
    }

    /// Flush all pending payload writes and sync the open files. Call before
    /// persisting a resume snapshot and handle any storage error before saving.
    pub fn flush_cache(&mut self) -> Result<()> {
        for s in self.sessions.values() {
            s.sync_files(&mut self.host, &mut self.cache)?;
        }
        Ok(())
    }

    /// Snapshot the in-memory state. Use `flush_cache` before saving to stable storage.
    pub fn save_state(&self) -> crate::state::SessionState {
        let mut st = crate::state::SessionState {
            version: 1,
            ..Default::default()
        };
        for (h, s) in &self.sessions {
            let (have, partial) = s.pieces.snapshot();
            st.torrents.push(crate::state::TorrentState {
                info_hash: h.as_bytes().to_vec(),
                save_path: s.save_dir.clone(),
                have,
                partial,
                added_at: 0,
                paused: s.status == crate::session::SessionStatus::Paused,
                file_priorities: s.file_priorities().iter().map(|p| p.to_byte()).collect(),
                upload_limit_bps: s.cfg.upload_limit_bps,
                download_limit_bps: s.cfg.download_limit_bps,
                reputation: s.reputation.encode(),
                info_raw: s
                    .torrent
                    .as_ref()
                    .map(|t| t.info_raw.clone())
                    .unwrap_or_default(),
                piece_layers: s
                    .torrent
                    .iter()
                    .flat_map(|t| {
                        t.piece_layers
                            .iter()
                            .map(|(root, h)| (root.full(), h.clone()))
                    })
                    .collect(),
            });
        }
        if let Some(d) = &self.dht {
            st.dht_nodes = d.export_nodes(160);
        }
        st.node_secret = self.node_secret.to_vec();
        st
    }

    /// Restore persisted state. Torrents are not reconstructed here (the
    /// host re-adds them via `add_torrent`); this restores the DHT routing
    /// table so the next session boots with known peers, and the persisted
    /// node identity so receipts stay verifiable across restarts.
    pub fn load_state(&mut self, st: &crate::state::SessionState, now: u64) {
        if let Some(d) = self.dht.as_mut() {
            d.import_nodes(&st.dht_nodes, now);
        }
        if st.node_secret.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&st.node_secret[..32]);
            self.node_secret = k;
        }
    }

    /// The node's Ed25519 public key (the identity inside every receipt).
    pub fn node_public_key(&self) -> [u8; 32] {
        crate::crypto::ed25519::public_key(&self.node_secret)
    }

    /// Export a signed proof-of-download receipt for `hash` over `range`
    /// (absolute byte offsets, inclusive start / exclusive end), attested to
    /// the given wall-clock window (unix seconds).
    ///
    /// The challenge is derived deterministically from the node secret (see
    /// [`crate::receipt::Challenge::derive`]) — self-issued, reproducible,
    /// and signed by the node's identity. Returns `None` when the session
    /// does not exist or its **verified** coverage of `range` is below
    /// [`crate::receipt::MIN_COVERAGE_PERMILLE`] — receipts cannot be
    /// fabricated from bytes that were never verified.
    pub fn export_receipt(
        &self,
        hash: &InfoHash,
        range: (u64, u64),
        epoch_start_unix: u64,
        epoch_end_unix: u64,
    ) -> Option<crate::receipt::Receipt> {
        let s = self.sessions.get(hash)?;
        s.receipt_book.build_receipt_unix(
            range,
            epoch_start_unix,
            epoch_end_unix,
            &self.node_secret,
        )
    }
}

// Re-export the event enum at the crate root of engine.
/// Engine event definitions (re-exported as [`EngineEvent`]).
pub mod engine_events {
    use crate::leech::BanReason;
    use crate::metainfo::InfoHash;
    use crate::platform::NetAddr;
    use crate::portmap::PortMapPhase;

    /// Events emitted by the engine, drained by the host.
    #[derive(Debug, Clone, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum EngineEvent {
        /// A peer connected to a torrent.
        PeerConnected {
            /// Torrent the peer joined.
            info_hash: InfoHash,
            /// Peer network address.
            addr: NetAddr,
            /// Peer id.
            peer_id: [u8; 20],
        },
        /// A piece was downloaded and verified.
        PieceVerified {
            /// Torrent.
            info_hash: InfoHash,
            /// Verified piece index.
            piece: u32,
        },
        /// A piece failed its hash check.
        HashFailure {
            /// Torrent.
            info_hash: InfoHash,
            /// Failed piece index.
            piece: u32,
        },
        /// The torrent finished downloading.
        TorrentComplete {
            /// Torrent.
            info_hash: InfoHash,
        },
        /// Magnet metadata arrived.
        MetadataComplete {
            /// Torrent.
            info_hash: InfoHash,
        },
        /// Magnet metadata could not be obtained.
        MetadataFailed {
            /// Torrent.
            info_hash: InfoHash,
        },
        /// A tracker announce succeeded.
        TrackerAnnounced {
            /// Torrent.
            info_hash: InfoHash,
            /// Peers returned by the tracker.
            peers: usize,
        },
        /// A peer was banned by the anti-leech engine.
        PeerBanned {
            /// Torrent the peer was in.
            info_hash: InfoHash,
            /// Banned address.
            addr: NetAddr,
            /// Why it was banned.
            reason: BanReason,
        },
        /// The NAT/firewall port mapping changed phase (UPnP/NAT-PMP).
        PortMapping {
            /// Current phase.
            phase: PortMapPhase,
            /// External port granted by the gateway, when known.
            external_port: Option<u16>,
        },
        /// DHT node count changed.
        DhtNodeCount(usize),
        /// A network service is unavailable or a transfer failed on storage I/O.
        Error {
            /// 0 = UDP unavailable, 1 = no DHT router resolved,
            /// 2 = piece write failed, 3 = selected file could not be opened.
            code: u8,
            /// Human-readable tag (e.g. `"udp_open_failed"`).
            detail: &'static str,
        },
    }
}

/// Marker so the module compiles cleanly when no sessions exist.
#[allow(dead_code)]
fn _assert_send<T: Send>(_: &T) {}

#[cfg(all(test, feature = "std"))]
mod loopback_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Sha1;
    use crate::metainfo::Torrent;
    use crate::platform::{ConnId, DiskId};
    use alloc::string::String;

    fn make_torrent() -> Torrent {
        use crate::bencode::{bytes, dict, int};
        let piece: Vec<u8> = (0..16 * 1024u32).map(|i| (i % 251) as u8).collect();
        let sha1 = Sha1::digest(&piece);
        let info = dict(vec![
            (b"name", bytes("hello.bin")),
            (b"piece length", int(16 * 1024)),
            (b"length", int(piece.len() as i64)),
            (b"pieces", bytes(sha1.to_vec())),
        ]);
        let data = crate::bencode::encode_to_vec(&dict(vec![(b"info", info)]));
        Torrent::from_bytes(&data).expect("torrent")
    }

    #[test]
    fn native_link_preserves_explicit_tracker_but_sharing_strips_credentials() {
        let mut engine = Engine::new(
            crate::disk_cache::tests::MemHost::new(),
            EngineConfig::default(),
        );
        let torrent = make_torrent();
        let hash = torrent.info_hash;
        let share = hash.to_typebit_uri();
        let tracker = "https://tracker.invalid/announce?passkey=local-secret";
        let uri = format!(
            "{share}?dn=local-name&tr={}&x.pe=127.0.0.1:6881",
            crate::magnet::percent_encode(tracker.as_bytes())
        );
        assert_eq!(engine.add_magnet(&uri, "/downloads"), Ok(hash));
        assert_eq!(engine.trackers(&hash).unwrap(), [tracker]);
        assert_eq!(engine.typebit_uri(&hash), Err(Error::NotFound));
        engine.install_metadata(&hash, &torrent.info_raw).unwrap();
        assert_eq!(engine.typebit_uri(&hash).unwrap(), share);
        assert_eq!(
            engine.add_link(&share, "/downloads"),
            Err(Error::InvalidInput)
        );
        let legacy = engine
            .add_link(
                &format!("magnet:?xt=urn:btih:{}", "12".repeat(20)),
                "/downloads",
            )
            .unwrap();
        assert!(!engine.trackers(&legacy).unwrap().is_empty());
    }

    #[test]
    fn newly_selected_file_open_failure_is_reported_and_retryable() {
        use crate::session::SessionStatus;
        let mut engine = Engine::new(
            crate::disk_cache::tests::MemHost::new(),
            EngineConfig {
                dht_enabled: false,
                lsd_enabled: false,
                ..Default::default()
            },
        );
        let t = make_torrent();
        let hash = engine
            .add_link(&t.info_hash.to_typebit_uri(), "/downloads")
            .unwrap();
        engine.set_hold_data(&hash, true).unwrap();
        engine.start(&hash).unwrap();
        engine.host.fail_open = true;
        engine.install_metadata(&hash, &t.info_raw).unwrap();
        engine.tick().unwrap();
        engine
            .set_file_priorities(&hash, &[FilePriority::Normal])
            .unwrap();
        assert_eq!(engine.tick(), Err(Error::Io));
        assert_eq!(engine.session_status(&hash), Some(SessionStatus::Failed));
        assert!(!engine.is_complete(&hash));
        engine.tick().unwrap();
        let failures = engine
            .take_events()
            .into_iter()
            .filter(|e| {
                matches!(
                    e,
                    EngineEvent::Error {
                        code: 3,
                        detail: "file_open_failed"
                    }
                )
            })
            .count();
        assert_eq!(failures, 1);
        engine.host.fail_open = false;
        engine.start(&hash).unwrap();
        assert_eq!(
            engine.session_status(&hash),
            Some(SessionStatus::Downloading)
        );
        engine.remove_torrent(&hash).unwrap();
        assert_eq!(engine.session_status(&hash), None);
    }

    #[test]
    fn removal_can_be_retried_after_file_sync_fails() {
        let mut cfg = EngineConfig::default();
        cfg.session.use_default_trackers = false;
        let mut engine = Engine::new(crate::disk_cache::tests::MemHost::new(), cfg);
        let hash = engine
            .add_torrent_obj(make_torrent(), "/downloads")
            .unwrap();
        engine.start(&hash).unwrap();
        engine.host.fail_sync = true;
        assert_eq!(engine.flush_cache(), Err(Error::Io));
        assert_eq!(engine.remove_torrent(&hash), Err(Error::Io));
        assert_eq!(engine.torrent_count(), 1);
        engine.host.fail_sync = false;
        engine.flush_cache().unwrap();
        engine.remove_torrent(&hash).unwrap();
        assert_eq!(engine.torrent_count(), 0);
    }

    #[test]
    fn queued_sources_survive_global_and_ip_limits() {
        let mut cfg = EngineConfig {
            global_max_connections: 2,
            max_connections_per_ip: 1,
            dht_enabled: false,
            lsd_enabled: false,
            port_mapping: false,
            ..Default::default()
        };
        cfg.session.use_default_trackers = false;
        let mut engine = Engine::new(crate::disk_cache::tests::MemHost::new(), cfg);
        let hash = engine
            .add_torrent_obj(make_torrent(), "/downloads")
            .unwrap();
        engine.start(&hash).unwrap();
        engine.udp_open = true;
        let a = NetAddr::v4(192, 0, 2, 1, 10);
        let b = NetAddr::v4(192, 0, 2, 1, 11);
        let c = NetAddr::v4(198, 51, 100, 1, 10);
        let s = engine.sessions.get_mut(&hash).unwrap();
        for (addr, source) in [
            (a, DiscoverySource::Tracker),
            (a, DiscoverySource::Pex),
            (b, DiscoverySource::Dht),
            (c, DiscoverySource::Lsd),
        ] {
            s.enqueue_peer(addr, source, 1);
        }
        engine.drive_connect_queue(hash, 1);
        assert_eq!(
            engine.sessions[&hash].connect_queue,
            [(b, DiscoverySource::Dht)]
        );
        assert_eq!(engine.open_connections(), 2);
        let conn = engine.sessions[&hash]
            .peers
            .values()
            .find(|p| p.addr == a)
            .unwrap()
            .id;
        assert!(engine.probe_tcp(conn, hash, 300).is_none());
        assert!(engine.tcp_probes.is_empty());
        engine.cleanup_utp_conn(conn, 301, false);
        let s = engine.sessions.get_mut(&hash).unwrap();
        s.enqueue_peer(a, DiscoverySource::Dht, 302);
        assert_eq!(s.connect_queue, [(b, DiscoverySource::Dht)]);
        engine.drive_connect_queue(hash, 302);
        assert_eq!(engine.open_connections(), 2);
        assert!(engine.sessions[&hash].connect_queue.is_empty());
        let s = engine.sessions.get_mut(&hash).unwrap();
        s.enqueue_peer(a, DiscoverySource::Dht, 60_301);
        assert_eq!(s.connect_queue.as_slice(), &[(a, DiscoverySource::Dht)]);
        let report = engine.swarm_report(&hash).unwrap();
        assert_eq!(
            (
                report.tracker.discovered,
                report.pex.discovered,
                report.dht.discovered,
                report.lsd.discovered
            ),
            (1, 0, 1, 1)
        );
        assert_eq!(report.tracker.failed, 1);
        assert_eq!(report.tracker.connected, 0);
    }

    /// A host whose UDP socket can never open but which can resolve the DHT
    /// routers — exactly the FFI scenario reported: `udp_open` fails, but
    /// DNS works. `start()` must degrade instead of failing the torrent.
    struct UdpFailHost {
        udp_open_calls: u32,
    }

    impl crate::platform::Host for UdpFailHost {
        fn now_ms(&self) -> u64 {
            1_000_000
        }
        fn fill_random(&mut self, b: &mut [u8]) {
            for (i, x) in b.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(7);
            }
        }
        fn log(&mut self, _l: crate::platform::LogLevel, _m: &str) {}
        fn http_get(
            &mut self,
            _u: &str,
            _t: u64,
            _o: &mut alloc::vec::Vec<u8>,
        ) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn resolve_host(&self, host: &str, port: u16) -> Option<NetAddr> {
            if crate::consts::DHT_BOOTSTRAP.iter().any(|(h, _)| *h == host) {
                Some(NetAddr::V4([203, 0, 113, 1], port))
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
            self.udp_open_calls += 1;
            Err(crate::error::Error::Io)
        }
        fn udp_send(&mut self, _a: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            Err(crate::error::Error::Io)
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

    #[test]
    fn start_succeeds_when_udp_fails_and_emits_error_event() {
        let host = UdpFailHost { udp_open_calls: 0 };
        let cfg = EngineConfig {
            dht_enabled: true,
            cache_bytes: 1024 * 1024,
            ..Default::default()
        };
        let mut engine = Engine::new(host, cfg);
        let t = make_torrent();
        let hash = t.info_hash;
        engine.add_torrent_obj(t, "/tmp").expect("add");
        assert!(engine.start(&hash).is_ok(), "start must not fail on UDP");
        assert!(
            engine.dht().is_none(),
            "DHT must be disabled after UDP failure"
        );
        let evs = engine.take_events();
        assert!(
            evs.iter()
                .any(|e| matches!(e, EngineEvent::Error { code: 0, .. })),
            "expected udp_open_failed event, got {evs:?}"
        );

        assert!(engine.tick().is_ok());
        assert_eq!(engine.host.udp_open_calls, 1);
    }

    /// Host that records the dedicated LSD socket lifecycle and can feed one
    /// BT-SEARCH announce back through `udp_recv_lsd` (the port-6771 path the
    /// shared socket can never receive).
    struct LsdHost {
        lsd_open: u32,
        lsd_joins: u32,
        feed: Option<(NetAddr, alloc::vec::Vec<u8>)>,
    }

    impl crate::platform::Host for LsdHost {
        fn now_ms(&self) -> u64 {
            1_000_000
        }
        fn fill_random(&mut self, b: &mut [u8]) {
            for (i, x) in b.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(7);
            }
        }
        fn log(&mut self, _l: crate::platform::LogLevel, _m: &str) {}
        fn http_get(
            &mut self,
            _u: &str,
            _t: u64,
            _o: &mut alloc::vec::Vec<u8>,
        ) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn resolve_host(&self, _host: &str, _port: u16) -> Option<NetAddr> {
            None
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
        fn udp_send(&mut self, _a: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_multicast_send(&mut self, _a: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_join_multicast(&mut self, _a: NetAddr) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_recv(&mut self, b: &mut [u8]) -> crate::error::Result<(NetAddr, usize)> {
            if self.lsd_open == 0 {
                return self.udp_recv_lsd(b);
            }
            Err(crate::error::Error::WouldBlock)
        }
        fn udp_open_lsd(&mut self, _p: u16) -> crate::error::Result<()> {
            self.lsd_open += 1;
            Ok(())
        }
        fn udp_join_multicast_lsd(&mut self, _a: NetAddr) -> crate::error::Result<()> {
            self.lsd_joins += 1;
            Ok(())
        }
        fn udp_recv_lsd(&mut self, b: &mut [u8]) -> crate::error::Result<(NetAddr, usize)> {
            match self.feed.take() {
                Some((addr, data)) => {
                    let n = data.len().min(b.len());
                    b[..n].copy_from_slice(&data[..n]);
                    Ok((addr, n))
                }
                None => Err(crate::error::Error::WouldBlock),
            }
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

    #[test]
    fn lsd_opens_dedicated_socket_and_routes_lan_announces() {
        use crate::lsd;
        let host = LsdHost {
            lsd_open: 0,
            lsd_joins: 0,
            feed: None,
        };
        let mut engine = Engine::new(host, EngineConfig::default());
        let t = make_torrent();
        let hash = t.info_hash;
        engine.add_torrent_obj(t, "/tmp").expect("add");
        engine.start(&hash).expect("start");
        engine.tick().expect("tick");

        // The dedicated LSD socket (port 6771) must have been opened and the
        // multicast groups joined on it — the fix for "local peer never found".
        assert!(
            engine.host.lsd_open >= 1,
            "dedicated LSD socket must be opened"
        );
        assert!(
            engine.host.lsd_joins >= 1,
            "LSD multicast group must be joined on the dedicated socket"
        );

        // A neighbour announces our torrent on the LSD group → its address
        // (from the announce Port header) must be attached to the swarm for
        // connection (drive_connect_queue consumes the queue in the same
        // tick via the uTP/TCP dial, so we assert on the attached peer).
        let mut ih20 = [0u8; 20];
        ih20.copy_from_slice(hash.as_bytes());
        let msg = lsd::build_announce(&ih20, 6882, None, lsd::LSD_GROUP_V4);
        engine.host.feed = Some((NetAddr::V4([192, 168, 1, 50], 6771), msg));
        engine.tick().expect("tick");

        let attached = engine
            .sessions
            .get(&hash)
            .map(|s| {
                s.peers
                    .values()
                    .any(|p| p.addr == NetAddr::V4([192, 168, 1, 50], 6882))
            })
            .unwrap_or(false);
        assert!(
            attached,
            "LSD-discovered LAN peer (192.168.1.50:6882) must be attached to the swarm"
        );
    }

    #[test]
    fn disabled_lsd_ignores_announces_on_shared_udp_socket() {
        let host = LsdHost {
            lsd_open: 0,
            lsd_joins: 0,
            feed: None,
        };
        let mut engine = Engine::new(
            host,
            EngineConfig {
                lsd_enabled: false,
                ..Default::default()
            },
        );
        let hash = engine.add_torrent_obj(make_torrent(), "/tmp").unwrap();
        engine.start(&hash).unwrap();
        let msg = crate::lsd::build_announce(
            &hash.as_bytes().try_into().unwrap(),
            6882,
            None,
            crate::lsd::LSD_GROUP_V4,
        );
        engine.host.feed = Some((NetAddr::V4([192, 168, 1, 50], 6771), msg));
        engine.tick().unwrap();
        assert!(engine.host.feed.is_none());
        assert_eq!((engine.host.lsd_open, engine.host.lsd_joins), (0, 0));
        assert_eq!(engine.lsd_stats(), (0, 0, 0));
        assert_eq!(engine.lsd_dht_promotions(), 0);
        assert!(engine.sessions[&hash].peers.is_empty());
    }

    #[test]
    fn private_torrent_ignores_lan_discovery_in_both_directions() {
        let host = LsdHost {
            lsd_open: 0,
            lsd_joins: 0,
            feed: None,
        };
        let mut engine = Engine::new(host, EngineConfig::default());
        let mut t = make_torrent();
        t.private = true;
        let hash = engine.add_torrent_obj(t, "/tmp").unwrap();
        assert_eq!(engine.typebit_uri(&hash), Err(Error::NotSupported));
        #[cfg(feature = "libp2p")]
        assert_eq!(engine.track_libp2p(&hash), Err(Error::NotSupported));
        engine.start(&hash).unwrap();
        let msg = crate::lsd::build_announce(
            &hash.as_bytes().try_into().unwrap(),
            6882,
            None,
            crate::lsd::LSD_GROUP_V4,
        );
        engine.host.feed = Some((NetAddr::V4([192, 168, 1, 50], 6771), msg));
        engine.tick().unwrap();
        assert_eq!(engine.lsd_stats(), (0, 1, 0));
        assert_eq!(engine.lsd_dht_promotions(), 0);
        assert!(engine.sessions[&hash].peers.is_empty());
    }

    #[test]
    fn v2_lsd_uses_truncated_wire_hash_and_respects_private_flag() {
        use crate::bencode::{bytes, dict, encode_to_vec, int};
        for private in [false, true] {
            let host = LsdHost {
                lsd_open: 0,
                lsd_joins: 0,
                feed: None,
            };
            let mut engine = Engine::new(host, EngineConfig::default());
            let file = dict(vec![
                (b"length", int(1)),
                (
                    b"pieces root",
                    bytes(crate::crypto::Sha256::digest(b"x").to_vec()),
                ),
            ]);
            let tree = dict(vec![(b"x", dict(vec![(b"", file)]))]);
            let info = dict(vec![
                (b"file tree", tree),
                (b"meta version", int(2)),
                (b"name", bytes("x")),
                (b"piece length", int(16384)),
                (b"private", int(private as i64)),
            ]);
            let data = encode_to_vec(&dict(vec![(b"info", info)]));
            let hash = engine.add_torrent(&data, "/tmp").unwrap();
            let wire_hash: [u8; 20] = hash.as_bytes()[..20].try_into().unwrap();
            assert_eq!(hash.as_bytes().len(), 32);
            engine.start(&hash).unwrap();
            assert_eq!(engine.lsd_active_hashes().contains(&wire_hash), !private);
            let msg = crate::lsd::build_announce(&wire_hash, 6882, None, crate::lsd::LSD_GROUP_V4);
            engine.host.feed = Some((NetAddr::v4(192, 168, 1, 50, 6771), msg));
            engine.tick().unwrap();
            assert_eq!(engine.lsd_stats().2, u64::from(!private));
            assert_eq!(engine.lsd_dht_promotions(), usize::from(!private));
            assert_eq!(engine.sessions[&hash].peers.len(), usize::from(!private));
        }
    }

    #[test]
    fn lsd_lan_node_is_promoted_into_dht_routing_table() {
        use crate::lsd;
        let host = LsdHost {
            lsd_open: 0,
            lsd_joins: 0,
            feed: None,
        };
        let mut engine = Engine::new(host, EngineConfig::default());
        let t = make_torrent();
        let hash = t.info_hash;
        engine.add_torrent_obj(t, "/tmp").expect("add");
        engine.start(&hash).expect("start");
        engine.tick().expect("tick");

        // An empty DHT table (no bootstrap seeds in this test host).
        assert_eq!(engine.dht().unwrap().table().size(), 0);

        // A valid LAN announce for our torrent → the source must be
        // promoted into the DHT routing table (discover → route), so the
        // LAN node becomes a low-latency DHT neighbour.
        let mut ih20 = [0u8; 20];
        ih20.copy_from_slice(hash.as_bytes());
        let msg = lsd::build_announce(&ih20, 6882, None, lsd::LSD_GROUP_V4);
        engine.host.feed = Some((NetAddr::V4([192, 168, 1, 77], 6771), msg));
        engine.tick().expect("tick");

        assert!(
            engine.dht().unwrap().table().size() >= 1,
            "the announcing LAN node must be promoted into the DHT routing table"
        );
        assert_eq!(
            engine.lsd_dht_promotions(),
            1,
            "one distinct LAN source promoted"
        );

        // The same neighbour announcing again within the window is not
        // re-promoted (bounded) — but a NEW neighbour is. (ZERO placeholders
        // collapse by id in the routing table, so we assert on the promotion
        // counter, not the table size.)
        let mut ih20b = [0u8; 20];
        ih20b.copy_from_slice(hash.as_bytes());
        let msg2 = lsd::build_announce(&ih20b, 6883, None, lsd::LSD_GROUP_V4);
        engine.host.feed = Some((NetAddr::V4([192, 168, 1, 88], 6771), msg2));
        engine.tick().expect("tick");
        assert_eq!(
            engine.lsd_dht_promotions(),
            2,
            "a second distinct LAN node must also be promoted"
        );
    }

    /// Host that counts LSD multicast announces (v4 + v6 each count once).
    struct BurstHost {
        sends: usize,
        tcp_bytes: usize,
        now: u64,
    }

    impl crate::platform::Host for BurstHost {
        fn now_ms(&self) -> u64 {
            self.now
        }
        fn fill_random(&mut self, b: &mut [u8]) {
            for (i, x) in b.iter_mut().enumerate() {
                *x = (i as u8).wrapping_mul(7);
            }
        }
        fn log(&mut self, _l: crate::platform::LogLevel, _m: &str) {}
        fn http_get(
            &mut self,
            _u: &str,
            _t: u64,
            _o: &mut alloc::vec::Vec<u8>,
        ) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn resolve_host(&self, _host: &str, _port: u16) -> Option<NetAddr> {
            None
        }
        fn tcp_connect(&mut self, _a: &NetAddr) -> crate::error::Result<ConnId> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_connect_done(&mut self, _id: ConnId) -> crate::error::Result<()> {
            Err(crate::error::Error::NotSupported)
        }
        fn tcp_send(&mut self, _id: ConnId, data: &[u8]) -> crate::error::Result<usize> {
            self.tcp_bytes += data.len();
            Ok(data.len())
        }
        fn tcp_recv(&mut self, _id: ConnId, _b: &mut [u8]) -> crate::error::Result<usize> {
            Err(crate::error::Error::WouldBlock)
        }
        fn tcp_close(&mut self, _id: ConnId) {}
        fn udp_open(&mut self, _p: u16) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_send(&mut self, _a: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_multicast_send(&mut self, _a: &NetAddr, _d: &[u8]) -> crate::error::Result<()> {
            self.sends += 1;
            Ok(())
        }
        fn udp_join_multicast(&mut self, _a: NetAddr) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_recv(&mut self, _b: &mut [u8]) -> crate::error::Result<(NetAddr, usize)> {
            Err(crate::error::Error::WouldBlock)
        }
        fn udp_open_lsd(&mut self, _p: u16) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_join_multicast_lsd(&mut self, _a: NetAddr) -> crate::error::Result<()> {
            Ok(())
        }
        fn udp_recv_lsd(&mut self, _b: &mut [u8]) -> crate::error::Result<(NetAddr, usize)> {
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

    #[test]
    fn lsd_burst_announces_when_active_set_changes() {
        // A freshly-started (or just-completed) seed must be discoverable by
        // LAN neighbours within seconds, not after the round-robin's next
        // minute boundary. The active-set-change burst is the mechanism.
        let host = BurstHost {
            sends: 0,
            tcp_bytes: 0,
            now: 1_000_000,
        };
        let mut engine = Engine::new(host, EngineConfig::default());
        let t1 = make_torrent();
        let h1 = t1.info_hash;
        engine.add_torrent_obj(t1, "/tmp").expect("add");
        engine.start(&h1).expect("start");
        engine.tick().expect("tick");
        // startup: set changed {} -> {h1} → burst 1 hash × (v4+v6) = 2 sends
        assert_eq!(
            engine.host.sends, 2,
            "startup burst must announce the one active hash on both groups"
        );

        // Steady state: an immediate second tick must NOT re-announce
        // (round-robin is held back by the burst).
        engine.tick().expect("tick");
        assert_eq!(engine.host.sends, 2, "no re-announce without a set change");

        // A second torrent becomes active → set changes → immediate burst of
        // BOTH hashes (2 × 2 groups = 4 sends).
        let mut t2 = make_torrent();
        // give it a distinct infohash (the torrent is only used for the
        // session hash; pieces are never fetched in this test)
        let b = t2.info_hash.as_bytes();
        let mut alt = [0u8; 20];
        if b.len() >= 20 {
            alt.copy_from_slice(&b[..20]);
        }
        alt[19] ^= 0xFF;
        t2.info_hash = crate::metainfo::InfoHash::v1(alt);
        let h2 = t2.info_hash;
        engine.add_torrent_obj(t2, "/tmp").expect("add");
        engine.start(&h2).expect("start");
        engine.tick().expect("tick");
        assert_eq!(
            engine.host.sends,
            2 + 4,
            "set change must burst-announce all active hashes"
        );
    }

    #[test]
    fn saturated_upload_rotates_between_ready_connections() {
        let mut cfg = EngineConfig {
            global_upload_limit_bps: 1024,
            lsd_enabled: false,
            dht_enabled: false,
            ..Default::default()
        };
        cfg.session.use_default_trackers = false;
        let host = BurstHost {
            sends: 0,
            tcp_bytes: 0,
            now: 1_000_000,
        };
        let mut engine = Engine::new(host, cfg);
        let hash = engine.add_torrent_obj(make_torrent(), "/tmp").unwrap();
        engine.start(&hash).unwrap();
        for id in 1..=3 {
            let mut peer = crate::swarm::Peer::new(
                id,
                NetAddr::v4(192, 0, 2, id as u8, 6881),
                1,
                DiscoverySource::Manual,
                4,
            );
            peer.phase = crate::swarm::PeerPhase::Ready;
            peer.connected_at = engine.host.now;
            peer.last_active = engine.host.now;
            peer.out.resize(65536, 0);
            engine
                .sessions
                .get_mut(&hash)
                .unwrap()
                .peers
                .insert(id, peer);
            engine.conn_owner.insert(id, hash);
        }
        for turn in 0..9 {
            engine.tick().unwrap();
            assert_eq!(engine.last_upload_turn, Some(turn % 3 + 1));
            engine.host.now += 1000;
        }
        assert_eq!(
            engine.host.tcp_bytes as u64,
            engine.global_up.capacity() + 8 * 1024
        );
    }

    #[test]
    fn http_only_start_never_touches_udp() {
        let host = UdpFailHost { udp_open_calls: 0 };
        let cfg = EngineConfig {
            dht_enabled: false,
            port_mapping: false,
            cache_bytes: 1024 * 1024,
            session: SessionConfig {
                save_dir: String::from("/tmp"),
                use_default_trackers: false,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut engine = Engine::new(host, cfg);
        let t = make_torrent();
        let hash = t.info_hash;
        engine.add_torrent_obj(t, "/tmp").expect("add");

        assert!(engine.start(&hash).is_ok());
        assert_eq!(
            engine.host.udp_open_calls, 0,
            "UDP must not be opened for an HTTP-only torrent"
        );
        assert!(engine.tick().is_ok());
    }
}
