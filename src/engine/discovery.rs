//! Opt-in provider discovery over authenticated libp2p connections.
//!
//! The DHT key is the full binary info hash. A provider record identifies a
//! peer, never a BitTorrent endpoint. We pair the IP of its Noise connection
//! with the BT port that this peer reports over Identify. Payloads still go
//! through the normal BitTorrent handshake, scheduler and hash checks.

use super::{DiscoverySource, Engine, Error, Host, InfoHash, Result, TorrentSession};
use crate::host_std::from_socket_addr;
use libp2p::futures::{FutureExt, StreamExt};
use libp2p::kad::{
    self,
    store::{MemoryStore, RecordStore},
    GetProvidersOk, QueryResult, RecordKey,
};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{ConnectionId, NetworkBehaviour, SwarmEvent};
use libp2p::{connection_limits, identify, noise, tcp, yamux, StreamProtocol, Swarm, SwarmBuilder};
pub use libp2p::{identity, Multiaddr, PeerId};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

const PROTOCOL: &str = "/typebit/kad/1.0.0";
const MAX_WATCHES: usize = 256;
const MAX_PENDING: usize = 512;
const MAX_QUERIES: usize = 16;
const LOOKUP_INTERVAL: Duration = Duration::from_secs(60);
const INITIAL_RETRY: Duration = Duration::from_secs(3);
const PUBLISH_INTERVAL: Duration = Duration::from_secs(240);
const PROVIDER_TTL: Duration = Duration::from_secs(600);
const REMOTE_PROVIDERS: usize = 768;

/// A separate TCP listener and identity for the TypeBit routing network.
/// Bootstrap peers are supplied by the application. The first node can start
/// with an empty list. Port zero requests an ephemeral libp2p listener.
pub struct DiscoveryConfig {
    /// Reuse a persisted keypair for stable bootstrap addresses.
    pub identity: identity::Keypair,
    /// Local libp2p socket, distinct from the BitTorrent listen socket.
    pub listen: SocketAddr,
    /// Reachable libp2p socket when a port mapping is in use.
    pub external: Option<SocketAddr>,
    /// Expected peer identities and their libp2p TCP addresses.
    pub bootstrap: Vec<(PeerId, SocketAddr)>,
}

impl DiscoveryConfig {
    /// Start with an ephemeral Ed25519 identity and no implicit routers.
    pub fn new(listen: SocketAddr) -> Self {
        Self {
            identity: identity::Keypair::generate_ed25519(),
            listen,
            external: None,
            bootstrap: Vec::new(),
        }
    }
}

// The derive generates an unreachable conversion for the connection limits
// behaviour's uninhabited event. Keep the exception local to generated code.
#[allow(unreachable_code)]
mod behaviour {
    use super::*;
    #[derive(NetworkBehaviour)]
    pub(super) struct Behaviour {
        pub(super) limits: connection_limits::Behaviour,
        pub(super) kad: kad::Behaviour<MemoryStore>,
        pub(super) identify: identify::Behaviour,
    }
}
use behaviour::{Behaviour, BehaviourEvent};

struct Watch {
    next_lookup: Instant,
    lookup_delay: Duration,
    next_publish: Instant,
    publishing: bool,
    lookup: Option<kad::QueryId>,
    publish: Option<kad::QueryId>,
}

struct Connection {
    peer: PeerId,
    ip: IpAddr,
    identified: bool,
    bt_port: Option<u16>,
}

/// The engine polls this swarm on each tick. No background task owns a
/// torrent session or has access to its files.
pub struct Discovery {
    swarm: Swarm<Behaviour>,
    runtime: tokio::runtime::Handle,
    watches: BTreeMap<InfoHash, Watch>,
    connections: BTreeMap<ConnectionId, Connection>,
    pending: BTreeMap<(PeerId, InfoHash), Instant>,
    // MemoryStore expires records on access. Sweep cold keys too, preserving
    // room for local publications even when remote peers send many keys.
    providers: HashMap<(RecordKey, PeerId), Instant>,
    next_sweep: Instant,
    bootstrap: Vec<(PeerId, SocketAddr)>,
    retry: Instant,
    bt_port: u16,
    advertise_listener: bool,
}

fn address(sock: SocketAddr) -> Multiaddr {
    Multiaddr::from(sock.ip()).with(Protocol::Tcp(sock.port()))
}

fn ip(addr: &Multiaddr) -> Option<IpAddr> {
    match addr.iter().next()? {
        Protocol::Ip4(v4) => Some(v4.into()),
        Protocol::Ip6(v6) => Some(v6.to_canonical()),
        _ => None,
    }
}

fn matches_endpoint(addr: &Multiaddr, conn: &Connection) -> bool {
    let mut parts = addr.iter().skip(1);
    ip(addr) == Some(conn.ip)
        && matches!(parts.next(), Some(Protocol::Tcp(port)) if port != 0)
        && parts.next().is_none_or(|p| p == Protocol::P2p(conn.peer))
        && parts.next().is_none()
}

fn key(hash: &InfoHash) -> RecordKey {
    RecordKey::new(&hash.as_bytes())
}

impl Discovery {
    fn new(cfg: DiscoveryConfig, bt_port: u16) -> Result<Self> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| Error::NotSupported)?;
        let id = cfg.identity.public().to_peer_id();
        let invalid =
            |a: &SocketAddr| a.port() == 0 || a.ip().is_unspecified() || a.ip().is_multicast();
        if cfg.bootstrap.len() > 64
            || cfg
                .bootstrap
                .iter()
                .any(|(peer, a)| *peer == id || invalid(a))
            || cfg.external.as_ref().is_some_and(invalid)
        {
            return Err(Error::InvalidInput);
        }
        let store = MemoryStore::with_config(
            id,
            kad::store::MemoryStoreConfig {
                max_records: 0,
                max_value_bytes: 0,
                max_providers_per_key: 20,
                max_provided_keys: REMOTE_PROVIDERS + MAX_WATCHES,
            },
        );
        let mut config = kad::Config::new(StreamProtocol::new(PROTOCOL));
        config
            .set_query_timeout(Duration::from_secs(20))
            .set_max_packet_size(16 * 1024)
            .set_provider_record_ttl(Some(PROVIDER_TTL))
            // Schedule renewals alongside lookups so they share the query cap
            // and can be cancelled during a pause or a private metadata switch.
            .set_provider_publication_interval(None)
            .set_record_filtering(kad::StoreInserts::FilterBoth);
        let mut kad = kad::Behaviour::with_config(id, store, config);
        kad.set_mode(Some(kad::Mode::Server));
        let identify = identify::Behaviour::new(
            identify::Config::new(PROTOCOL.into(), cfg.identity.public())
                .with_agent_version(format!(
                    "typebit/{} bt/{bt_port}",
                    env!("CARGO_PKG_VERSION")
                ))
                .with_cache_size(0),
        );
        let limits = connection_limits::Behaviour::new(
            connection_limits::ConnectionLimits::default()
                .with_max_pending_incoming(Some(16))
                .with_max_pending_outgoing(Some(32))
                .with_max_established(Some(64))
                .with_max_established_per_peer(Some(1)),
        );
        let mut swarm = SwarmBuilder::with_existing_identity(cfg.identity)
            .with_tokio()
            .with_tcp(
                tcp::Config::default().nodelay(true),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(|_| Error::Crypto)?
            .with_behaviour(|_| Behaviour {
                limits,
                kad,
                identify,
            })
            .map_err(|_| Error::Internal)?
            .with_swarm_config(|c| c.with_idle_connection_timeout(Duration::from_secs(90)))
            .build();
        swarm
            .listen_on(address(cfg.listen))
            .map_err(|_| Error::Io)?;
        if let Some(external) = cfg.external {
            swarm.add_external_address(address(external));
        }
        Ok(Self {
            swarm,
            runtime,
            watches: BTreeMap::new(),
            connections: BTreeMap::new(),
            pending: BTreeMap::new(),
            providers: HashMap::new(),
            next_sweep: Instant::now(),
            bootstrap: cfg.bootstrap,
            retry: Instant::now(),
            bt_port,
            advertise_listener: cfg.external.is_none() && !cfg.listen.ip().is_unspecified(),
        })
    }

    /// Authenticated identity to give to other bootstrap clients.
    pub fn peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Bound addresses become available after the first listener event.
    pub fn listeners(&self) -> impl Iterator<Item = &Multiaddr> {
        self.swarm.listeners()
    }

    /// Number of unexpired remote provider announcements held locally.
    pub fn provider_count(&self) -> usize {
        let now = Instant::now();
        self.providers
            .values()
            .filter(|&&deadline| deadline > now)
            .count()
    }

    /// Whether the last tick registered this torrent as a local provider.
    /// This does not imply that other routers have received the announcement.
    pub fn is_providing(&self, hash: &InfoHash) -> bool {
        self.watches.get(hash).is_some_and(|w| w.publishing)
    }

    /// Whether this public or unresolved torrent is registered, including during a pause.
    pub fn is_tracking(&self, hash: &InfoHash) -> bool {
        self.watches.contains_key(hash)
    }

    fn stop(&mut self, hash: &InfoHash) {
        if let Some(w) = self.watches.remove(hash) {
            let kad = &mut self.swarm.behaviour_mut().kad;
            kad.stop_providing(&key(hash));
            for id in [w.lookup, w.publish].into_iter().flatten() {
                if let Some(mut query) = kad.query_mut(&id) {
                    query.finish();
                }
            }
            self.pending.retain(|(_, h), _| h != hash);
        }
    }

    fn schedule(&mut self, sessions: &BTreeMap<InfoHash, TorrentSession>, now: Instant) {
        let routed = self.connections.values().any(|c| c.identified);
        if now >= self.retry && !routed && !self.bootstrap.is_empty() {
            for &(peer, socket) in &self.bootstrap {
                self.swarm
                    .behaviour_mut()
                    .kad
                    .add_address(&peer, address(socket));
            }
            let _ = self.swarm.behaviour_mut().kad.bootstrap();
            self.retry = now + Duration::from_secs(30);
        }
        let kad = &mut self.swarm.behaviour_mut().kad;
        if now >= self.next_sweep {
            self.providers.retain(|(key, peer), deadline| {
                if *deadline > now {
                    return true;
                }
                kad.store_mut().remove_provider(key, peer);
                false
            });
            self.next_sweep = now + Duration::from_secs(15);
        }
        // A query with no routes completes locally. Avoid consuming its retry
        // interval while bootstrap is still negotiating the first connection.
        let mut slots = if routed {
            MAX_QUERIES.saturating_sub(kad.iter_queries().count())
        } else {
            0
        };
        self.watches.retain(|hash, watch| {
            let public = sessions.get(hash).filter(|s| !s.is_private());
            let session = public.filter(|s| s.is_active());
            let serve = self.bt_port != 0
                && session.is_some_and(|s| s.torrent.is_some() && s.pieces.have_count() > 0);
            if !serve || !routed {
                watch.next_publish = now;
                if !serve && watch.publishing {
                    kad.stop_providing(&key(hash));
                    watch.publishing = false;
                }
                if let Some(mut q) = watch.publish.take().and_then(|id| kad.query_mut(&id)) {
                    q.finish();
                }
            }
            if !routed || session.is_none_or(|s| s.selection_complete()) {
                if let Some(mut q) = watch.lookup.take().and_then(|id| kad.query_mut(&id)) {
                    q.finish();
                }
                watch.next_lookup = now;
                watch.lookup_delay = INITIAL_RETRY;
            } else if slots > 0 && now >= watch.next_lookup && watch.lookup.is_none() {
                watch.lookup = Some(kad.get_providers(key(hash)));
                watch.next_lookup = now + watch.lookup_delay;
                watch.lookup_delay = (watch.lookup_delay * 2).min(LOOKUP_INTERVAL);
                slots -= 1;
            }
            if slots > 0 && serve && now >= watch.next_publish && watch.publish.is_none() {
                watch.next_publish = now + LOOKUP_INTERVAL;
                if let Ok(id) = kad.start_providing(key(hash)) {
                    watch.publish = Some(id);
                    watch.publishing = true;
                    watch.next_publish = now + PUBLISH_INTERVAL;
                    slots -= 1;
                }
            }
            // Private metadata is final. Free the subscription slot after
            // cancelling outstanding work, but retain paused public tasks.
            public.is_some()
        });
    }

    pub(super) fn drive(&mut self, sessions: &mut BTreeMap<InfoHash, TorrentSession>, ms: u64) {
        let runtime = self.runtime.clone();
        let _guard = runtime.enter();
        let now = Instant::now();
        self.schedule(sessions, now);
        for _ in 0..64 {
            let Some(Some(event)) = self.swarm.next().now_or_never() else {
                break;
            };
            match event {
                SwarmEvent::NewListenAddr { address, .. } if self.advertise_listener => {
                    self.swarm.add_external_address(address);
                }
                SwarmEvent::ExpiredListenAddr { address, .. } if self.advertise_listener => {
                    self.swarm.remove_external_address(&address);
                }
                SwarmEvent::ConnectionEstablished {
                    peer_id,
                    connection_id,
                    endpoint,
                    ..
                } => {
                    if let Some(ip) = ip(endpoint.get_remote_address()) {
                        self.connections.insert(
                            connection_id,
                            Connection {
                                peer: peer_id,
                                ip,
                                identified: false,
                                bt_port: None,
                            },
                        );
                    }
                }
                SwarmEvent::ConnectionClosed { connection_id, .. } => {
                    self.connections.remove(&connection_id);
                }
                SwarmEvent::Behaviour(BehaviourEvent::Identify(identify::Event::Received {
                    connection_id,
                    peer_id,
                    info,
                })) if info.protocol_version == PROTOCOL
                    && info.public_key.to_peer_id() == peer_id =>
                {
                    let Some(remote) = self.connections.get_mut(&connection_id) else {
                        continue;
                    };
                    remote.identified = true;
                    remote.bt_port = info
                        .agent_version
                        .strip_prefix("typebit/")
                        .and_then(|s| s.split_once(" bt/"))
                        .and_then(|(_, p)| p.parse::<u16>().ok())
                        .filter(|&p| p != 0);
                    for addr in info
                        .listen_addrs
                        .into_iter()
                        .filter(|a| matches_endpoint(a, remote))
                        .take(4)
                    {
                        self.swarm.behaviour_mut().kad.add_address(&peer_id, addr);
                    }
                }
                SwarmEvent::Behaviour(BehaviourEvent::Kad(event)) => self.kad_event(event, now),
                _ => {}
            }
        }
        self.pending.retain(|(peer, hash), deadline| {
            let Some(s) = sessions
                .get_mut(hash)
                .filter(|s| s.is_active() && !s.is_private() && !s.selection_complete())
            else {
                return false;
            };
            if *deadline <= now {
                return false;
            }
            let Some(remote) = self.connections.values().find(|c| c.peer == *peer) else {
                return true;
            };
            let Some(port) = remote.bt_port else {
                return true;
            };
            s.enqueue_peer(
                from_socket_addr(SocketAddr::new(remote.ip, port)),
                DiscoverySource::Libp2p,
                ms,
            );
            false
        });
    }

    fn kad_event(&mut self, event: kad::Event, now: Instant) {
        match event {
            kad::Event::InboundRequest {
                request:
                    kad::InboundRequest::AddProvider {
                        record: Some(mut r),
                    },
                ..
            } if matches!(r.key.as_ref().len(), 20 | 32) => {
                // Never propagate arbitrary third-party addresses from a provider.
                let Some(c) = self.connections.values().find(|c| c.peer == r.provider) else {
                    return;
                };
                r.addresses.retain(|a| matches_endpoint(a, c));
                r.addresses.truncate(4);
                let entry = (r.key.clone(), r.provider);
                let store = self.swarm.behaviour_mut().kad.store_mut();
                if !self.providers.contains_key(&entry)
                    && (self.providers.len() >= REMOTE_PROVIDERS
                        || self
                            .providers
                            .keys()
                            .filter(|(_, p)| *p == r.provider)
                            .count()
                            >= 64
                        || store.providers(&r.key).len() >= 19)
                {
                    return;
                }
                if store.add_provider(r).is_ok() {
                    self.providers.insert(entry, now + PROVIDER_TTL);
                }
            }
            kad::Event::OutboundQueryProgressed {
                id, result, step, ..
            } => {
                if let Some((hash, watch)) =
                    self.watches.iter_mut().find(|(_, w)| w.lookup == Some(id))
                {
                    if step.last {
                        watch.lookup = None;
                        // A slow query must yield its slot to other torrents.
                        watch.next_lookup = watch.next_lookup.max(now + INITIAL_RETRY);
                    }
                    if let QueryResult::GetProviders(Ok(GetProvidersOk::FoundProviders {
                        providers,
                        ..
                    })) = result
                    {
                        for peer in providers {
                            if self.pending.len() >= MAX_PENDING {
                                break;
                            }
                            if peer == *self.swarm.local_peer_id() {
                                continue;
                            }
                            watch.next_lookup = now + LOOKUP_INTERVAL;
                            watch.lookup_delay = INITIAL_RETRY;
                            self.pending
                                .insert((peer, *hash), now + Duration::from_secs(20));
                            if !self.swarm.is_connected(&peer) {
                                let _ = self.swarm.dial(peer);
                            }
                        }
                    }
                } else if step.last {
                    if let Some(w) = self.watches.values_mut().find(|w| w.publish == Some(id)) {
                        w.publish = None;
                        if matches!(result, QueryResult::StartProviding(Err(_))) {
                            w.next_publish = now + INITIAL_RETRY;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

impl<H: Host> Engine<H> {
    /// Start a routing node inside a Tokio runtime with I/O and time enabled.
    /// Call [`Self::track_libp2p`] for each public swarm to participate in.
    pub fn enable_libp2p(&mut self, config: DiscoveryConfig) -> Result<()> {
        if self.cfg.proxy.is_some() {
            return Err(Error::NotSupported);
        }
        if self.discovery.is_some() {
            return Err(Error::InvalidInput);
        }
        self.discovery = Some(Box::new(Discovery::new(config, self.cfg.listen_port)?));
        Ok(())
    }

    /// Inspect the running routing node.
    pub fn libp2p(&self) -> Option<&Discovery> {
        self.discovery.as_deref()
    }

    /// Look up this hash on libp2p. An unresolved link discloses its hash
    /// during lookup. Publication requires known public metadata and data.
    pub fn track_libp2p(&mut self, hash: &InfoHash) -> Result<()> {
        let s = self.sessions.get(hash).ok_or(Error::NotFound)?;
        if s.is_private() || self.cfg.proxy.is_some() {
            return Err(Error::NotSupported);
        }
        let node = self.discovery.as_mut().ok_or(Error::NotSupported)?;
        if node.watches.contains_key(hash) {
            return Ok(());
        }
        if node.watches.len() >= MAX_WATCHES {
            return Err(Error::Full);
        }
        let now = Instant::now();
        node.watches.insert(
            *hash,
            Watch {
                next_lookup: now,
                next_publish: now,
                lookup_delay: INITIAL_RETRY,
                publishing: false,
                lookup: None,
                publish: None,
            },
        );
        Ok(())
    }

    /// Stop local queries and publication. Remote records expire by TTL.
    pub fn untrack_libp2p(&mut self, hash: &InfoHash) {
        if let Some(d) = &mut self.discovery {
            d.stop(hash);
        }
    }

    /// Close all libp2p connections and forget subscriptions.
    pub fn disable_libp2p(&mut self) {
        self.discovery = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_addresses_must_match_the_authenticated_connection() {
        let peer = PeerId::random();
        let conn = Connection {
            peer,
            ip: "192.0.2.1".parse().unwrap(),
            identified: true,
            bt_port: Some(6881),
        };
        let endpoint = address("192.0.2.1:3000".parse().unwrap());
        assert!(matches_endpoint(&endpoint, &conn));
        assert!(matches_endpoint(
            &endpoint.clone().with(Protocol::P2p(peer)),
            &conn
        ));
        for addr in [
            endpoint.clone().with(Protocol::P2p(PeerId::random())),
            endpoint
                .with(Protocol::P2p(peer))
                .with(Protocol::P2pCircuit),
            address("192.0.2.2:3000".parse().unwrap()),
            address("192.0.2.1:0".parse().unwrap()),
            "/ip4/192.0.2.1/udp/3000".parse().unwrap(),
        ] {
            assert!(!matches_endpoint(&addr, &conn), "{addr}");
        }
    }
}
