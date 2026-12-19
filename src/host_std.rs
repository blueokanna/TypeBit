//! OS-backed [`Host`] for desktop/server builds (feature `std`).
//!
//! Complete runnable host: HTTP via `courierust` (tracker, web seeds),
//! non-blocking TCP peers, a UDP socket (DHT + UDP trackers), file-backed
//! disk I/O. Peer sockets are non-blocking. Direct HTTP tracker announces run
//! on bounded background threads, as do web seeds and engine DNS lookups. Disk calls and
//! the synchronous HTTP and DNS hooks run on their caller's thread.
//! `courierust` applies the HTTP timeout to transport
//! progress on each attempt. DNS, redirects and successive reads can extend
//! the elapsed time for a request.

use crate::platform::{ConnId, DiskId};
use crate::{Error, Host, LogLevel, NetAddr};
use courierust::courierust_client::{Client, ClientConfig, TlsSettings};
use courierust::courierust_http::Method;
pub use recurse_x::{Resolver, ResolverConfig};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{
    Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, ToSocketAddrs, UdpSocket,
};
use std::time::Duration;

mod ranges;

/// Hard cap on a full HTTP response body collected by [`Host::http_get`]
/// (tracker announces, tracker lists, UPnP device descriptions). A tracker
/// is an untrusted network peer; without this bound a hostile tracker (or
/// a MITM on plaintext HTTP) could stream an unbounded body and exhaust
/// memory (CWE-770). Real tracker responses with hundreds of peers are
/// a few KB; even the community tracker list is well under 1 MiB.
pub(crate) const MAX_HTTP_BODY: usize = 4 * 1024 * 1024;

type TrackerJob = std::thread::JoinHandle<crate::Result<Vec<u8>>>;

fn resolve_addresses(resolver: Option<&Resolver>, host: &str, port: u16) -> Vec<NetAddr> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return vec![from_socket_addr(SocketAddr::new(ip, port))];
    }
    let mut addresses: Vec<_> = match resolver {
        Some(resolver) => {
            let Ok(name) = recurse_x::Name::from_ascii(host) else {
                return Vec::new();
            };
            resolver
                .resolve_addresses(&name)
                .into_iter()
                .map(|ip| from_socket_addr(SocketAddr::new(ip, port)))
                .collect()
        }
        None => (host, port)
            .to_socket_addrs()
            .into_iter()
            .flatten()
            .map(from_socket_addr)
            .collect(),
    };
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

fn get_http_body(client: &Client, url: &str, timeout_ms: u64) -> crate::Result<Vec<u8>> {
    let resp = client
        .request(url, Method::GET)
        .timeout(Duration::from_millis(timeout_ms))
        .send()
        .map_err(http_error)?;
    if resp.status.as_u16() != 200 {
        return Err(Error::Tracker);
    }
    resp.body
        .collect_limited(MAX_HTTP_BODY)
        .map(|body| body.into_vec())
        .map_err(|_| Error::Io)
}

fn http_error(err: courierust::courierust_error::Error) -> Error {
    use courierust::courierust_error::ErrorKind;
    match err.kind {
        ErrorKind::Timeout => Error::Timeout,
        ErrorKind::Overflow => Error::TooLarge,
        _ => Error::Io,
    }
}

/// Map an engine endpoint onto a std socket address.
fn to_socket_addr(a: &NetAddr) -> SocketAddr {
    match *a {
        NetAddr::V4(ip, port) => SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]),
            port,
        )),
        NetAddr::V6(ip, port) => SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(
                u16::from_be_bytes([ip[0], ip[1]]),
                u16::from_be_bytes([ip[2], ip[3]]),
                u16::from_be_bytes([ip[4], ip[5]]),
                u16::from_be_bytes([ip[6], ip[7]]),
                u16::from_be_bytes([ip[8], ip[9]]),
                u16::from_be_bytes([ip[10], ip[11]]),
                u16::from_be_bytes([ip[12], ip[13]]),
                u16::from_be_bytes([ip[14], ip[15]]),
            ),
            port,
            0,
            0,
        )),
    }
}

/// Map a std socket address back onto an engine endpoint. IPv4-mapped IPv6
/// addresses (`::ffff:a.b.c.d`, as reported by dual-stack sockets) are
/// normalized back to real IPv4 so the engine's address-family logic
/// (subnet keys, compact encodings, LSD peer ports) sees true endpoints.
pub(crate) fn from_socket_addr(sa: SocketAddr) -> NetAddr {
    match sa {
        SocketAddr::V4(v4) => NetAddr::V4(v4.ip().octets(), v4.port()),
        SocketAddr::V6(v6) => {
            let ip = v6.ip().octets();
            if ip[..10] == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0] && ip[10] == 0xff && ip[11] == 0xff {
                NetAddr::V4([ip[12], ip[13], ip[14], ip[15]], v6.port())
            } else {
                NetAddr::V6(ip, v6.port())
            }
        }
    }
}

/// A complete std host: courierust HTTP + native non-blocking TCP/UDP + files.
pub struct StdHost {
    http: Client,
    resolver: Option<Resolver>,
    tracker_jobs: HashMap<u64, TrackerJob>,
    ranges: Option<ranges::Workers>,
    dns_jobs: HashMap<(String, u16), std::thread::JoinHandle<Vec<NetAddr>>>,
    dns_cache: HashMap<(String, u16), (std::time::Instant, Vec<NetAddr>)>,
    next_job: u64,
    /// Open peer connections (conn id → stream).
    tcp: HashMap<ConnId, TcpStream>,
    listener: Option<std::net::TcpListener>,
    /// Next TCP conn id (1-based so 0 stays a "no handle" sentinel).
    next_tcp: ConnId,
    /// UDP socket for DHT / UDP trackers / LSD. Preferentially a dual-stack
    /// (IPv4+IPv6) socket so one socket serves both address families,
    /// including the BEP-14 v6 multicast group; falls back to IPv4-only on
    /// hosts without IPv6. Opened through `socket2` (for `set_only_v6` and
    /// the IPv6 multicast hop limit — neither is exposed by std) and then
    /// converted to `UdpSocket` so all runtime I/O stays unsafe-free.
    udp: Option<UdpSocket>,
    /// Whether the UDP socket is dual-stack (IPv4+IPv6). When true, IPv4
    /// destinations are sent as IPv4-mapped IPv6 addresses — Windows
    /// rejects native AF_INET sockaddrs on an AF_INET6 dual-stack socket.
    udp_dual_stack: bool,
    /// Dedicated LSD (BEP-14) socket bound to the fixed port 6771 so LAN
    /// multicast announces are actually received (the shared UDP socket is
    /// bound to the BT listen port and can never hear them).
    lsd_udp: Option<UdpSocket>,
    /// Whether the LSD socket is dual-stack (mirror of `udp_dual_stack`).
    lsd_udp_dual_stack: bool,
    /// Open files (disk id → file).
    disk: HashMap<DiskId, File>,
    /// Next disk id (1-based).
    next_disk: DiskId,
}

impl StdHost {
    /// Create a host with a default `courierust` client.
    pub fn new() -> Self {
        let tls = TlsSettings::with_system_roots().ok().map(|mut settings| {
            settings.alpn = vec![b"http/1.1".to_vec()];
            settings
        });
        StdHost {
            resolver: None,
            tracker_jobs: HashMap::new(),
            ranges: None,
            dns_jobs: HashMap::new(),
            dns_cache: HashMap::new(),
            next_job: 1,
            http: Client::with_config(ClientConfig {
                tls,
                max_body: MAX_HTTP_BODY,
                ..ClientConfig::default()
            }),
            tcp: HashMap::new(),
            listener: None,
            next_tcp: 1,
            udp: None,
            udp_dual_stack: false,
            lsd_udp: None,
            lsd_udp_dual_stack: false,
            disk: HashMap::new(),
            next_disk: 1,
        }
    }

    /// Use a shared RecurseX resolver for engine DNS (DHT and UDP trackers).
    /// This is exclusive. A failed lookup never falls back to the OS resolver.
    /// HTTP clients and external processes manage their own DNS.
    pub fn with_resolver(resolver: Resolver) -> Self {
        Self {
            resolver: Some(resolver),
            ..Self::new()
        }
    }

    /// Listen for inbound peers. Pass the returned port to `EngineConfig::listen_port`.
    pub fn listen_tcp(&mut self, addr: SocketAddr) -> std::io::Result<SocketAddr> {
        let listener = std::net::TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let bound = listener.local_addr()?;
        self.listener = Some(listener);
        Ok(bound)
    }

    /// Open a dual-stack (IPv4+IPv6) non-blocking UDP socket bound to the
    /// IPv6 wildcard with V6ONLY disabled. The IPv6 multicast hop limit is
    /// set here once — it persists on the fd after conversion to
    /// `UdpSocket`.
    fn open_dual_stack(port: u16) -> crate::Result<UdpSocket> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .map_err(|_| Error::Io)?;
        sock.set_only_v6(false).map_err(|_| Error::Io)?;
        let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
        sock.bind(&bind_addr.into()).map_err(|_| Error::Io)?;
        sock.set_nonblocking(true).map_err(|_| Error::Io)?;
        // IPv6 multicast hop limit for LSD (BEP-14): org/site scope.
        let _ = sock.set_multicast_hops_v6(16);
        Ok(sock.into())
    }

    /// Fallback when dual-stack is unavailable (IPv6 disabled on the host):
    /// an IPv4-only non-blocking UDP socket bound to `0.0.0.0:port`.
    fn open_v4_only(port: u16) -> crate::Result<UdpSocket> {
        let sock = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .map_err(|_| Error::Io)?;
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        sock.bind(&bind_addr.into()).map_err(|_| Error::Io)?;
        sock.set_nonblocking(true).map_err(|_| Error::Io)?;
        Ok(sock.into())
    }

    /// The destination `SocketAddr` to hand the UDP socket. On a dual-stack
    /// socket, Windows requires IPv4 destinations in IPv4-mapped form
    /// (`::ffff:a.b.c.d`), so V4 addresses are mapped when the socket is
    /// dual-stack (harmless on Unix, which accepts both forms).
    fn send_sock_addr(&self, a: &NetAddr) -> SocketAddr {
        match *a {
            NetAddr::V4(ip, port) if self.udp_dual_stack => SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(
                    0,
                    0,
                    0,
                    0,
                    0,
                    0xffff,
                    u16::from_be_bytes([ip[0], ip[1]]),
                    u16::from_be_bytes([ip[2], ip[3]]),
                ),
                port,
                0,
                0,
            )),
            _ => to_socket_addr(a),
        }
    }
}

impl Default for StdHost {
    fn default() -> Self {
        Self::new()
    }
}

impl Host for StdHost {
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        assert!(
            courierust::courierust_tls::crypto::rng::fill_random(buf),
            "operating system entropy unavailable"
        );
    }

    fn log(&mut self, _level: LogLevel, _msg: &str) {}

    fn http_get(
        &mut self,
        url: &str,
        timeout_ms: u64,
        out: &mut alloc::vec::Vec<u8>,
    ) -> crate::Result<()> {
        out.extend(get_http_body(&self.http, url, timeout_ms)?);
        Ok(())
    }

    fn submit_tracker_get(&mut self, url: &str, timeout_ms: u64) -> crate::Result<u64> {
        if self.tracker_jobs.len() >= 8 {
            return Err(Error::WouldBlock);
        }
        let client = self.http.clone();
        let url = url.to_owned();
        let job = std::thread::Builder::new()
            .name("typebit-tracker".into())
            .spawn(move || get_http_body(&client, &url, timeout_ms))
            .map_err(|_| Error::Io)?;
        let id = self.next_job;
        self.next_job = id.wrapping_add(1).max(1);
        self.tracker_jobs.insert(id, job);
        Ok(id)
    }

    fn http_take_done(&mut self) -> Vec<(u64, crate::Result<Vec<u8>>)> {
        let mut done: Vec<_> = self
            .tracker_jobs
            .extract_if(|_, job| job.is_finished())
            .map(|(id, job)| (id, job.join().unwrap_or(Err(Error::Io))))
            .collect();
        if let Some(ranges) = &mut self.ranges {
            ranges.drain(&mut done);
        }
        done
    }

    fn submit_range_get(
        &mut self,
        url: &str,
        start: u64,
        end: u64,
        timeout_ms: u64,
    ) -> crate::Result<u64> {
        let workers = self
            .ranges
            .get_or_insert_with(|| ranges::Workers::new(&self.http));
        let id = self.next_job;
        workers.submit(id, url, start, end, timeout_ms)?;
        self.next_job = id.wrapping_add(1).max(1);
        Ok(id)
    }

    fn http_get_range(
        &mut self,
        url: &str,
        range_start: u64,
        range_end: u64,
        timeout_ms: u64,
        out: &mut alloc::vec::Vec<u8>,
    ) -> crate::Result<()> {
        let data = ranges::fetch(&self.http, url, range_start, range_end, timeout_ms)?;
        if out.is_empty() {
            *out = data;
        } else {
            out.extend(data);
        }
        Ok(())
    }

    fn resolve_host(&self, host: &str, port: u16) -> Option<NetAddr> {
        // NetAddr sorts IPv4 first for IPv4-only UDP hosts.
        self.resolve_host_all(host, port).into_iter().next()
    }

    fn resolve_host_all(&self, host: &str, port: u16) -> alloc::vec::Vec<NetAddr> {
        resolve_addresses(self.resolver.as_ref(), host, port)
    }

    fn poll_resolve(&mut self, host: &str, port: u16) -> crate::Result<Vec<NetAddr>> {
        let now = std::time::Instant::now();
        for (key, job) in self.dns_jobs.extract_if(|_, job| job.is_finished()) {
            let records = job.join().unwrap_or_default();
            // RecurseX owns the DNS cache. Only retain the worker result
            // briefly for callers polling between engine ticks.
            let ttl = if self.resolver.is_some() {
                1
            } else if records.is_empty() {
                30
            } else {
                300
            };
            if self.dns_cache.len() >= 128 {
                let oldest = self
                    .dns_cache
                    .iter()
                    .min_by_key(|(_, (expires, _))| expires)
                    .map(|(k, _)| k.clone());
                if let Some(oldest) = oldest {
                    self.dns_cache.remove(&oldest);
                }
            }
            self.dns_cache
                .insert(key, (now + Duration::from_secs(ttl), records));
        }
        let key = (host.to_owned(), port);
        if let Some((_, records)) = self
            .dns_cache
            .get(&key)
            .filter(|(expires, _)| *expires > now)
        {
            return Ok(records.clone());
        }
        if self.dns_jobs.len() < 8 && !self.dns_jobs.contains_key(&key) {
            let name = host.to_owned();
            let resolver = self.resolver.clone();
            let job = std::thread::Builder::new()
                .name("typebit-dns".into())
                .spawn(move || resolve_addresses(resolver.as_ref(), &name, port))
                .map_err(|_| Error::Io)?;
            self.dns_jobs.insert(key, job);
        }
        Err(Error::WouldBlock)
    }

    fn tcp_connect(&mut self, addr: &NetAddr) -> crate::Result<ConnId> {
        let sa = to_socket_addr(addr);
        let domain = if sa.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
                .map_err(|_| Error::Io)?;
        socket.set_nonblocking(true).map_err(|_| Error::Io)?;
        let _ = socket.connect(&sa.into());
        let stream: TcpStream = socket.into();
        let _ = stream.set_nodelay(true);
        let id = self.next_tcp;
        self.next_tcp = self.next_tcp.wrapping_add(1);
        self.tcp.insert(id, stream);
        Ok(id)
    }

    fn tcp_accept(&mut self) -> crate::Result<(ConnId, NetAddr)> {
        let listener = self.listener.as_ref().ok_or(Error::WouldBlock)?;
        let (stream, addr) = listener.accept().map_err(|err| match err.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted => Error::WouldBlock,
            _ => Error::Io,
        })?;
        stream.set_nonblocking(true).map_err(|_| Error::Io)?;
        let _ = stream.set_nodelay(true);
        let id = self.next_tcp;
        self.next_tcp = self.next_tcp.wrapping_add(1);
        self.tcp.insert(id, stream);
        Ok((id, from_socket_addr(addr)))
    }

    fn tcp_connect_done(&mut self, id: ConnId) -> crate::Result<()> {
        let stream = self.tcp.get_mut(&id).ok_or(Error::NotFound)?;
        if let Some(_e) = stream.take_error().map_err(|_| Error::Io)? {
            return Err(Error::Io);
        }
        match stream.peer_addr() {
            Ok(_) => Ok(()),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::NotConnected
                ) =>
            {
                Err(Error::WouldBlock)
            }
            Err(_) => Err(Error::Io),
        }
    }

    fn tcp_send(&mut self, id: ConnId, data: &[u8]) -> crate::Result<usize> {
        let stream = self.tcp.get_mut(&id).ok_or(Error::NotFound)?;
        match stream.write(data) {
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Err(Error::WouldBlock),
            Err(_) => Err(Error::Io),
        }
    }

    fn tcp_recv(&mut self, id: ConnId, buf: &mut [u8]) -> crate::Result<usize> {
        let stream = self.tcp.get_mut(&id).ok_or(Error::NotFound)?;
        match stream.read(buf) {
            Ok(0) => Ok(0),
            Ok(n) => Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => Err(Error::WouldBlock),
            Err(_) => Err(Error::Io),
        }
    }

    fn tcp_close(&mut self, id: ConnId) {
        // Dropping the stream closes the socket. Unknown ids are a no-op
        // (the engine sweeps stale handles).
        self.tcp.remove(&id);
    }

    fn udp_open(&mut self, port: u16) -> crate::Result<()> {
        if self.udp.is_some() {
            return Ok(());
        }
        // Prefer a dual-stack socket (`[::]:port`, V6ONLY off): one socket
        // then serves DHT, UDP trackers and LSD (BEP-14) on both IPv4 and
        // IPv6 — including the v6 LSD multicast group `ff15::efc0:988f`.
        // On hosts without IPv6 support (socket creation/bind fails) we
        // fall back to an IPv4-only socket so nothing regresses.
        let (udp, dual_stack) = match Self::open_dual_stack(port) {
            Ok(s) => (s, true),
            Err(_) => (Self::open_v4_only(port)?, false),
        };
        self.udp_dual_stack = dual_stack;
        self.udp = Some(udp);
        Ok(())
    }

    fn udp_send(&mut self, addr: &NetAddr, data: &[u8]) -> crate::Result<()> {
        let sock = self.udp.as_ref().ok_or(Error::NotFound)?;
        let sa = self.send_sock_addr(addr);
        sock.send_to(data, sa).map_err(|_| Error::Io)?;
        Ok(())
    }

    fn udp_multicast_send(&mut self, addr: &NetAddr, data: &[u8]) -> crate::Result<()> {
        let sock = self.udp.as_ref().ok_or(Error::NotFound)?;
        // Per-family multicast options on the (possibly dual-stack) socket:
        // TTL/hops 16 keeps announces within the org/site scope the LSD
        // groups are defined for, loop on so our own datagrams reach us
        // for cookie-based echo filtering.
        match *addr {
            NetAddr::V4(..) => {
                let _ = sock.set_multicast_ttl_v4(16);
                let _ = sock.set_multicast_loop_v4(true);
            }
            NetAddr::V6(..) => {
                // The v6 hop limit was set at open (it persists on the fd);
                // ensure loop so our own datagrams reach us for cookie-
                // based echo filtering.
                let _ = sock.set_multicast_loop_v6(true);
            }
        }
        let sa = self.send_sock_addr(addr);
        sock.send_to(data, sa).map_err(|_| Error::Io)?;
        Ok(())
    }

    fn udp_join_multicast(&mut self, addr: NetAddr) -> crate::Result<()> {
        let sock = self.udp.as_ref().ok_or(Error::NotFound)?;
        match addr {
            NetAddr::V4(ip, _) => {
                let group = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
                sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)
                    .map_err(|_| Error::Io)
            }
            NetAddr::V6(ip, _) => {
                let group = Ipv6Addr::from(ip);
                sock.join_multicast_v6(&group, 0).map_err(|_| Error::Io)
            }
        }
    }

    fn udp_recv(&mut self, buf: &mut [u8]) -> crate::Result<(NetAddr, usize)> {
        let sock = self.udp.as_ref().ok_or(Error::NotFound)?;
        match sock.recv_from(buf) {
            Ok((n, sa)) => {
                // `from_socket_addr` normalizes IPv4-mapped sources
                // (`::ffff:a.b.c.d`, reported by dual-stack sockets) back
                // to real IPv4.
                Ok((from_socket_addr(sa), n))
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                Err(Error::WouldBlock)
            }
            Err(_) => Err(Error::Io),
        }
    }

    fn udp_open_lsd(&mut self, port: u16) -> crate::Result<()> {
        if self.lsd_udp.is_some() {
            return Ok(());
        }
        // Same dual-stack / v4-only strategy as the shared socket: one LSD
        // socket serves both the v4 (239.192.152.143) and v6 (ff15::efc0:988f)
        // groups. `SO_REUSEADDR`-style sharing of the well-known 6771 port is
        // not needed here (single client per host); two clients on one host
        // simply bind-fail on the second, which LSD tolerates (best-effort).
        let (sock, dual) = match Self::open_dual_stack(port) {
            Ok(s) => (s, true),
            Err(_) => (Self::open_v4_only(port)?, false),
        };
        self.lsd_udp_dual_stack = dual;
        self.lsd_udp = Some(sock);
        Ok(())
    }

    fn udp_join_multicast_lsd(&mut self, addr: NetAddr) -> crate::Result<()> {
        let sock = self.lsd_udp.as_ref().ok_or(Error::NotFound)?;
        match addr {
            NetAddr::V4(ip, _) => {
                let group = Ipv4Addr::new(ip[0], ip[1], ip[2], ip[3]);
                sock.join_multicast_v4(&group, &Ipv4Addr::UNSPECIFIED)
                    .map_err(|_| Error::Io)
            }
            NetAddr::V6(ip, _) => {
                let group = Ipv6Addr::from(ip);
                sock.join_multicast_v6(&group, 0).map_err(|_| Error::Io)
            }
        }
    }

    fn udp_recv_lsd(&mut self, buf: &mut [u8]) -> crate::Result<(NetAddr, usize)> {
        let sock = self.lsd_udp.as_ref().ok_or(Error::NotFound)?;
        match sock.recv_from(buf) {
            Ok((n, sa)) => Ok((from_socket_addr(sa), n)),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                Err(Error::WouldBlock)
            }
            Err(_) => Err(Error::Io),
        }
    }

    fn udp_close_lsd(&mut self) {
        self.lsd_udp = None;
        self.lsd_udp_dual_stack = false;
    }

    fn disk_open(&mut self, path: &str) -> crate::Result<DiskId> {
        if let Some(parent) = std::path::Path::new(path).parent() {
            std::fs::create_dir_all(parent).map_err(|_| Error::Io)?;
        }
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(|_| Error::Io)?;
        let id = self.next_disk;
        self.next_disk = self.next_disk.wrapping_add(1);
        self.disk.insert(id, f);
        Ok(id)
    }

    fn disk_read(&mut self, id: DiskId, offset: u64, buf: &mut [u8]) -> crate::Result<usize> {
        let f = self.disk.get_mut(&id).ok_or(Error::NotFound)?;
        f.seek(SeekFrom::Start(offset)).map_err(|_| Error::Io)?;
        f.read(buf).map_err(|_| Error::Io)
    }

    fn disk_open_read(&mut self, path: &str) -> crate::Result<DiskId> {
        let file = File::open(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::NotFound
            } else {
                Error::Io
            }
        })?;
        let id = self.next_disk;
        self.next_disk = self.next_disk.wrapping_add(1);
        self.disk.insert(id, file);
        Ok(id)
    }

    fn disk_write(&mut self, id: DiskId, offset: u64, data: &[u8]) -> crate::Result<()> {
        let f = self.disk.get_mut(&id).ok_or(Error::NotFound)?;
        f.seek(SeekFrom::Start(offset)).map_err(|_| Error::Io)?;
        f.write_all(data).map_err(|_| Error::Io)?;
        Ok(())
    }

    fn disk_prealloc(&mut self, id: DiskId, size: u64) -> crate::Result<()> {
        let f = self.disk.get_mut(&id).ok_or(Error::NotFound)?;
        f.set_len(size).map_err(|_| Error::Io)?;
        Ok(())
    }

    fn disk_flush(&mut self, id: DiskId) -> crate::Result<()> {
        let f = self.disk.get_mut(&id).ok_or(Error::NotFound)?;
        f.sync_all().map_err(|_| Error::Io)?;
        Ok(())
    }

    fn disk_close(&mut self, id: DiskId) {
        self.disk.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::{TcpListener, UdpSocket};
    use std::time::Duration;

    #[test]
    fn tracker_workers_resume_after_capacity_is_released() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/announce", listener.local_addr().unwrap());
        let mut host = StdHost::new();
        let jobs: Vec<_> = (0..8)
            .map(|_| host.submit_tracker_get(&url, 5000).unwrap())
            .collect();
        assert_eq!(host.submit_tracker_get(&url, 5000), Err(Error::WouldBlock));
        drop(listener);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut done = Vec::new();
        while done.len() < jobs.len() {
            assert!(std::time::Instant::now() < deadline);
            done.extend(host.http_take_done().into_iter().map(|(id, _)| id));
            std::thread::yield_now();
        }
        done.sort_unstable();
        assert_eq!(jobs, done);
        assert!(host.submit_tracker_get(&url, 100).is_ok());
    }

    #[test]
    fn range_workers_apply_backpressure_until_results_are_drained() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/seed", server.local_addr().unwrap());
        let mut host = StdHost::new();
        let ids: Vec<_> = (0..16)
            .map(|_| host.submit_range_get(&url, 2, 4, 5000).unwrap())
            .collect();
        assert_eq!(
            host.submit_range_get(&url, 2, 4, 5000),
            Err(Error::WouldBlock)
        );
        let serving = std::thread::spawn(move || {
            for _ in 0..17 {
                let (mut stream, _) = server.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                for line in BufReader::new(&stream).lines() {
                    if line.unwrap().is_empty() {
                        break;
                    }
                }
                stream.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-4/9\r\nContent-Length: 3\r\nConnection: close\r\n\r\ncde").unwrap();
            }
        });
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let mut done = Vec::new();
        let mut expected = ids;
        while done.len() < 17 {
            assert!(std::time::Instant::now() < deadline);
            for (id, result) in host.http_take_done() {
                assert_eq!(result.unwrap(), b"cde");
                done.push(id);
                if done.len() == 1 {
                    expected.push(host.submit_range_get(&url, 2, 4, 5000).unwrap());
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        serving.join().unwrap();
        done.sort_unstable();
        assert_eq!(done, expected);
    }

    #[test]
    fn web_seed_validates_response_range_and_returns_only_complete_windows() {
        let mut host = StdHost::new();
        let cases = [
            (
                2,
                "206 Partial Content",
                "Content-Range: bytes 2-4/8\r\n",
                "cde",
                true,
            ),
            (
                2,
                "206 Partial Content",
                "Content-Range: bytes 1-3/8\r\n",
                "bcd",
                false,
            ),
            (
                2,
                "206 Partial Content",
                "Content-Range: bytes 2-4/8\r\n",
                "cd",
                false,
            ),
            (2, "206 Partial Content", "", "cde", false),
            (2, "200 OK", "", "abc", false),
            (0, "200 OK", "", "abc", true),
        ];
        for (start, status, content_range, body, valid) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}/payload", listener.local_addr().unwrap());
            let end = start + 2;
            let server = std::thread::spawn(move || {
                let (mut conn, _) = listener.accept().unwrap();
                let requested = format!("bytes={start}-{end}");
                let mut sent_range = false;
                for line in BufReader::new(&conn).lines() {
                    let line = line.unwrap();
                    if line.is_empty() {
                        break;
                    }
                    sent_range |= line.split_once(':').is_some_and(|(name, value)| {
                        name.eq_ignore_ascii_case("range") && value.trim() == requested
                    });
                }
                assert!(sent_range);
                write!(conn, "HTTP/1.1 {status}\r\n{content_range}Connection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            });
            let mut out = b"prefix".to_vec();
            let result = host.http_get_range(&url, start, end, 2000, &mut out);
            server.join().unwrap();
            assert_eq!(result.is_ok(), valid);
            assert_eq!(
                out,
                if valid {
                    [b"prefix", body.as_bytes()].concat()
                } else {
                    b"prefix".to_vec()
                }
            );
        }
    }

    #[test]
    fn http_get_returns_timeout_when_response_stalls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/announce", listener.local_addr().unwrap());
        let (release, wait) = std::sync::mpsc::channel::<()>();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let _ = wait.recv_timeout(Duration::from_secs(3));
            let _ = conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
        });
        let mut out = Vec::new();
        let result = StdHost::new().http_get(&url, 100, &mut out);
        drop(release);
        server.join().unwrap();
        assert_eq!(result, Err(Error::Timeout));
        assert!(out.is_empty());
    }

    #[test]
    fn tcp_connect_send_recv_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        let ip = match addr {
            SocketAddr::V4(v4) => v4.ip().octets(),
            SocketAddr::V6(v6) => {
                let o = v6.ip().octets();
                [o[12], o[13], o[14], o[15]] // mapped v4
            }
        };
        let mut host = StdHost::new();
        let id = host
            .tcp_connect(&NetAddr::V4(ip, addr.port()))
            .expect("connect");
        let (mut server, _) = listener.accept().expect("accept");
        let mut done = false;
        for _ in 0..100 {
            if host.tcp_connect_done(id).is_ok() {
                done = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(done, "connect never completed");
        host.tcp_send(id, b"ping").expect("send");
        let mut got = [0u8; 4];
        server.read_exact(&mut got).expect("server read");
        assert_eq!(&got, b"ping");
        server.write_all(b"pong").expect("server write");
        let mut buf = [0u8; 4];
        let n = loop {
            match host.tcp_recv(id, &mut buf) {
                Ok(n) => break n,
                Err(Error::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("recv: {e:?}"),
            }
        };
        assert_eq!(n, 4);
        assert_eq!(&buf, b"pong");
        drop(server);
        let mut scratch = [0u8; 64];
        let eof = loop {
            match host.tcp_recv(id, &mut scratch) {
                Ok(0) => break true,
                Ok(_) => continue,
                Err(Error::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break false,
            }
        };
        assert!(eof, "expected EOF after peer close");
        host.tcp_close(id);
    }

    #[test]
    fn connect_to_refused_port_is_reported_by_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().unwrap();
        drop(listener); // port is now closed
        let ip = match addr {
            SocketAddr::V4(v4) => v4.ip().octets(),
            SocketAddr::V6(v6) => {
                let o = v6.ip().octets();
                [o[12], o[13], o[14], o[15]] // mapped v4
            }
        };
        let mut host = StdHost::new();
        let id = host
            .tcp_connect(&NetAddr::V4(ip, addr.port()))
            .expect("tcp_connect must start even when the peer refuses");
        // The probe must eventually report the refusal.
        let mut failed = false;
        // Windows may retransmit SYN for more than one second on loopback.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match host.tcp_connect_done(id) {
                Ok(()) => {
                    // Defensive: on loopback a refusal surfaces fast; if a
                    // platform ever reported Ok first, keep polling.
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(Error::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        assert!(failed, "connect probe never reported the refusal");
        host.tcp_close(id);
    }

    #[test]
    fn udp_roundtrip() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let peer_addr = sock.local_addr().unwrap();
        let mut host = StdHost::new();
        host.udp_open(0).expect("open");
        let dst = NetAddr::V4([127, 0, 0, 1], peer_addr.port());
        host.udp_send(&dst, b"hello").expect("send");
        let mut got = [0u8; 8];
        let (n, from) = sock.recv_from(&mut got).expect("recv");
        assert_eq!(&got[..n], b"hello");
        sock.send_to(b"world", from).expect("send back");
        let mut buf = [0u8; 8];
        let (_, n) = loop {
            match host.udp_recv(&mut buf) {
                Ok(x) => break x,
                Err(Error::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("udp_recv: {e:?}"),
            }
        };
        assert_eq!(&buf[..n], b"world");
    }

    #[test]
    fn udp_dual_stack_normalizes_v4_mapped_sources() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let peer_addr = sock.local_addr().unwrap();
        let mut host = StdHost::new();
        host.udp_open(0).expect("open");

        let dst = NetAddr::V4([127, 0, 0, 1], peer_addr.port());
        host.udp_send(&dst, b"ping").expect("send");
        let mut got = [0u8; 8];
        let (n, from) = sock.recv_from(&mut got).expect("peer recv");
        assert_eq!(&got[..n], b"ping");
        sock.send_to(b"pong", from).expect("peer reply");

        // A dual-stack socket reports IPv4 sources as `::ffff:127.0.0.1`;
        // the host must hand the engine a real IPv4 endpoint so family
        // logic (subnet keys, compact encodings, LSD peer ports) is sane.
        let mut buf = [0u8; 8];
        let (src, n) = loop {
            match host.udp_recv(&mut buf) {
                Ok(x) => break x,
                Err(Error::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("udp_recv: {e:?}"),
            }
        };
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(
            src,
            NetAddr::V4([127, 0, 0, 1], peer_addr.port()),
            "v4 source must be normalized, not ::ffff-mapped v6"
        );
    }

    #[test]
    fn udp_v6_roundtrip_when_available() {
        // Skip silently on hosts without IPv6 loopback.
        let peer = match UdpSocket::bind("[::1]:0") {
            Ok(s) => s,
            Err(_) => return,
        };
        let peer_addr = peer.local_addr().unwrap();
        let mut host = StdHost::new();
        if host.udp_open(0).is_err() {
            return; // host fell back to v4-only (no IPv6) — nothing to test
        }
        let mut ip = [0u8; 16];
        ip[15] = 1; // ::1
        let dst = NetAddr::V6(ip, peer_addr.port());
        if host.udp_send(&dst, b"v6ping").is_err() {
            return; // v4-only fallback socket
        }
        let mut got = [0u8; 16];
        let (n, from) = peer.recv_from(&mut got).expect("peer v6 recv");
        assert_eq!(&got[..n], b"v6ping");
        peer.send_to(b"v6pong", from).expect("peer v6 reply");
        let mut buf = [0u8; 16];
        let (src, n) = loop {
            match host.udp_recv(&mut buf) {
                Ok(x) => break x,
                Err(Error::WouldBlock) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("udp_recv: {e:?}"),
            }
        };
        assert_eq!(&buf[..n], b"v6pong");
        assert_eq!(src, NetAddr::V6(ip, peer_addr.port()));
    }

    #[test]
    fn from_socket_addr_normalizes_v4_mapped_v6() {
        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1]),
            6881,
            0,
            0,
        ));
        assert_eq!(from_socket_addr(mapped), NetAddr::V4([192, 0, 2, 1], 6881));
        let real6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::from([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            6881,
            0,
            0,
        ));
        assert_eq!(
            from_socket_addr(real6),
            NetAddr::V6([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 6881)
        );
    }

    #[test]
    fn disk_write_read_prealloc_flush() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("typebit-hoststd-test-{}.bin", std::process::id()));
        let path = path.to_str().unwrap().to_string();
        let mut host = StdHost::new();
        let id = host.disk_open(&path).expect("open");
        host.disk_prealloc(id, 1024).expect("prealloc");
        host.disk_write(id, 0, b"abcd").expect("write");
        host.disk_flush(id).expect("flush");
        let mut buf = [0u8; 4];
        let n = host.disk_read(id, 0, &mut buf).expect("read");
        assert_eq!(n, 4);
        assert_eq!(&buf, b"abcd");
        host.disk_close(id);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn recursex_hosts_apply_to_blocking_and_polled_lookups() {
        let mut cfg = ResolverConfig::default();
        let name = "seed.typebit.invalid";
        cfg.dns
            .hosts
            .insert(
                name,
                &["2001:db8::1".parse().unwrap(), "192.0.2.9".parse().unwrap()],
            )
            .unwrap();
        let mut host = StdHost::with_resolver(Resolver::new(cfg));
        let expected = [
            NetAddr::V4([192, 0, 2, 9], 9000),
            NetAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap().octets(), 9000),
        ];
        assert_eq!(host.resolve_host(name, 9000), Some(expected[0]));
        assert_eq!(host.resolve_host_all(name, 9000), expected);
        let start = std::time::Instant::now();
        loop {
            match host.poll_resolve(name, 9000) {
                Err(Error::WouldBlock) if start.elapsed() < Duration::from_secs(3) => {
                    std::thread::yield_now()
                }
                result => {
                    assert_eq!(result.unwrap(), expected);
                    break;
                }
            }
        }
    }

    #[test]
    fn resolve_host_returns_a_socket() {
        let host = StdHost::new();
        // "localhost" should resolve without touching the public network.
        let r = host.resolve_host("localhost", 6881);
        assert!(r.is_some(), "localhost should resolve");
        let a = r.unwrap();
        match a {
            NetAddr::V4(_, p) | NetAddr::V6(_, p) => assert_eq!(p, 6881),
        }
    }
}
