//! C ABI for the TypeBit engine — the language bridge.
//!
//! The engine copies the callback table at creation. Its context and code
//! must remain valid until `typebit_engine_free`. Call from one thread at
//! a time. All strings are NUL-terminated and all buffers must be valid for
//! their stated lengths. A non-null output hash requires 32 writable bytes.

#![allow(clippy::missing_safety_doc)]
#![allow(missing_docs)]

// This module used to live in its own crate named `typebit_core`; the
// merged single-crate layout keeps those paths working via a crate alias.
use crate as typebit_core;

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{c_char, c_int, c_void};
use typebit_core::error::Error as CoreError;
use typebit_core::platform::{ConnId, DiskId, Host, LogLevel, NetAddr};
use typebit_core::Engine as CoreEngine;
use typebit_core::EngineConfig;
use typebit_core::EngineEvent;

/// Opaque engine handle.
pub struct TypeBitEngine {
    engine: CoreEngine<HostBridge>,
    /// Engine events already drained from the core but not yet handed to the
    /// host. `typebit_engine_take_event` returns **one** event per call, so
    /// without this buffer every call would discard all events except the
    /// first. The queue keeps them until the host consumes each one.
    pending_events: VecDeque<EngineEvent>,
}

// ---------- host bridge ----------

// C may supply null entries. Read an ABI-equivalent table of Option<fn>
// before constructing any Rust value containing non-null function pointers.
// Generate both layouts together so the Rust HostCbs API stays compatible.
macro_rules! callbacks {
    ($(pub $field:ident: $ty:ty,)*) => {
        #[repr(C)]
        pub struct HostCbs {
            pub ctx: *mut c_void,
            $(pub $field: $ty,)*
            /// Optional in C. Return FFI_NOT_FOUND for an unresolved name.
            pub resolve_host: ResolveHost,
        }

        #[repr(C)]
        struct RawHostCbs {
            ctx: *mut c_void,
            $($field: Option<$ty>,)*
            resolve_host: Option<ResolveHost>,
        }

        impl RawHostCbs {
            fn checked(&self) -> Option<HostCbs> {
                Some(HostCbs {
                    ctx: self.ctx,
                    $($field: self.$field?,)*
                    resolve_host: self.resolve_host.unwrap_or(unresolved),
                })
            }
        }
    };
}

type ResolveHost = extern "C" fn(*mut c_void, *const c_char, u16, *mut u8, *mut u16) -> c_int;

extern "C" fn unresolved(
    _: *mut c_void,
    _: *const c_char,
    _: u16,
    _: *mut u8,
    _: *mut u16,
) -> c_int {
    FFI_NOT_FOUND
}

callbacks! {
    pub now_ms: extern "C" fn(*mut c_void) -> u64,
    pub fill_random: extern "C" fn(*mut c_void, *mut u8, usize),
    pub log: extern "C" fn(*mut c_void, c_int, *const c_char),
    pub http_get:
        extern "C" fn(*mut c_void, *const c_char, u64, *mut u8, usize, *mut usize) -> c_int,
    pub tcp_connect: extern "C" fn(*mut c_void, *const u8, u16, *mut u32) -> c_int,
    pub tcp_connect_done: extern "C" fn(*mut c_void, u32) -> c_int,
    pub tcp_send: extern "C" fn(*mut c_void, u32, *const u8, usize, *mut usize) -> c_int,
    pub tcp_recv: extern "C" fn(*mut c_void, u32, *mut u8, usize, *mut usize) -> c_int,
    pub tcp_close: extern "C" fn(*mut c_void, u32),
    pub udp_open: extern "C" fn(*mut c_void, u16) -> c_int,
    pub udp_send: extern "C" fn(*mut c_void, *const u8, u16, *const u8, usize) -> c_int,
    pub udp_recv:
        extern "C" fn(*mut c_void, *mut u8, usize, *mut u8, *mut u16, *mut usize) -> c_int,
    pub disk_open: extern "C" fn(*mut c_void, *const c_char) -> c_int,
    pub disk_read: extern "C" fn(*mut c_void, u32, u64, *mut u8, usize, *mut usize) -> c_int,
    pub disk_write: extern "C" fn(*mut c_void, u32, u64, *const u8, usize) -> c_int,
    pub disk_prealloc: extern "C" fn(*mut c_void, u32, u64) -> c_int,
    pub disk_flush: extern "C" fn(*mut c_void, u32) -> c_int,
    pub disk_close: extern "C" fn(*mut c_void, u32),
}

/// Error codes returned across the FFI boundary.
pub const FFI_OK: c_int = 0;
pub const FFI_ERR: c_int = -1;
pub const FFI_WOULD_BLOCK: c_int = -2;
pub const FFI_NOT_FOUND: c_int = -3;
pub const FFI_INVALID: c_int = -4;
pub const FFI_BUFFER_TOO_SMALL: c_int = -5;

struct HostBridge {
    cbs: HostCbs,
}

fn checked_count(rc: c_int, n: usize, capacity: usize) -> typebit_core::Result<usize> {
    match rc {
        FFI_OK if n <= capacity => Ok(n),
        FFI_OK => Err(CoreError::TooLarge),
        FFI_WOULD_BLOCK => Err(CoreError::WouldBlock),
        _ => Err(CoreError::Io),
    }
}

impl Host for HostBridge {
    fn now_ms(&self) -> u64 {
        (self.cbs.now_ms)(self.cbs.ctx)
    }
    fn fill_random(&mut self, buf: &mut [u8]) {
        (self.cbs.fill_random)(self.cbs.ctx, buf.as_mut_ptr(), buf.len())
    }
    fn log(&mut self, level: LogLevel, msg: &str) {
        let lvl = match level {
            LogLevel::Trace => 0,
            LogLevel::Debug => 1,
            LogLevel::Info => 2,
            LogLevel::Warn => 3,
            LogLevel::Error => 4,
        };
        let mut buf = Vec::with_capacity(msg.len() + 1);
        buf.extend_from_slice(msg.as_bytes());
        buf.push(0);
        (self.cbs.log)(self.cbs.ctx, lvl, buf.as_ptr().cast())
    }
    fn http_get(
        &mut self,
        url: &str,
        timeout_ms: u64,
        out: &mut Vec<u8>,
    ) -> typebit_core::Result<()> {
        let mut buf = Vec::with_capacity(url.len() + 1);
        buf.extend_from_slice(url.as_bytes());
        buf.push(0);
        let mut n = 0usize;
        // The session hands us an empty Vec. Give the single-shot callback
        // actual writable storage, bounded like the std tracker client.
        const LIMIT: usize = crate::host_std::MAX_HTTP_BODY;
        let start = out.len();
        out.try_reserve_exact(LIMIT)
            .map_err(|_| CoreError::TooLarge)?;
        let rc = (self.cbs.http_get)(
            self.cbs.ctx,
            buf.as_ptr().cast(),
            timeout_ms,
            out.spare_capacity_mut().as_mut_ptr().cast(),
            LIMIT,
            &mut n,
        );
        let written = checked_count(rc, n, LIMIT)?;
        // SAFETY: successful callbacks initialize the reported bytes. The
        // count was checked against the reserved spare capacity above.
        unsafe { out.set_len(start + written) };
        Ok(())
    }
    fn tcp_connect(&mut self, addr: &NetAddr) -> typebit_core::Result<ConnId> {
        let (ip, port) = match addr {
            NetAddr::V4(ip, p) => (ip, *p),
            NetAddr::V6(_, _) => return Err(CoreError::NotSupported),
        };
        let mut id = 0u32;
        let rc = (self.cbs.tcp_connect)(self.cbs.ctx, ip.as_ptr(), port, &mut id);
        if rc != FFI_OK {
            return Err(CoreError::Io);
        }
        Ok(id)
    }
    fn tcp_connect_done(&mut self, id: ConnId) -> typebit_core::Result<()> {
        let rc = (self.cbs.tcp_connect_done)(self.cbs.ctx, id);
        match rc {
            FFI_OK => Ok(()),
            FFI_WOULD_BLOCK => Err(CoreError::WouldBlock),
            _ => Err(CoreError::Io),
        }
    }
    fn tcp_send(&mut self, id: ConnId, data: &[u8]) -> typebit_core::Result<usize> {
        let mut n = 0usize;
        let rc = (self.cbs.tcp_send)(self.cbs.ctx, id, data.as_ptr(), data.len(), &mut n);
        checked_count(rc, n, data.len())
    }
    fn tcp_recv(&mut self, id: ConnId, buf: &mut [u8]) -> typebit_core::Result<usize> {
        let mut n = 0usize;
        let rc = (self.cbs.tcp_recv)(self.cbs.ctx, id, buf.as_mut_ptr(), buf.len(), &mut n);
        checked_count(rc, n, buf.len())
    }
    fn tcp_close(&mut self, id: ConnId) {
        (self.cbs.tcp_close)(self.cbs.ctx, id)
    }
    fn udp_open(&mut self, port: u16) -> typebit_core::Result<()> {
        let rc = (self.cbs.udp_open)(self.cbs.ctx, port);
        if rc != FFI_OK {
            Err(CoreError::Io)
        } else {
            Ok(())
        }
    }
    fn resolve_host(&self, host: &str, port: u16) -> Option<NetAddr> {
        let mut buf = Vec::with_capacity(host.len() + 1);
        buf.extend_from_slice(host.as_bytes());
        buf.push(0);
        let mut ip = [0u8; 4];
        let mut out_port = 0u16;
        let rc = (self.cbs.resolve_host)(
            self.cbs.ctx,
            buf.as_ptr() as *const c_char,
            port,
            ip.as_mut_ptr(),
            &mut out_port,
        );
        if rc != FFI_OK {
            return None;
        }
        Some(NetAddr::V4(ip, out_port))
    }
    fn udp_send(&mut self, addr: &NetAddr, data: &[u8]) -> typebit_core::Result<()> {
        let (ip, port) = match addr {
            NetAddr::V4(ip, p) => (ip, *p),
            NetAddr::V6(_, _) => return Err(CoreError::NotSupported),
        };
        let rc = (self.cbs.udp_send)(self.cbs.ctx, ip.as_ptr(), port, data.as_ptr(), data.len());
        if rc != FFI_OK {
            Err(CoreError::Io)
        } else {
            Ok(())
        }
    }
    fn udp_recv(&mut self, buf: &mut [u8]) -> typebit_core::Result<(NetAddr, usize)> {
        let mut ip = [0u8; 4];
        let mut port = 0u16;
        let mut n = 0usize;
        let rc = (self.cbs.udp_recv)(
            self.cbs.ctx,
            buf.as_mut_ptr(),
            buf.len(),
            ip.as_mut_ptr(),
            &mut port,
            &mut n,
        );
        Ok((NetAddr::V4(ip, port), checked_count(rc, n, buf.len())?))
    }
    fn disk_open(&mut self, path: &str) -> typebit_core::Result<DiskId> {
        let mut buf = Vec::with_capacity(path.len() + 1);
        buf.extend_from_slice(path.as_bytes());
        buf.push(0);
        let rc = (self.cbs.disk_open)(self.cbs.ctx, buf.as_ptr().cast());
        if rc < 0 {
            Err(CoreError::Io)
        } else {
            Ok(rc as DiskId)
        }
    }
    fn disk_read(
        &mut self,
        id: DiskId,
        offset: u64,
        buf: &mut [u8],
    ) -> typebit_core::Result<usize> {
        let mut n = 0usize;
        let rc = (self.cbs.disk_read)(
            self.cbs.ctx,
            id,
            offset,
            buf.as_mut_ptr(),
            buf.len(),
            &mut n,
        );
        checked_count(rc, n, buf.len())
    }
    fn disk_write(&mut self, id: DiskId, offset: u64, data: &[u8]) -> typebit_core::Result<()> {
        let rc = (self.cbs.disk_write)(self.cbs.ctx, id, offset, data.as_ptr(), data.len());
        if rc != FFI_OK {
            Err(CoreError::Io)
        } else {
            Ok(())
        }
    }
    fn disk_prealloc(&mut self, id: DiskId, size: u64) -> typebit_core::Result<()> {
        let rc = (self.cbs.disk_prealloc)(self.cbs.ctx, id, size);
        if rc != FFI_OK {
            Err(CoreError::Io)
        } else {
            Ok(())
        }
    }
    fn disk_flush(&mut self, id: DiskId) -> typebit_core::Result<()> {
        let rc = (self.cbs.disk_flush)(self.cbs.ctx, id);
        if rc != FFI_OK {
            Err(CoreError::Io)
        } else {
            Ok(())
        }
    }
    fn disk_close(&mut self, id: DiskId) {
        (self.cbs.disk_close)(self.cbs.ctx, id)
    }
}

// ---------- C API ----------

/// Create an engine. Returns a heap handle (free with `typebit_engine_free`).
/// The callbacks and `ctx` must stay valid for the engine's lifetime.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_new(
    cbs: *const HostCbs,
    listen_port: u16,
    cache_bytes: u64,
    dht_enabled: c_int,
) -> *mut TypeBitEngine {
    let Some(cbs) = cbs
        .cast::<RawHostCbs>()
        .as_ref()
        .and_then(RawHostCbs::checked)
    else {
        return core::ptr::null_mut();
    };
    let cfg = EngineConfig {
        listen_port,
        cache_bytes,
        dht_enabled: dht_enabled != 0,
        ..Default::default()
    };
    let bridge = HostBridge { cbs };
    let engine = CoreEngine::new(bridge, cfg);
    Box::into_raw(Box::new(TypeBitEngine {
        engine,
        pending_events: VecDeque::new(),
    }))
}

/// Destroy an engine.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_free(e: *mut TypeBitEngine) {
    if !e.is_null() {
        drop(Box::from_raw(e));
    }
}

/// Add a torrent from `.torrent` bytes.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_add_torrent(
    e: *mut TypeBitEngine,
    data: *const u8,
    len: usize,
    save_dir: *const c_char,
    out_hash: *mut u8,
    out_hash_len: *mut usize,
) -> c_int {
    if e.is_null()
        || data.is_null()
        || len > isize::MAX as usize
        || (!out_hash.is_null() && out_hash_len.is_null())
    {
        return FFI_INVALID;
    }
    let engine = &mut (*e).engine;
    let bytes = core::slice::from_raw_parts(data, len);
    let dir = cstr_to_string(save_dir);
    match engine.add_torrent(bytes, &dir) {
        Ok(hash) => {
            let b = hash.as_bytes();
            if !out_hash.is_null() {
                core::ptr::copy_nonoverlapping(b.as_ptr(), out_hash, b.len());
                *out_hash_len = b.len();
            }
            FFI_OK
        }
        Err(_) => FFI_INVALID,
    }
}

/// Add a magnet or TypeBit URI. A non-null hash buffer must hold 32 bytes
/// and be accompanied by a writable length pointer.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_add_magnet(
    e: *mut TypeBitEngine,
    uri: *const c_char,
    save_dir: *const c_char,
    out_hash: *mut u8,
    out_hash_len: *mut usize,
) -> c_int {
    if e.is_null() || uri.is_null() || (!out_hash.is_null() && out_hash_len.is_null()) {
        return FFI_INVALID;
    }
    let engine = &mut (*e).engine;
    let uri = cstr_to_string(uri);
    let dir = cstr_to_string(save_dir);
    match engine.add_magnet(&uri, &dir) {
        Ok(hash) => {
            let b = hash.as_bytes();
            if !out_hash.is_null() {
                core::ptr::copy_nonoverlapping(b.as_ptr(), out_hash, b.len());
                *out_hash_len = b.len();
            }
            FFI_OK
        }
        Err(_) => FFI_INVALID,
    }
}

/// Start a torrent.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_start(
    e: *mut TypeBitEngine,
    hash: *const u8,
    hash_len: usize,
) -> c_int {
    match (e.as_mut(), bytes_to_hash(hash, hash_len)) {
        (Some(e), Some(h)) => match e.engine.start(&h) {
            Ok(()) => FFI_OK,
            Err(_) => FFI_ERR,
        },
        _ => FFI_INVALID,
    }
}

/// Pause a torrent.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_pause(
    e: *mut TypeBitEngine,
    hash: *const u8,
    hash_len: usize,
) -> c_int {
    match (e.as_mut(), bytes_to_hash(hash, hash_len)) {
        (Some(e), Some(h)) => {
            e.engine.pause(&h);
            FFI_OK
        }
        _ => FFI_INVALID,
    }
}

/// Resume a torrent.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_resume(
    e: *mut TypeBitEngine,
    hash: *const u8,
    hash_len: usize,
) -> c_int {
    match (e.as_mut(), bytes_to_hash(hash, hash_len)) {
        (Some(e), Some(h)) => {
            e.engine.resume(&h);
            match e.engine.session_status(&h) {
                Some(crate::session::SessionStatus::Failed) => FFI_ERR,
                Some(_) => FFI_OK,
                None => FFI_NOT_FOUND,
            }
        }
        _ => FFI_INVALID,
    }
}

/// Remove a torrent.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_remove(
    e: *mut TypeBitEngine,
    hash: *const u8,
    hash_len: usize,
) -> c_int {
    match (e.as_mut(), bytes_to_hash(hash, hash_len)) {
        (Some(e), Some(h)) => match e.engine.remove_torrent(&h) {
            Ok(()) => FFI_OK,
            Err(_) => FFI_ERR,
        },
        _ => FFI_INVALID,
    }
}

/// Progress of a torrent (0.0..=1.0, stored in *out).
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_progress(
    e: *mut TypeBitEngine,
    hash: *const u8,
    hash_len: usize,
    out: *mut f64,
) -> c_int {
    match (e.as_mut(), bytes_to_hash(hash, hash_len), out.as_mut()) {
        (Some(e), Some(h), Some(out)) => {
            *out = e.engine.progress(&h);
            FFI_OK
        }
        _ => FFI_INVALID,
    }
}

/// Advance the engine (call on a timer, e.g. every 100 ms).
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_tick(e: *mut TypeBitEngine) -> c_int {
    let Some(e) = e.as_mut() else {
        return FFI_INVALID;
    };
    match e.engine.tick() {
        Ok(()) => FFI_OK,
        Err(_) => FFI_ERR,
    }
}

/// Return the encoded length of one event, or zero if the queue is empty.
/// `FFI_BUFFER_TOO_SMALL` leaves the event queued and `out` untouched.
#[no_mangle]
pub unsafe extern "C" fn typebit_engine_take_event(
    e: *mut TypeBitEngine,
    out: *mut u8,
    out_cap: usize,
) -> c_int {
    if e.is_null() || out.is_null() {
        return FFI_INVALID;
    }
    let wrapper = &mut *e;
    // Drain the core's event list into our pending queue only when it is
    // empty, then pop exactly one event. Events are never dropped: a caller
    // that drains one event per call sees every event, in order.
    if wrapper.pending_events.is_empty() {
        wrapper.pending_events.extend(wrapper.engine.take_events());
    }
    let ev = match wrapper.pending_events.front() {
        Some(ev) => ev,
        None => return 0,
    };
    let mut buf: Vec<u8> = Vec::with_capacity(8 + 32 + 4 + 4);
    match *ev {
        EngineEvent::PeerConnected {
            info_hash, addr, ..
        } => {
            buf.push(1);
            buf.extend_from_slice(&info_hash.full());
            let (ip, port) = match addr {
                NetAddr::V4(ip, p) => (ip, p),
                NetAddr::V6(_, p) => ([0; 4], p),
            };
            buf.extend_from_slice(&ip);
            buf.extend_from_slice(&port.to_be_bytes());
        }
        EngineEvent::PieceVerified { info_hash, piece } => {
            buf.push(2);
            buf.extend_from_slice(&info_hash.full());
            buf.extend_from_slice(&piece.to_be_bytes());
        }
        EngineEvent::HashFailure { info_hash, piece } => {
            buf.push(3);
            buf.extend_from_slice(&info_hash.full());
            buf.extend_from_slice(&piece.to_be_bytes());
        }
        EngineEvent::TorrentComplete { info_hash } => {
            buf.push(4);
            buf.extend_from_slice(&info_hash.full());
        }
        EngineEvent::MetadataComplete { info_hash } => {
            buf.push(5);
            buf.extend_from_slice(&info_hash.full());
        }
        EngineEvent::MetadataFailed { info_hash } => {
            buf.push(6);
            buf.extend_from_slice(&info_hash.full());
        }
        EngineEvent::TrackerAnnounced { info_hash, peers } => {
            buf.push(7);
            buf.extend_from_slice(&info_hash.full());
            buf.extend_from_slice(&(peers as u32).to_be_bytes());
        }
        EngineEvent::DhtNodeCount(n) => {
            buf.push(8);
            buf.extend_from_slice(&(n as u32).to_be_bytes());
        }
        EngineEvent::PeerBanned {
            info_hash,
            addr,
            reason,
        } => {
            buf.push(9);
            buf.extend_from_slice(&info_hash.full());
            let (ip, port) = match addr {
                NetAddr::V4(ip, p) => (ip, p),
                NetAddr::V6(_, p) => ([0; 4], p),
            };
            buf.extend_from_slice(&ip);
            buf.extend_from_slice(&port.to_be_bytes());
            let rc = match reason {
                crate::leech::BanReason::Corrupt => 1u8,
                crate::leech::BanReason::Protocol => 2u8,
                crate::leech::BanReason::FreeRide => 3u8,
                crate::leech::BanReason::Timeout => 4u8,
            };
            buf.push(rc);
        }
        EngineEvent::PortMapping {
            phase,
            external_port,
        } => {
            buf.push(10);
            buf.push(phase.code());
            let ext = external_port.unwrap_or(0);
            buf.extend_from_slice(&ext.to_be_bytes());
        }
        EngineEvent::Error { code, detail } => {
            buf.push(11);
            buf.push(code);
            buf.extend_from_slice(detail.as_bytes());
            buf.push(0);
        }
    }
    if buf.len() > out_cap {
        return FFI_BUFFER_TOO_SMALL;
    }
    core::ptr::copy_nonoverlapping(buf.as_ptr(), out, buf.len());
    wrapper.pending_events.pop_front();
    buf.len() as c_int
}

// ---------- helpers ----------

unsafe fn cstr_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    core::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
}

unsafe fn bytes_to_hash(p: *const u8, len: usize) -> Option<typebit_core::InfoHash> {
    if p.is_null() || !matches!(len, 20 | 32) {
        return None;
    }
    Some(if len == 20 {
        typebit_core::InfoHash::v1(p.cast::<[u8; 20]>().read())
    } else {
        typebit_core::InfoHash::v2(p.cast::<[u8; 32]>().read())
    })
}

// Re-exports so bindgen/headers can find types.
pub use typebit_core::Engine;

#[cfg(test)]
mod tests {
    use super::*;

    struct Ctx {
        now: u64,
        resolved: Option<(String, u16)>,
    }

    extern "C" fn cb_now(ctx: *mut c_void) -> u64 {
        unsafe { (*(ctx as *mut Ctx)).now }
    }
    extern "C" fn cb_rand(_: *mut c_void, buf: *mut u8, len: usize) {
        unsafe {
            for i in 0..len {
                *buf.add(i) = (i as u8).wrapping_mul(13).wrapping_add(1);
            }
        }
    }
    extern "C" fn cb_log(_: *mut c_void, _l: c_int, _m: *const c_char) {}
    extern "C" fn cb_http(
        _: *mut c_void,
        _u: *const c_char,
        _t: u64,
        _o: *mut u8,
        _c: usize,
        _n: *mut usize,
    ) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_tcp_connect(_: *mut c_void, _ip: *const u8, _p: u16, _id: *mut u32) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_tcp_connect_done(_: *mut c_void, _id: u32) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_tcp_send(
        _: *mut c_void,
        _id: u32,
        _d: *const u8,
        _l: usize,
        _n: *mut usize,
    ) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_tcp_recv(
        _: *mut c_void,
        _id: u32,
        _b: *mut u8,
        _l: usize,
        _n: *mut usize,
    ) -> c_int {
        FFI_WOULD_BLOCK
    }
    extern "C" fn cb_tcp_close(_: *mut c_void, _id: u32) {}
    extern "C" fn cb_udp_open(_: *mut c_void, _p: u16) -> c_int {
        FFI_OK
    }
    extern "C" fn cb_udp_send(
        _: *mut c_void,
        _ip: *const u8,
        _p: u16,
        _d: *const u8,
        _l: usize,
    ) -> c_int {
        FFI_OK
    }
    extern "C" fn cb_udp_recv(
        _: *mut c_void,
        _b: *mut u8,
        _l: usize,
        _ip: *mut u8,
        _p: *mut u16,
        _n: *mut usize,
    ) -> c_int {
        FFI_WOULD_BLOCK
    }
    extern "C" fn cb_disk_open(_: *mut c_void, _p: *const c_char) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_disk_read(
        _: *mut c_void,
        _id: u32,
        _o: u64,
        _b: *mut u8,
        _l: usize,
        _n: *mut usize,
    ) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_disk_write(
        _: *mut c_void,
        _id: u32,
        _o: u64,
        _d: *const u8,
        _l: usize,
    ) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_disk_prealloc(_: *mut c_void, _id: u32, _s: u64) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_disk_flush(_: *mut c_void, _id: u32) -> c_int {
        FFI_ERR
    }
    extern "C" fn cb_disk_close(_: *mut c_void, _id: u32) {}
    extern "C" fn cb_resolve_host(
        ctx: *mut c_void,
        host: *const c_char,
        port: u16,
        out_ip: *mut u8,
        out_port: *mut u16,
    ) -> c_int {
        unsafe {
            let h = core::ffi::CStr::from_ptr(host)
                .to_string_lossy()
                .into_owned();
            let c = &mut *(ctx as *mut Ctx);
            c.resolved = Some((h, port));
            // "203.0.113.7"
            *out_ip.add(0) = 203;
            *out_ip.add(1) = 0;
            *out_ip.add(2) = 113;
            *out_ip.add(3) = 7;
            *out_port = port;
            FFI_OK
        }
    }

    fn make_cbs(ctx: *mut c_void) -> HostCbs {
        HostCbs {
            ctx,
            now_ms: cb_now,
            fill_random: cb_rand,
            log: cb_log,
            http_get: cb_http,
            tcp_connect: cb_tcp_connect,
            tcp_connect_done: cb_tcp_connect_done,
            tcp_send: cb_tcp_send,
            tcp_recv: cb_tcp_recv,
            tcp_close: cb_tcp_close,
            udp_open: cb_udp_open,
            udp_send: cb_udp_send,
            udp_recv: cb_udp_recv,
            disk_open: cb_disk_open,
            disk_read: cb_disk_read,
            disk_write: cb_disk_write,
            disk_prealloc: cb_disk_prealloc,
            disk_flush: cb_disk_flush,
            disk_close: cb_disk_close,
            resolve_host: cb_resolve_host,
        }
    }

    #[test]
    fn host_bridge_resolves_hostname() {
        let mut ctx = Ctx {
            now: 0,
            resolved: None,
        };
        let cbs = make_cbs(&mut ctx as *mut Ctx as *mut c_void);
        let bridge = HostBridge { cbs };
        let got = bridge.resolve_host("router.bittorrent.com", 6881);
        assert_eq!(got, Some(NetAddr::V4([203, 0, 113, 7], 6881)));
        assert_eq!(
            ctx.resolved,
            Some((String::from("router.bittorrent.com"), 6881))
        );
    }

    #[test]
    fn host_bridge_resolve_host_null_returns_none() {
        let mut ctx = Ctx {
            now: 0,
            resolved: None,
        };
        let cbs = make_cbs(&mut ctx as *mut Ctx as *mut c_void);
        let mut raw = unsafe { (&raw const cbs).cast::<RawHostCbs>().read() };
        raw.resolve_host = None;
        let bridge = HostBridge {
            cbs: raw.checked().unwrap(),
        };
        assert_eq!(bridge.resolve_host("router.bittorrent.com", 6881), None);
    }

    #[test]
    fn http_callback_has_space_and_rejects_overreported_lengths() {
        extern "C" fn respond(
            _: *mut c_void,
            _: *const c_char,
            timeout: u64,
            out: *mut u8,
            cap: usize,
            n: *mut usize,
        ) -> c_int {
            if cap < 2 {
                return FFI_ERR;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(b"de".as_ptr(), out, 2);
                *n = if timeout == 0 { cap + 1 } else { 2 };
            }
            FFI_OK
        }
        let mut cbs = make_cbs(core::ptr::null_mut());
        cbs.http_get = respond;
        let mut bridge = HostBridge { cbs };
        let mut out = Vec::new();
        bridge
            .http_get("http://tracker.test", 100, &mut out)
            .unwrap();
        assert_eq!(out, b"de");
        assert_eq!(
            bridge.http_get("http://tracker.test", 0, &mut out),
            Err(CoreError::TooLarge)
        );
        assert_eq!(out, b"de");
    }

    #[test]
    fn ffi_native_link_requires_a_length_for_hash_output() {
        let mut ctx = Ctx {
            now: 0,
            resolved: None,
        };
        let cbs = make_cbs(&mut ctx as *mut Ctx as *mut c_void);
        let uri = c"typebit://abababababababababababababababababababababababababababababababab";
        let mut hash = [0; 32];
        let mut n = 0;
        unsafe {
            let e = typebit_engine_new(&cbs, 0, 1 << 20, 0);
            assert!(!e.is_null());
            let add =
                |out, len| typebit_engine_add_magnet(e, uri.as_ptr(), core::ptr::null(), out, len);
            assert_eq!(add(hash.as_mut_ptr(), core::ptr::null_mut()), FFI_INVALID);
            assert_eq!(add(hash.as_mut_ptr(), &mut n), FFI_OK);
            assert_eq!((hash, n), ([0xab; 32], 32));
            assert_eq!(
                typebit_engine_progress(e, hash.as_ptr(), n, core::ptr::null_mut()),
                FFI_INVALID
            );
            assert_eq!(
                typebit_engine_remove(e, hash.as_ptr(), usize::MAX),
                FFI_INVALID
            );
            assert_eq!(typebit_engine_remove(e, hash.as_ptr(), n), FFI_OK);
            typebit_engine_free(e);
        }
    }

    #[test]
    fn resume_propagates_a_failed_file_open() {
        let mut ctx = Ctx {
            now: 1,
            resolved: None,
        };
        let cbs = make_cbs((&raw mut ctx).cast());
        let data =
            b"d4:infod6:lengthi1e4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789ee";
        let mut hash = [0; 32];
        let mut len = 0;
        unsafe {
            let e = typebit_engine_new(&cbs, 0, 1 << 20, 0);
            assert!(!e.is_null());
            assert_eq!(
                typebit_engine_add_torrent(
                    e,
                    data.as_ptr(),
                    data.len(),
                    c".".as_ptr(),
                    hash.as_mut_ptr(),
                    &mut len
                ),
                FFI_OK
            );
            assert_eq!(typebit_engine_pause(e, hash.as_ptr(), len), FFI_OK);
            assert_eq!(typebit_engine_resume(e, hash.as_ptr(), len), FFI_ERR);
            let mut event = [0; 128];
            assert!(typebit_engine_take_event(e, event.as_mut_ptr(), event.len()) > 2);
            assert_eq!(&event[..2], &[11, 3]);
            assert_eq!(typebit_engine_remove(e, hash.as_ptr(), len), FFI_OK);
            assert_eq!(typebit_engine_resume(e, hash.as_ptr(), len), FFI_NOT_FOUND);
            typebit_engine_free(e);
        }
    }

    #[test]
    fn take_event_does_not_drop_events() {
        let mut ctx = Ctx {
            now: 1_000_000,
            resolved: None,
        };
        let cbs = make_cbs(&mut ctx as *mut Ctx as *mut c_void);
        let engine = unsafe { typebit_engine_new(&cbs, 6881, 1024 * 1024, 1) };
        assert!(!engine.is_null(), "engine_new failed");

        let data =
            b"d4:infod6:lengthi1e4:name1:x12:piece lengthi16384e6:pieces20:01234567890123456789ee";
        let mut hash = [0; 32];
        let mut len = 0;
        // Queue the initial DHT count followed by two storage errors.
        unsafe {
            assert_eq!(typebit_engine_tick(engine), FFI_OK);
            assert_eq!(
                typebit_engine_add_torrent(
                    engine,
                    data.as_ptr(),
                    data.len(),
                    c".".as_ptr(),
                    hash.as_mut_ptr(),
                    &mut len,
                ),
                FFI_OK
            );
            for _ in 0..2 {
                assert_eq!(typebit_engine_pause(engine, hash.as_ptr(), len), FFI_OK);
                assert_eq!(typebit_engine_resume(engine, hash.as_ptr(), len), FFI_ERR);
            }
        }

        let mut buf = [0u8; 128];
        assert_eq!(
            unsafe { typebit_engine_take_event(engine, buf.as_mut_ptr(), 4) },
            FFI_BUFFER_TOO_SMALL
        );
        assert_eq!(buf[0], 0);
        // Regression: `take_events().into_iter().next()` used to drop every
        // event except the first, so the second and third calls returned 0.
        let n1 = unsafe { typebit_engine_take_event(engine, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n1, 5);
        assert_eq!(buf[0], 8, "first event must be DhtNodeCount");
        let n2 = unsafe { typebit_engine_take_event(engine, buf.as_mut_ptr(), buf.len()) };
        assert!(n2 > 0, "second event dropped by the queue bug");
        assert_eq!(&buf[..2], &[11, 3]);
        let n3 = unsafe { typebit_engine_take_event(engine, buf.as_mut_ptr(), buf.len()) };
        assert!(n3 > 0, "third event dropped by the queue bug");
        assert_eq!(&buf[..2], &[11, 3]);
        let n4 = unsafe { typebit_engine_take_event(engine, buf.as_mut_ptr(), buf.len()) };
        assert_eq!(n4, 0, "queue must be drained after all events");

        unsafe { typebit_engine_free(engine) };
    }

    #[test]
    fn engine_new_rejects_incomplete_callback_table() {
        let mut ctx = Ctx {
            now: 0,
            resolved: None,
        };
        let cbs = make_cbs(&mut ctx as *mut Ctx as *mut c_void);
        let mut raw = unsafe { (&raw const cbs).cast::<RawHostCbs>().read() };
        raw.udp_open = None;
        let e = unsafe { typebit_engine_new((&raw const raw).cast(), 6881, 1 << 20, 0) };
        assert!(e.is_null(), "incomplete callback table must be rejected");
    }
}
