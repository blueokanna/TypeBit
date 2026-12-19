//! TypeBit content links and BitTorrent magnet URIs.
//!
//! Supports `urn:btih` (v1), `urn:btmh` (v2 multihash),
//! `dn`, repeated `tr`, `x.pe`, `ws` and `as` fields, with percent-decoding.

use crate::error::{Error, Result};
use crate::metainfo::InfoHash;
use crate::platform::NetAddr;
use alloc::string::String;
use alloc::vec::Vec;

pub(crate) const MAX_URI_BYTES: usize = 64 * 1024;
pub(crate) const MAX_HINTS: usize = 256;

/// A parsed magnet link.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Magnet {
    /// Info hash (either v1 or v2).
    pub info_hash: Option<InfoHash>,
    /// Additional `btih` in a hybrid magnet whose selected swarm is v2.
    pub hybrid_v1: Option<InfoHash>,
    /// Display name.
    pub name: Option<String>,
    /// Tracker announce URLs.
    pub trackers: Vec<String>,
    /// Exact peer endpoints (`x.pe`).
    pub peers: Vec<NetAddr>,
    /// Web seeds (`ws`).
    pub web_seeds: Vec<String>,
    /// Exact source (`as`).
    pub sources: Vec<String>,
}

impl Magnet {
    /// Parse `magnet:?xt=…` or `typebit://<40 or 64 hex digits>[?…]`.
    pub fn parse(uri: &str) -> Result<Magnet> {
        Self::parse_link(uri).map(|(magnet, _)| magnet)
    }

    /// Preserve the scheme for the engine's built-in tracker policy.
    pub(crate) fn parse_link(uri: &str) -> Result<(Self, bool)> {
        if uri.len() > MAX_URI_BYTES || uri.chars().any(char::is_control) {
            return Err(Error::Magnet);
        }
        let (scheme, payload) = uri.split_once(':').ok_or(Error::Magnet)?;
        let native = scheme.eq_ignore_ascii_case("typebit");
        let mut m = Magnet::default();
        let mut v1 = None;
        let mut v2 = None;
        let query = if native {
            if uri.contains('#') || uri.chars().any(char::is_whitespace) {
                return Err(Error::Magnet);
            }
            let body = payload.strip_prefix("//").ok_or(Error::Magnet)?;
            let (id, query) = body.split_once('?').unwrap_or((body, ""));
            let hash = InfoHash::from_hex(id)?;
            if hash.is_v1() {
                v1 = Some(hash);
            } else {
                v2 = Some(hash);
            }
            query
        } else if scheme.eq_ignore_ascii_case("magnet") {
            payload.strip_prefix('?').ok_or(Error::Magnet)?
        } else {
            return Err(Error::Magnet);
        };
        for part in query.split('&') {
            if part.is_empty() {
                continue;
            }
            let (k, v) = match part.split_once('=') {
                Some(p) => p,
                None if native => return Err(Error::Magnet),
                None => (part, ""),
            };
            if native && !matches!(k, "dn" | "btih" | "tr" | "x.pe" | "ws" | "as") {
                return Err(Error::Magnet);
            }
            let decode = || {
                let (bytes, valid) = decode_escapes(v);
                if native && !valid {
                    return Err(Error::Magnet);
                }
                let text = match String::from_utf8(bytes) {
                    Ok(text) => text,
                    Err(e) if !native => String::from_utf8_lossy(e.as_bytes()).into_owned(),
                    Err(_) => return Err(Error::Magnet),
                };
                if text.chars().any(char::is_control) {
                    return Err(Error::Magnet);
                }
                Ok(text)
            };
            match k {
                "btih" if native => {
                    let hash = InfoHash::from_hex(v)?;
                    if v2.is_none() || !hash.is_v1() || v1.replace(hash).is_some() {
                        return Err(Error::Magnet);
                    }
                }
                "xt" => {
                    let mut v = decode()?;
                    v.make_ascii_lowercase();
                    if let Some(h) = v.strip_prefix("urn:btih:") {
                        let hash = match h.len() {
                            32 => base32_decode_sha1(h).map(InfoHash::v1),
                            40 => InfoHash::from_hex(h).ok(),
                            _ => None,
                        }
                        .ok_or(Error::Magnet)?;
                        if v1.replace(hash).is_some_and(|old| old != hash) {
                            return Err(Error::Magnet);
                        }
                    } else if let Some(h) = v.strip_prefix("urn:btmh:") {
                        let hash = h
                            .strip_prefix("1220")
                            .filter(|s| s.len() == 64)
                            .and_then(|h| InfoHash::from_hex(h).ok())
                            .ok_or(Error::Magnet)?;
                        if v2.replace(hash).is_some_and(|old| old != hash) {
                            return Err(Error::Magnet);
                        }
                    }
                }
                "dn" if native && m.name.is_some() => return Err(Error::Magnet),
                "dn" => m.name = Some(decode()?),
                "tr" => m.trackers.push(decode()?),
                "x.pe" | "x.pe1" => {
                    if let Some(a) = parse_endpoint(&decode()?) {
                        m.peers.push(a);
                    } else if native {
                        return Err(Error::Magnet);
                    }
                }
                "ws" => m.web_seeds.push(decode()?),
                "as" => m.sources.push(decode()?),
                _ => {}
            }
            if native && m.hint_count() > MAX_HINTS {
                return Err(Error::TooLarge);
            }
        }
        m.info_hash = v2.or(v1);
        if v2.is_some() {
            m.hybrid_v1 = v1;
        }
        if m.info_hash.is_none() {
            return Err(Error::Magnet);
        }
        if native {
            m.validate_sources()?;
        }
        Ok((m, native))
    }

    fn validate_sources(&self) -> Result<()> {
        let http = |url: &str| {
            (url.starts_with("http://") || url.starts_with("https://"))
                && !url.contains(['#', '\\'])
                && crate::tracker::validate_http_tracker(url)
        };
        if self.peers.iter().any(|p| p.port() == 0)
            || self.web_seeds.iter().chain(&self.sources).any(|s| !http(s))
            || self
                .trackers
                .iter()
                .any(|s| !http(s) && crate::tracker::udp_endpoint(s).is_none())
        {
            return Err(Error::Magnet);
        }
        Ok(())
    }

    fn hint_count(&self) -> usize {
        self.trackers.len() + self.peers.len() + self.web_seeds.len() + self.sources.len()
    }

    /// Render back to a magnet URI (re-encoding the info hash).
    pub fn to_uri(&self) -> String {
        let mut s = String::from("magnet:?");
        if let Some(h) = &self.info_hash {
            s.push_str("xt=urn:");
            if h.is_v1() {
                s.push_str("btih:");
                s.push_str(&h.to_hex());
            } else {
                s.push_str("btmh:1220");
                s.push_str(&h.to_hex());
            }
        }
        if let Some(v1) = self.hybrid_v1.filter(InfoHash::is_v1) {
            s.push_str("&xt=urn:btih:");
            s.push_str(&v1.to_hex());
        }
        self.append_hints(&mut s);
        s
    }

    /// Preserve the supplied hints, including any tracker credentials. Use
    /// [`InfoHash::to_typebit_uri`] to share only the content identity.
    pub fn to_typebit_uri(&self) -> Result<String> {
        let hash = self.info_hash.ok_or(Error::Magnet)?;
        if self.hint_count() > MAX_HINTS {
            return Err(Error::TooLarge);
        }
        let mut remaining = MAX_URI_BYTES;
        for value in self
            .name
            .iter()
            .chain(&self.trackers)
            .chain(&self.web_seeds)
            .chain(&self.sources)
        {
            remaining = remaining.checked_sub(value.len()).ok_or(Error::TooLarge)?;
            if value.chars().any(char::is_control) {
                return Err(Error::Magnet);
            }
        }
        self.validate_sources()?;
        let mut s = hash.to_typebit_uri();
        let start = s.len();
        if let Some(v1) = self.hybrid_v1 {
            if !hash.is_v2() || !v1.is_v1() {
                return Err(Error::Magnet);
            }
            s.push_str("&btih=");
            s.push_str(&v1.to_hex());
        }
        self.append_hints(&mut s);
        if s.len() > start {
            s.replace_range(start..start + 1, "?");
        }
        if s.len() > MAX_URI_BYTES {
            return Err(Error::TooLarge);
        }
        Ok(s)
    }

    fn append_hints(&self, s: &mut String) {
        if let Some(n) = &self.name {
            s.push_str("&dn=");
            append_encoded(s, n.as_bytes());
        }
        for t in &self.trackers {
            s.push_str("&tr=");
            append_encoded(s, t.as_bytes());
        }
        for p in &self.peers {
            let addr = match p {
                NetAddr::V4(ip, port) => format!("{}:{port}", core::net::Ipv4Addr::from(*ip)),
                NetAddr::V6(ip, port) => format!("[{}]:{port}", core::net::Ipv6Addr::from(*ip)),
            };
            s.push_str("&x.pe=");
            append_encoded(s, addr.as_bytes());
        }
        for (key, values) in [("&ws=", &self.web_seeds), ("&as=", &self.sources)] {
            for v in values {
                s.push_str(key);
                append_encoded(s, v.as_bytes());
            }
        }
    }
}

/// RFC 3986 percent decoding (bytes preserved).
pub fn percent_decode(s: &str) -> Vec<u8> {
    decode_escapes(s).0
}

// Legacy magnets preserve stray '%' bytes. Native links reject them.
fn decode_escapes(s: &str) -> (Vec<u8>, bool) {
    let mut valid = true;
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = hexv(b[i + 1]);
            let lo = hexv(b[i + 2]);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        valid &= b[i] != b'%';
        out.push(b[i]);
        i += 1;
    }
    (out, valid)
}

fn hexv(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Percent-encode a byte string (unreserved chars kept).
pub fn percent_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    append_encoded(&mut out, b);
    out
}

fn append_encoded(out: &mut String, b: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &c in b {
        let ok = c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~');
        if ok {
            out.push(c as char);
        } else {
            out.push('%');
            out.push(HEX[(c >> 4) as usize] as char);
            out.push(HEX[(c & 0xf) as usize] as char);
        }
    }
}

fn parse_endpoint(s: &str) -> Option<NetAddr> {
    let addr = s.parse::<core::net::SocketAddr>().ok()?;
    if addr.port() == 0 {
        return None;
    }
    Some(match addr {
        core::net::SocketAddr::V4(a) => NetAddr::V4(a.ip().octets(), a.port()),
        core::net::SocketAddr::V6(a) => NetAddr::V6(a.ip().octets(), a.port()),
    })
}

/// Base32 decode into a 20-byte SHA-1 hash (RFC 4648, no padding).
fn base32_decode_sha1(s: &str) -> Option<[u8; 20]> {
    if s.len() != 32 || s.contains('=') {
        return None;
    }
    crate::crypto::base32_decode(s)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_v1_magnet() {
        let m = Magnet::parse(
            "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=test+file&tr=udp%3A%2F%2Ftracker.example%3A6969%2Fannounce",
        )
        .unwrap();
        assert_eq!(
            m.info_hash.unwrap().to_hex(),
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(m.name.as_deref(), Some("test+file"));
        assert_eq!(m.trackers.len(), 1);
    }

    #[test]
    fn hybrid_hash_selection_and_sources_survive_round_trip() {
        let uri = format!("MAGNET:?xt=URN:BTMH:1220{}&xt=urn:btih:{}&x.pe=%5B2001:db8::1%5D:6881&ws=https%3A%2F%2Fexample.org%2Fx&as=http%3A%2F%2Fexample.org%2Fy", "23".repeat(32), "A".repeat(32));
        let magnet = Magnet::parse(&uri).unwrap();
        assert!(magnet.info_hash.unwrap().is_v2());
        assert_eq!(magnet.peers.len(), 1);
        assert_eq!(magnet, Magnet::parse(&magnet.to_uri()).unwrap());
        assert!(Magnet::parse(&format!("magnet:?xt=urn:sha1:{}", "A".repeat(32))).is_err());
    }

    #[test]
    fn parse_v2_magnet() {
        let h = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let m = Magnet::parse(&format!("magnet:?xt=urn:btmh:1220{}", h)).unwrap();
        assert!(m.info_hash.unwrap().is_v2());
    }

    #[test]
    fn roundtrip_uri() {
        let m = Magnet::parse("magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=a%20b&tr=http%3A%2F%2Fx%2Fa")
            .unwrap();
        let u = m.to_uri();
        let m2 = Magnet::parse(&u).unwrap();
        assert_eq!(m.info_hash, m2.info_hash);
        assert_eq!(m.name, m2.name);
        assert_eq!(m.trackers, m2.trackers);
    }

    #[test]
    fn percent_decode_works() {
        assert_eq!(percent_decode("a%20b"), b"a b");
        assert_eq!(percent_decode("plain"), b"plain");
    }
}
