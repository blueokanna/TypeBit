//! Transfer sources accepted by TypeBit. Wrapped links have the same transport
//! and validation rules as their decoded target.

mod ipfs;
#[cfg(feature = "std")]
pub(crate) use ipfs::valid_peer_id;
pub use ipfs::IpfsLink;

use crate::crypto::base64::{self, Variant};
use crate::crypto::{Md4, Sha1, Sha256};
use crate::{magnet::Magnet, Error, Result};
use alloc::string::{String, ToString};

/// Whole-file digest and expected byte length for a direct transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentId {
    /// SHA-1 digest and size.
    Sha1([u8; 20], u64),
    /// MD4 digest and size.
    Md4([u8; 16], u64),
    /// SHA-256 digest and size.
    Sha256([u8; 32], u64),
}

/// Digest algorithm for a direct transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentFamily {
    /// SHA-1.
    Sha1,
    /// MD4.
    Md4,
    /// SHA-256.
    Sha256,
}

impl ContentId {
    /// Digest algorithm name.
    pub fn family(&self) -> &'static str {
        match self {
            Self::Sha1(..) => "sha1",
            Self::Md4(..) => "md4",
            Self::Sha256(..) => "sha256",
        }
    }
    /// Expected file length.
    pub fn size(&self) -> u64 {
        match self {
            Self::Sha1(_, n) | Self::Md4(_, n) | Self::Sha256(_, n) => *n,
        }
    }
    /// Digest in wire order.
    pub fn digest(&self) -> &[u8] {
        match self {
            Self::Sha1(h, _) => h,
            Self::Md4(h, _) => h,
            Self::Sha256(h, _) => h,
        }
    }
    /// Check both file length and digest.
    pub fn verify(&self, data: &[u8]) -> bool {
        self.size() == data.len() as u64
            && match self {
                Self::Sha1(h, _) => &Sha1::digest(data) == h,
                Self::Md4(h, _) => &Md4::digest(data) == h,
                Self::Sha256(h, _) => &Sha256::digest(data) == h,
            }
    }
    /// Compute a whole-file identity.
    pub fn digest_of(family: ContentFamily, data: &[u8]) -> Self {
        let size = data.len() as u64;
        match family {
            ContentFamily::Sha1 => Self::Sha1(Sha1::digest(data), size),
            ContentFamily::Md4 => Self::Md4(Md4::digest(data), size),
            ContentFamily::Sha256 => Self::Sha256(Sha256::digest(data), size),
        }
    }
    /// Digest padded on the right to the receipt root width.
    pub fn to_root(&self) -> [u8; 32] {
        let mut root = [0; 32];
        root[..self.digest().len()].copy_from_slice(self.digest());
        root
    }
}

/// A direct HTTP, HTTPS or FTP file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlSource {
    /// Source URL, including its query string.
    pub url: String,
    /// Optional digest and size to verify before reporting success.
    pub expected: Option<ContentId>,
}

/// A parsed download link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadLink {
    /// BitTorrent swarm selected by a magnet or TypeBit URI.
    BitTorrent(Magnet),
    /// Direct HTTP(S) or FTP file.
    Url(UrlSource),
    /// Thunder-wrapped direct file.
    Thunder(UrlSource),
    /// QQDL-wrapped direct file.
    Qqdl(UrlSource),
    /// FlashGet-wrapped direct file.
    Flashget(UrlSource),
    /// Immutable IPFS content or a mutable IPNS name.
    Ipfs(IpfsLink),
}

impl DownloadLink {
    /// Parse a supported transfer URI.
    pub fn parse(uri: &str) -> Result<Self> {
        parse_link(uri)
    }
    /// Source type tag.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::BitTorrent(_) => "bittorrent",
            Self::Url(_) => "url",
            Self::Thunder(_) => "thunder",
            Self::Qqdl(_) => "qqdl",
            Self::Flashget(_) => "flashget",
            Self::Ipfs(i) if i.is_ipns => "ipns",
            Self::Ipfs(_) => "ipfs",
        }
    }
    /// Direct file source, including decoded proprietary wrappers.
    pub fn url_source(&self) -> Option<&UrlSource> {
        match self {
            Self::Url(u) | Self::Thunder(u) | Self::Qqdl(u) | Self::Flashget(u) => Some(u),
            _ => None,
        }
    }
    /// Expected whole-file identity, when supplied.
    pub fn content_id(&self) -> Option<ContentId> {
        self.url_source()?.expected
    }
}

/// Parse a URI. Schemes without a transfer implementation return `NotSupported`.
pub fn parse_link(uri: &str) -> Result<DownloadLink> {
    parse_inner(uri, 0).map(|(link, _)| link)
}

/// Retain the discovery policy of the innermost URI through legacy wrappers.
pub(crate) fn torrent_link(uri: &str) -> Result<(Magnet, bool)> {
    match parse_inner(uri, 0)? {
        (DownloadLink::BitTorrent(m), native) => Ok((m, native)),
        _ => Err(Error::NotSupported),
    }
}

fn parse_inner(uri: &str, depth: usize) -> Result<(DownloadLink, bool)> {
    if uri.len() > crate::magnet::MAX_URI_BYTES {
        return Err(Error::TooLarge);
    }
    if uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(Error::InvalidInput);
    }
    let (scheme, rest) = uri.split_once(':').ok_or(Error::InvalidInput)?;
    if scheme.eq_ignore_ascii_case("magnet") || scheme.eq_ignore_ascii_case("typebit") {
        return Magnet::parse_link(uri).map(|(m, native)| (DownloadLink::BitTorrent(m), native));
    }
    let scheme = scheme.to_ascii_lowercase();
    let payload = rest.strip_prefix("//").ok_or(Error::InvalidInput)?;
    match scheme.as_str() {
        "ipfs" | "ipns" => {
            IpfsLink::parse(payload, scheme == "ipns").map(|link| (DownloadLink::Ipfs(link), false))
        }
        "http" | "https" | "ftp" => {
            validate_direct_url(uri)?;
            Ok((
                DownloadLink::Url(UrlSource {
                    url: uri.to_string(),
                    expected: None,
                }),
                false,
            ))
        }
        "thunder" | "qqdl" | "flashget" => {
            if depth >= 4 {
                return Err(Error::Depth);
            }
            let encoded = if scheme == "flashget" {
                let payload = payload.split_once('&').map_or(payload, |(p, _)| p);
                payload
                    .strip_prefix("[FLASHGET]")
                    .and_then(|p| p.strip_suffix("[/FLASHGET]"))
                    .unwrap_or(payload)
            } else {
                payload
            };
            let raw = base64::decode(encoded, Variant::Standard).ok_or(Error::InvalidInput)?;
            let canonical = base64::encode(&raw, Variant::Standard);
            if encoded != canonical && encoded != canonical.trim_end_matches('=') {
                return Err(Error::InvalidInput);
            }
            let text = core::str::from_utf8(&raw).map_err(|_| Error::InvalidInput)?;
            let inner = match scheme.as_str() {
                "thunder" => text
                    .strip_prefix("AA")
                    .and_then(|s| s.strip_suffix("ZZ"))
                    .ok_or(Error::InvalidInput)?,
                "flashget" => text
                    .strip_prefix("[FLASHGET]")
                    .and_then(|s| {
                        s.strip_suffix("[FLASHGET]")
                            .or_else(|| s.strip_suffix("[/FLASHGET]"))
                    })
                    .or_else(|| text.strip_prefix("AA").and_then(|s| s.strip_suffix("ZZ")))
                    .unwrap_or(text),
                _ => text,
            };
            match parse_inner(inner, depth + 1)? {
                (DownloadLink::Url(u), _) => Ok((
                    match scheme.as_str() {
                        "thunder" => DownloadLink::Thunder(u),
                        "qqdl" => DownloadLink::Qqdl(u),
                        _ => DownloadLink::Flashget(u),
                    },
                    false,
                )),
                other => Ok(other),
            }
        }
        _ => Err(Error::NotSupported),
    }
}

pub(crate) fn validate_direct_url(uri: &str) -> Result<()> {
    let (scheme, rest) = uri.split_once("://").ok_or(Error::InvalidInput)?;
    if !["http", "https", "ftp"]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
    {
        return Err(Error::NotSupported);
    }
    if uri.len() > crate::magnet::MAX_URI_BYTES
        || uri
            .chars()
            .any(|c| c == '\\' || c.is_control() || c.is_whitespace())
    {
        return Err(Error::InvalidInput);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let (host, port) = if let Some(v6) = host_port.strip_prefix('[') {
        let (ip, suffix) = v6.split_once(']').ok_or(Error::InvalidInput)?;
        ip.parse::<core::net::Ipv6Addr>()
            .map_err(|_| Error::InvalidInput)?;
        (
            ip,
            if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or(Error::InvalidInput)?)
            },
        )
    } else {
        let (host, port) = host_port
            .split_once(':')
            .map_or((host_port, None), |(h, p)| (h, Some(p)));
        let host = host.strip_suffix('.').unwrap_or(host);
        if !ipfs::dns_name(host) {
            return Err(Error::InvalidInput);
        }
        (host, port)
    };
    if let Some(p) = port {
        if p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || !p.parse::<u16>().is_ok_and(|p| p != 0)
        {
            return Err(Error::InvalidInput);
        }
    }
    let host = host.to_ascii_lowercase();
    for domain in [
        "pan.baidu.com",
        "yun.baidu.com",
        "xpan.baidu.com",
        "pan.xunlei.com",
        "pan.xunlei.net",
        "xlpan.com",
    ] {
        if host == domain
            || host
                .strip_suffix(domain)
                .is_some_and(|prefix| prefix.ends_with('.'))
        {
            return Err(Error::NotSupported);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_links_round_trip_full_hashes_and_hints() {
        for uri in [
            format!("magnet:?xt=urn:btih:{}", "af".repeat(20)),
            format!("magnet:?xt=urn:btmh:1220{}", "cd".repeat(32)),
            format!("magnet:?xt=urn:btmh:1220{}&xt=urn:btih:{}&dn=资料%20A%26B&x.pe=[::1]:6881&tr=udp://test:1&tr=https://host/path&ws=https://test/x&as=http://test/y", "12".repeat(32), "ab".repeat(20)),
        ] {
            let m = Magnet::parse(&uri).unwrap();
            let link = m.to_typebit_uri().unwrap();
            assert!(link.starts_with(&m.info_hash.unwrap().to_typebit_uri()));
            assert_eq!(parse_link(&link), Ok(DownloadLink::BitTorrent(m.clone())));
            let wrapped = format!("thunder://{}", base64::encode(format!("AA{link}ZZ").as_bytes(), Variant::Standard));
            assert_eq!(torrent_link(&wrapped), Ok((m, true)));
        }
    }

    #[test]
    fn native_links_reject_ambiguous_identities_and_malformed_hints() {
        let id = "ab".repeat(20);
        assert!(parse_link(&format!("TYPEBIT://{id}")).is_ok());
        for tail in [
            "/",
            "#frag",
            "@other",
            "?xt=urn:btih:fake",
            "?dn=%ff",
            "?dn=%1",
            "?dn=%00",
            "?dn=a&dn=b",
            "?x.pe=127.0.0.1:0",
            "?tr=a%0d%0ab",
            "?tr=udp://tracker.test:0",
            "?tr=udp://:6881",
            "?tr=ftp://tracker.test/a",
            "?ws=file:///tmp/local",
            "?as=https://",
        ] {
            assert!(
                parse_link(&format!("typebit://{id}{tail}")).is_err(),
                "{tail}"
            );
        }
        assert_eq!(
            parse_link(&format!("typebit://{id}?{}", "tr=a&".repeat(257))),
            Err(Error::TooLarge)
        );
        for invalid in ["", "123", &"z".repeat(40), &"ab".repeat(33)] {
            assert!(parse_link(&format!("typebit://{invalid}")).is_err());
        }
    }
    #[test]
    fn removed_sources_are_rejected_inside_wrappers() {
        for uri in [
            "ed2k://|file|a|1|00000000000000000000000000000000|/",
            "kad://abcd",
            "https://pAn.bAidu.com.:443/s/x",
            "https://user@Sub.Pan.Xunlei.com/s/1",
        ] {
            assert_eq!(parse_link(uri), Err(Error::NotSupported));
            let wrapped = format!(
                "qqdl://{}",
                base64::encode(uri.as_bytes(), Variant::Standard)
            );
            assert_eq!(parse_link(&wrapped), Err(Error::NotSupported));
        }
        for uri in [
            "http:/file",
            "ftp://:21/file",
            "https://localhost:65536/a",
            "https://[::1]bad/a",
            "https://pan.baidu.com\\@host/s/1",
            "thunder://YWJj",
            "qqdl://a=GE=",
            "QQDL://Lw==",
        ] {
            assert!(parse_link(uri).is_err(), "{uri}");
        }
        assert!(parse_link("https://pan.baidu.com.example.org/file").is_ok());
        assert!(parse_link("HTTP://[::1]:8080/a").is_ok());
    }
    #[test]
    fn cid_structure_and_paths_are_checked_before_transfer() {
        use crate::crypto::{base32_encode, base58_encode};
        let hash = Sha256::digest(b"abc");
        let bytes = [&[1, 0x55, 0x12, 32][..], &hash].concat();
        let cid = format!("b{}", base32_encode(&bytes));
        for text in [
            &cid,
            &format!("z{}", base58_encode(&bytes)),
            &base58_encode(&bytes[2..]),
        ] {
            let link = IpfsLink::from_cid(text).unwrap();
            assert_eq!(link.verify_root_block(b"abc"), Ok(()));
            assert_eq!(link.verify_root_block(b"abd"), Err(Error::HashMismatch));
        }
        for malformed in [
            bytes[..bytes.len() - 1].to_vec(),
            [bytes.as_slice(), &[0]].concat(),
            [vec![0x81, 0], bytes[1..].to_vec()].concat(),
            vec![0xff; 16],
        ] {
            assert!(IpfsLink::from_cid(&format!("b{}", base32_encode(&malformed))).is_err());
        }
        for path in [
            "..",
            "x/%2e%2e/z",
            "%2F",
            "a%00",
            "x/%5Cfoo",
            "%FF",
            "%2",
            "a//b",
        ] {
            assert!(parse_link(&format!("ipfs://{cid}/{path}")).is_err());
        }
        assert!(parse_link("ipns://docs.ipfs.tech/guide").is_ok());
        assert!(parse_link(&format!("ipns://{cid}")).is_err());
        let wrapped = format!(
            "thunder://{}",
            base64::encode(
                format!("AAipfs://{cid}/docsZZ").as_bytes(),
                Variant::Standard
            )
        );
        assert_eq!(parse_link(&wrapped).unwrap().kind(), "ipfs");
    }
}
