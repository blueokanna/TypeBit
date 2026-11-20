use crate::crypto::{base32, base58, Sha256, Sha512};
use crate::{Error, Result};
use alloc::string::String;
use alloc::vec::Vec;

/// IPFS URI with a validated CID, or an IPNS peer name or DNSLink domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpfsLink {
    /// Case-sensitive CID or IPNS name.
    pub cid: String,
    /// CID version. Zero for DNSLink and legacy IPNS names.
    pub version: u8,
    /// Multicodec code, zero for a name without a CID.
    pub codec: u64,
    /// Multihash code.
    pub mh_code: u64,
    /// Multihash digest of the root block or IPNS key.
    pub digest: Vec<u8>,
    /// URI-encoded path below the root.
    pub sub_path: Option<String>,
    /// Resolve the name before accessing the DAG.
    pub is_ipns: bool,
}

impl IpfsLink {
    /// Parse an IPNS peer name or DNSLink hostname without a path.
    pub fn from_name(name: &str) -> Result<Self> {
        if name.contains('/') {
            return Err(Error::InvalidInput);
        }
        Self::parse(name, true)
    }
    /// Parse an IPFS root CID without a path.
    pub fn from_cid(cid: &str) -> Result<Self> {
        Self::parse_cid(cid)
    }

    pub(super) fn parse(rest: &str, is_ipns: bool) -> Result<Self> {
        let prefix = if is_ipns { "ipns/" } else { "ipfs/" };
        let rest = rest.strip_prefix(prefix).unwrap_or(rest);
        let (name, path) = rest.split_once('/').unwrap_or((rest, ""));
        let mut link = match Self::parse_cid(name) {
            Ok(cid) if !is_ipns || cid.version == 0 || cid.codec == 0x72 => cid,
            _ if is_ipns
                && (valid_peer_id(name)
                    || (name.contains('.')
                        && dns_name(name.trim_end_matches('.'))
                        && !name.ends_with(".."))) =>
            {
                Self {
                    cid: name.into(),
                    version: 0,
                    codec: 0,
                    mh_code: 0,
                    digest: Vec::new(),
                    sub_path: None,
                    is_ipns: true,
                }
            }
            _ => return Err(Error::InvalidInput),
        };
        let path = path.strip_suffix('/').unwrap_or(path);
        if !path.is_empty() {
            for segment in path.split('/') {
                decode_segment(segment)?;
            }
            link.sub_path = Some(path.into());
        }
        link.is_ipns = is_ipns;
        Ok(link)
    }

    fn parse_cid(cid: &str) -> Result<Self> {
        if cid.is_empty() || cid.len() > 1024 || !cid.is_ascii() {
            return Err(Error::InvalidInput);
        }
        let v0 = cid.starts_with("Qm");
        let bytes = if v0 {
            if cid.len() != 46 {
                return Err(Error::InvalidInput);
            }
            base58::decode(cid)
        } else {
            let text = &cid[1..];
            match cid.as_bytes()[0] {
                b'b' | b'B' => base32::decode(text).filter(|b| {
                    let lower = base32::encode(b);
                    if cid.starts_with('b') {
                        lower == text
                    } else {
                        lower.to_ascii_uppercase() == text
                    }
                }),
                b'z' => base58::decode(text),
                b'k' | b'K' => decode_base36(text, cid.starts_with('K')),
                b'f' | b'F' => {
                    let upper = cid.starts_with('F');
                    if !text.len().is_multiple_of(2)
                        || !text.bytes().all(|b| {
                            b.is_ascii_digit()
                                || if upper {
                                    (b'A'..=b'F').contains(&b)
                                } else {
                                    (b'a'..=b'f').contains(&b)
                                }
                        })
                    {
                        return Err(Error::InvalidInput);
                    }
                    (0..text.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
                        .collect()
                }
                _ => None,
            }
        }
        .ok_or(Error::InvalidInput)?;
        let mut fields = bytes.as_slice();
        let codec = if v0 {
            0x70
        } else {
            if varint(&mut fields)? != 1 {
                return Err(Error::InvalidInput);
            }
            varint(&mut fields)?
        };
        let code = varint(&mut fields)?;
        let length = varint(&mut fields)?;
        if fields.len() as u64 != length || (v0 && (code != 0x12 || length != 32)) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            cid: cid.into(),
            version: u8::from(!v0),
            codec,
            mh_code: code,
            digest: fields.to_vec(),
            sub_path: None,
            is_ipns: false,
        })
    }

    /// Verify the root block as encoded in the blockstore. A UnixFS file may
    /// contain many blocks. Its reconstructed bytes have a different digest.
    pub fn verify_root_block(&self, block: &[u8]) -> Result<()> {
        if self.is_ipns {
            return Err(Error::NotSupported);
        }
        let root = Self::from_cid(&self.cid)?;
        let ok = match root.mh_code {
            0 => root.digest == block,
            0x12 => root.digest == Sha256::digest(block),
            0x13 => root.digest == Sha512::digest(block),
            _ => return Err(Error::NotSupported),
        };
        if ok {
            Ok(())
        } else {
            Err(Error::HashMismatch)
        }
    }

    /// Build an HTTP gateway URI without decoding reserved characters in paths.
    pub fn gateway_url(&self, gateway: &str) -> String {
        let namespace = if self.is_ipns { "ipns" } else { "ipfs" };
        let mut url = format!("{}/{namespace}/{}", gateway.trim_end_matches('/'), self.cid);
        if let Some(path) = &self.sub_path {
            url.push('/');
            url.push_str(path);
        }
        url
    }

    #[cfg(feature = "std")]
    pub(crate) fn node_path(&self) -> Result<String> {
        // Public fields may have been constructed by an application.
        if self.cid.contains('/') {
            return Err(Error::InvalidInput);
        }
        Self::parse(&self.cid, self.is_ipns)?;
        let mut path = format!(
            "/{}/{}",
            if self.is_ipns { "ipns" } else { "ipfs" },
            self.cid
        );
        if let Some(suffix) = &self.sub_path {
            for segment in suffix.split('/') {
                path.push('/');
                path.push_str(&decode_segment(segment)?);
            }
        }
        Ok(path)
    }
}

pub(super) fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

pub(crate) fn valid_peer_id(name: &str) -> bool {
    if name.len() > 128 {
        return false;
    }
    let Some(bytes) = base58::decode(name) else {
        return false;
    };
    let mut fields = bytes.as_slice();
    let Ok(code) = varint(&mut fields) else {
        return false;
    };
    let Ok(length) = varint(&mut fields) else {
        return false;
    };
    fields.len() as u64 == length && matches!((code, length), (0, 1..=42) | (0x12, 32))
}

fn decode_segment(segment: &str) -> Result<String> {
    if segment.contains(['?', '#'])
        || segment.as_bytes().iter().enumerate().any(|(i, &b)| {
            b == b'%'
                && !segment
                    .as_bytes()
                    .get(i + 1..i + 3)
                    .is_some_and(|p| p.iter().all(u8::is_ascii_hexdigit))
        })
    {
        return Err(Error::InvalidInput);
    }
    let text = String::from_utf8(crate::magnet::percent_decode(segment))
        .map_err(|_| Error::InvalidInput)?;
    if matches!(text.as_str(), "" | "." | "..")
        || text
            .chars()
            .any(|c| c == '/' || c == '\\' || c.is_control())
    {
        return Err(Error::InvalidInput);
    }
    Ok(text)
}

fn varint(input: &mut &[u8]) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let (&byte, tail) = input.split_first().ok_or(Error::InvalidInput)?;
        *input = tail;
        if shift == 63 && byte > 1 {
            return Err(Error::InvalidInput);
        }
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            if byte == 0 && shift != 0 {
                return Err(Error::InvalidInput);
            }
            return Ok(value);
        }
    }
    Err(Error::InvalidInput)
}

fn decode_base36(text: &str, upper: bool) -> Option<Vec<u8>> {
    let mut bytes = Vec::<u8>::new();
    let digits = text.trim_start_matches('0');
    for c in digits.bytes() {
        let mut carry = u16::from(match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'z' if !upper => c - b'a' + 10,
            b'A'..=b'Z' if upper => c - b'A' + 10,
            _ => return None,
        });
        for byte in &mut bytes {
            carry += u16::from(*byte) * 36;
            *byte = carry as u8;
            carry >>= 8;
        }
        while carry != 0 {
            bytes.push(carry as u8);
            carry >>= 8;
        }
    }
    bytes.resize(bytes.len() + text.len() - digits.len(), 0);
    bytes.reverse();
    Some(bytes)
}
