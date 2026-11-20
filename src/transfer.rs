//! Blocking file transfers for `std` hosts. Supply trusted absolute paths to
//! the installed Kubo or curl executable. Payloads stream to the caller's
//! writer. Commit the destination only after the method returns success.

use crate::crypto::{Md4, Sha1, Sha256};
use crate::links::{validate_direct_url, ContentId, IpfsLink, UrlSource};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason.into())
}

fn executable(path: &Path) -> io::Result<&Path> {
    if !path.is_absolute() {
        return Err(invalid("expected an absolute path to the executable"));
    }
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err(invalid("expected a Windows executable"));
    }
    Ok(path)
}

/// Copy command output incrementally. On sink failure close the pipe, kill
/// and reap the child. Diagnostic stderr goes to the host's stderr.
fn stream(cmd: &mut Command, sink: &mut impl Write) -> io::Result<u64> {
    let child = cmd.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    copy_payload(child, sink)
}

fn copy_payload(mut child: Child, sink: &mut impl Write) -> io::Result<u64> {
    let mut stdout = child.stdout.take().expect("piped stdout");
    let copied = io::copy(&mut stdout, sink);
    drop(stdout);
    if copied.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let bytes = copied?;
    if !status.success() {
        return Err(io::Error::other(format!(
            "transfer process exited with {status}"
        )));
    }
    Ok(bytes)
}

struct LimitedText(Vec<u8>);
impl Write for LimitedText {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > (64 * 1024 - self.0.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "oversized node response",
            ));
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn text(cmd: &mut Command) -> io::Result<String> {
    let mut output = LimitedText(Vec::new());
    stream(cmd, &mut output)?;
    String::from_utf8(output.0).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// An existing local Kubo node. The daemon owns the blockstore, recursive
/// pins, IPNS keys, Bitswap sessions and IPFS routing table.
pub struct Kubo {
    program: PathBuf,
    api: String,
    timeout: String,
}

impl Kubo {
    /// Bind commands to this loopback RPC address. No default repository or
    /// remote RPC endpoint is selected implicitly. Timeout applies per command.
    pub fn new(program: &Path, api: SocketAddr, timeout: Duration) -> io::Result<Self> {
        if !api.ip().is_loopback()
            || api.port() == 0
            || timeout.as_millis() == 0
            || timeout.as_nanos() > i64::MAX as u128
        {
            return Err(invalid(
                "expected a loopback RPC port and a positive Kubo timeout",
            ));
        }
        Ok(Self {
            program: executable(program)?.to_owned(),
            api: format!(
                "/{}/{}/tcp/{}",
                if api.is_ipv4() { "ip4" } else { "ip6" },
                api.ip(),
                api.port()
            ),
            timeout: format!("{}ms", timeout.as_millis()),
        })
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(&self.program);
        cmd.arg(format!("--api={}", self.api))
            .arg(format!("--timeout={}", self.timeout))
            .args(args);
        cmd
    }

    /// Import a local file or directory as UnixFS and recursively pin it.
    /// Includes hidden children and preserves symlinks as UnixFS links.
    /// The returned CID identifies the entire immutable DAG.
    pub fn add(&self, path: &Path) -> io::Result<IpfsLink> {
        let path = std::path::absolute(path)?;
        let output = text(
            self.command(&[
                "add",
                "--recursive",
                "--hidden",
                "--quieter",
                "--progress=false",
                "--cid-version=1",
                "--raw-leaves=true",
                "--hash=sha2-256",
                "--pin=true",
                "--",
            ])
            .arg(path),
        )?;
        IpfsLink::from_cid(output.trim()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Resolve the selected IPNS name and UnixFS subpath to its immutable CID.
    pub fn resolve(&self, link: &IpfsLink) -> io::Result<IpfsLink> {
        let path = link.node_path().map_err(|e| invalid(e.to_string()))?;
        if !link.is_ipns && link.sub_path.is_none() {
            return IpfsLink::from_cid(&link.cid).map_err(|e| invalid(e.to_string()));
        }
        let output = text(self.command(&["resolve", "--"]).arg(path))?;
        let cid = output.trim().strip_prefix("/ipfs/").ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "expected immutable IPFS path")
        })?;
        IpfsLink::from_cid(cid).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }

    /// Stream the reconstructed bytes of a UnixFS file.
    pub fn read_file(&self, link: &IpfsLink, sink: &mut impl Write) -> io::Result<u64> {
        let path = link.node_path().map_err(|e| invalid(e.to_string()))?;
        stream(self.command(&["cat", "--"]).arg(path), sink)
    }

    /// Export the selected file or directory DAG as a CARv1 archive. Includes
    /// all reachable blocks and preserves their CIDs and UnixFS links.
    pub fn export_car(&self, link: &IpfsLink, sink: &mut impl Write) -> io::Result<u64> {
        stream(
            self.command(&["dag", "export", "--progress=false", "--"])
                .arg(self.resolve(link)?.cid),
            sink,
        )
    }

    /// Extract a UnixFS file or directory under `directory/content` using
    /// Kubo's UnixFS extractor. The supplied destination directory must be new.
    /// An existing destination is never opened for writing.
    pub fn get(&self, link: &IpfsLink, directory: &Path) -> io::Result<PathBuf> {
        let path = link.node_path().map_err(|e| invalid(e.to_string()))?;
        let directory = std::path::absolute(directory)?;
        std::fs::create_dir(&directory)?;
        let output = directory.join("content");
        let mut cmd = self.command(&["get", "--progress=false", "--output"]);
        if let Err(error) = stream(cmd.arg(&output).arg("--").arg(path), &mut io::sink()) {
            std::fs::remove_dir_all(directory)?;
            return Err(error);
        }
        Ok(output)
    }

    /// Fetch all reachable blocks and keep a recursive pin so this node can
    /// serve the object after the original provider goes offline.
    pub fn pin(&self, link: &IpfsLink) -> io::Result<IpfsLink> {
        let root = self.resolve(link)?;
        stream(
            self.command(&["pin", "add", "--recursive", "--"])
                .arg(&root.cid),
            &mut io::sink(),
        )?;
        Ok(root)
    }

    /// Queue a provider announcement for the selected CID on Kubo 0.43+.
    /// Network visibility can be checked independently with `find_providers`.
    pub fn provide(&self, link: &IpfsLink) -> io::Result<()> {
        stream(
            self.command(&["provide", "once", "--"])
                .arg(self.resolve(link)?.cid),
            &mut io::sink(),
        )?;
        Ok(())
    }

    /// Find provider peer IDs using the node's configured content routing.
    pub fn find_providers(&self, link: &IpfsLink, limit: u16) -> io::Result<Vec<String>> {
        if !(1..=256).contains(&limit) {
            return Err(invalid("provider limit must be between 1 and 256"));
        }
        let output = text(
            self.command(&["routing", "findprovs"])
                .arg(format!("--num-providers={limit}"))
                .arg("--")
                .arg(self.resolve(link)?.cid),
        )?;
        let mut ids = Vec::new();
        for id in output.lines() {
            if !crate::links::valid_peer_id(id) || ids.len() >= usize::from(limit) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid provider reply",
                ));
            }
            if !ids.iter().any(|seen| seen == id) {
                ids.push(id.to_owned());
            }
        }
        Ok(ids)
    }

    /// Publish or update the IPNS record for an existing Kubo key (`self` for
    /// the node identity). Returns the mutable name after Kubo signs the CID.
    pub fn publish_name(&self, link: &IpfsLink, key: &str) -> io::Result<IpfsLink> {
        if key.is_empty() || key.chars().any(char::is_control) {
            return Err(invalid("invalid IPNS key name"));
        }
        let cid = self.resolve(link)?.cid;
        let name = text(
            self.command(&["name", "publish", "--quieter"])
                .arg(format!("--key={key}"))
                .arg("--")
                .arg(format!("/ipfs/{cid}")),
        )?;
        IpfsLink::from_name(name.trim()).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl UrlSource {
    /// Download through a host-supplied curl executable. Checks HTTP errors,
    /// transfer completion and the optional whole-file digest. The writer may
    /// contain a prefix or unverified data until the method returns success.
    pub fn download_to(
        &self,
        curl: &Path,
        timeout: Duration,
        sink: &mut impl Write,
    ) -> io::Result<u64> {
        validate_direct_url(&self.url).map_err(|e| invalid(e.to_string()))?;
        if timeout.as_millis() == 0 {
            return Err(invalid("expected a positive transfer timeout"));
        }
        let mut cmd = Command::new(executable(curl)?);
        cmd.arg("--disable");
        // Schannel builds only select an explicit CA bundle with --cacert.
        if let Some(bundle) = std::env::var_os("CURL_CA_BUNDLE").filter(|v| !v.is_empty()) {
            cmd.arg("--cacert").arg(bundle);
        }
        let redirects = if self
            .url
            .get(..6)
            .is_some_and(|s| s.eq_ignore_ascii_case("https:"))
        {
            "=https"
        } else {
            "=http,https"
        };
        cmd.args([
            "--globoff",
            "--silent",
            "--fail",
            "--location",
            "--max-redirs",
            "10",
            "--proto",
            "=http,https,ftp",
            "--proto-redir",
            redirects,
            "--ftp-skip-pasv-ip",
            "--write-out",
            "%{stderr}%{response_code}\n%{url_effective}",
            "--max-time",
        ])
        .arg(format!(
            "{}.{:03}",
            timeout.as_secs(),
            timeout.subsec_millis()
        ))
        .arg("--url")
        .arg(&self.url);
        let Some(expected) = self.expected else {
            return curl_payload(&mut cmd, sink);
        };
        let mut digest = match expected {
            ContentId::Md4(..) => FileDigest::Md4(Md4::new()),
            ContentId::Sha1(..) => FileDigest::Sha1(Sha1::new()),
            ContentId::Sha256(..) => FileDigest::Sha256(Sha256::new()),
        };
        let copied = curl_payload(
            &mut cmd,
            &mut DigestWriter {
                sink,
                digest: &mut digest,
                remaining: expected.size(),
            },
        )?;
        let matches = match digest {
            FileDigest::Md4(d) => d.finalize().as_slice() == expected.digest(),
            FileDigest::Sha1(d) => d.finalize().as_slice() == expected.digest(),
            FileDigest::Sha256(d) => d.finalize().as_slice() == expected.digest(),
        };
        if copied != expected.size() || !matches {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file identity mismatch",
            ));
        }
        Ok(copied)
    }
}

// curl can exit successfully for a redirect without a Location or for an
// unsolicited partial HTTP response. Keep its status report off the data pipe.
fn curl_payload(cmd: &mut Command, sink: &mut impl Write) -> io::Result<u64> {
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let report = child.stderr.take().expect("piped curl status");
    std::thread::scope(|scope| {
        let status = scope.spawn(move || {
            let mut text = String::new();
            report.take(64 * 1024 + 5).read_to_string(&mut text)?;
            let (code, url) = text.split_once('\n').ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "missing curl response status")
            })?;
            let code = code.trim_end_matches('\r').parse::<u16>().unwrap_or(0);
            if !(200..300).contains(&code) || code == 206 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("incomplete file response ({code})"),
                ));
            }
            validate_direct_url(url).map_err(|e| invalid(e.to_string()))
        });
        let copied = copy_payload(child, sink)?;
        status
            .join()
            .map_err(|_| io::Error::other("curl status reader failed"))??;
        Ok(copied)
    })
}

enum FileDigest {
    Md4(Md4),
    Sha1(Sha1),
    Sha256(Sha256),
}
struct DigestWriter<'a, W> {
    sink: &'a mut W,
    digest: &'a mut FileDigest,
    remaining: u64,
}
impl<W: Write> Write for DigestWriter<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "content exceeds expected size",
            ));
        }
        let n = self.sink.write(buf)?;
        self.remaining -= n as u64;
        match self.digest {
            FileDigest::Md4(d) => d.update(&buf[..n]),
            FileDigest::Sha1(d) => d.update(&buf[..n]),
            FileDigest::Sha256(d) => d.update(&buf[..n]),
        };
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sink.flush()
    }
}
