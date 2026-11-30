//! `cipherproof site`: does a server negotiate post-quantum key exchange?

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime};

use cipherproof_core::Verdict;
use cipherproof_core::tls::{
    ClientHello, MAX_CLIENT_HELLO_LEN, NamedGroup, ParseError, ServerResponse,
    parse_server_response,
};

/// The largest first reply we will buffer: one maximal record plus header.
const MAX_REPLY: usize = (1 << 14) + 5;

/// What one probe of a server found.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Finding {
    /// The server picked this group when offered post-quantum groups first.
    Prefers(NamedGroup),
    /// The server only speaks TLS 1.2 (no TLS 1.3 key exchange to inspect).
    Tls12Only,
    /// The server refused every offered group.
    NoCommonGroup,
}

/// Result of checking one site.
#[derive(Debug)]
pub(crate) struct Report {
    pub(crate) target: String,
    pub(crate) finding: Finding,
    /// Set when the server prefers a classical group but would still accept
    /// a post-quantum one if that is all the client offers.
    pub(crate) pq_fallback: Option<NamedGroup>,
}

impl Report {
    pub(crate) fn verdict(&self) -> Verdict {
        match self.finding {
            Finding::Prefers(group) => group.verdict(),
            Finding::Tls12Only => Verdict::QuantumVulnerable,
            Finding::NoCommonGroup => Verdict::Unknown,
        }
    }

    fn detail(&self) -> String {
        match (&self.finding, self.pq_fallback) {
            (Finding::Prefers(g), None) => group_name(*g),
            (Finding::Prefers(g), Some(pq)) => format!(
                "{} (accepts {} only if the client offers nothing else)",
                group_name(*g),
                group_name(pq)
            ),
            (Finding::Tls12Only, _) => "TLS 1.2 only".to_owned(),
            (Finding::NoCommonGroup, _) => "no common key-exchange group".to_owned(),
        }
    }
}

fn group_name(g: NamedGroup) -> String {
    g.name()
        .map_or_else(|| format!("group 0x{:04x}", g.0), str::to_owned)
}

/// Why a check couldn't finish.
#[derive(Debug)]
pub(crate) enum CheckError {
    Resolve(String),
    Io(io::Error),
    Protocol(&'static str),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Resolve(t) => write!(f, "could not resolve {t}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Protocol(why) => f.write_str(why),
        }
    }
}

impl From<io::Error> for CheckError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// Splits `host[:port]` and returns `(host, port)`. Bare IPv6 addresses
/// must be bracketed: `[::1]:443`.
fn split_target(target: &str) -> Result<(&str, u16), CheckError> {
    let bad = || CheckError::Resolve(target.to_owned());
    if let Some(rest) = target.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(bad)?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().map_err(|_| bad())?,
            None if after.is_empty() => 443,
            None => return Err(bad()),
        };
        return Ok((host, port));
    }
    match target.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host, port.parse().map_err(|_| bad())?)),
        _ => Ok((target, 443)),
    }
}

/// 32 bytes that differ per probe. They only need to be unique, not secret:
/// the probe never completes a handshake or derives a key.
fn nonce() -> [u8; 32] {
    let mut out = [0u8; 32];
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    for chunk in out.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(now);
        let bytes = h.finish().to_be_bytes();
        let n = chunk.len().min(bytes.len());
        if let (Some(dst), Some(src)) = (chunk.get_mut(..n), bytes.get(..n)) {
            dst.copy_from_slice(src);
        }
    }
    out
}

/// Connects to the first reachable address and returns which one it was.
fn connect(addrs: &[SocketAddr], timeout: Duration) -> Result<(TcpStream, SocketAddr), CheckError> {
    let mut last_err = None;
    for &addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok((s, addr)),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.map_or(
        CheckError::Protocol("host has no addresses"),
        CheckError::Io,
    ))
}

/// Sends one probe over a fresh connection and reads the server's answer.
fn probe(
    mut stream: TcpStream,
    host: &str,
    groups: &[NamedGroup],
    allow_tls12: bool,
    timeout: Duration,
) -> Result<ServerResponse, CheckError> {
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;

    // SNI must be a DNS name, not an IP literal (RFC 6066 §3).
    let sni = if host.parse::<std::net::IpAddr>().is_ok() {
        &b""[..]
    } else {
        host.as_bytes()
    };
    let hello = ClientHello {
        server_name: sni,
        groups,
        random: nonce(),
        session_id: nonce(),
        allow_tls12,
    };
    let mut buf = [0u8; MAX_CLIENT_HELLO_LEN];
    let n = hello
        .write(&mut buf)
        .map_err(|_| CheckError::Protocol("host name too long for a TLS hello"))?;
    stream.write_all(buf.get(..n).unwrap_or_default())?;

    let mut reply = Vec::with_capacity(512);
    let mut chunk = [0u8; 4096];
    loop {
        match parse_server_response(&reply) {
            Err(ParseError::Incomplete) => {}
            Ok(r) => return Ok(r),
            Err(_) => return Err(CheckError::Protocol("server did not answer with TLS")),
        }
        if reply.len() >= MAX_REPLY {
            return Err(CheckError::Protocol("server reply too large"));
        }
        let got = stream.read(&mut chunk)?;
        if got == 0 {
            return Err(CheckError::Protocol("server closed the connection"));
        }
        reply.extend_from_slice(chunk.get(..got).unwrap_or_default());
    }
}

fn finding(resp: ServerResponse) -> Finding {
    match resp {
        ServerResponse::HelloRetry { group }
        | ServerResponse::Hello {
            group: Some(group), ..
        } => Finding::Prefers(group),
        ServerResponse::Hello { .. } => Finding::Tls12Only,
        _ => Finding::NoCommonGroup,
    }
}

/// Checks one `host[:port]`.
pub(crate) fn check(target: &str, timeout: Duration) -> Result<Report, CheckError> {
    let (host, port) = split_target(target)?;
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|_| CheckError::Resolve(host.to_owned()))?
        .collect();

    // Resolve once and send every probe to the same address, so a CDN with
    // differently configured edges can't give mixed answers.
    let (stream, addr) = connect(&addrs, timeout)?;
    let again = |groups: &[NamedGroup], tls12: bool| {
        let stream = TcpStream::connect_timeout(&addr, timeout)?;
        probe(stream, host, groups, tls12, timeout).map(finding)
    };

    let mut first = finding(probe(
        stream,
        host,
        &NamedGroup::PROBE_ORDER,
        false,
        timeout,
    )?);

    // A refusal may mean the server only speaks TLS 1.2: ask again allowing it.
    if first == Finding::NoCommonGroup {
        if let Ok(f) = again(&NamedGroup::PROBE_ORDER, true) {
            first = f;
        }
    }

    // A classical choice may be server preference rather than lack of
    // support: ask again offering only post-quantum groups.
    let mut pq_fallback = None;
    if let Finding::Prefers(g) = first {
        if g.verdict() != Verdict::Ready {
            let pq: Vec<NamedGroup> = NamedGroup::PROBE_ORDER
                .iter()
                .copied()
                .filter(|g| g.verdict() == Verdict::Ready)
                .collect();
            if let Ok(Finding::Prefers(second)) = again(&pq, false) {
                if second.verdict() == Verdict::Ready {
                    pq_fallback = Some(second);
                }
            }
        }
    }

    Ok(Report {
        target: format!("{host}:{port}"),
        finding: first,
        pq_fallback,
    })
}

/// Writes one line per report: target, verdict, detail.
pub(crate) fn print(out: &mut impl Write, report: &Report) -> io::Result<()> {
    writeln!(
        out,
        "{:<32} {:<19} {}",
        report.target,
        report.verdict().label(),
        report.detail()
    )
}

#[cfg(test)]
mod tests {
    use super::{Finding, Report, split_target};
    use cipherproof_core::Verdict;
    use cipherproof_core::tls::NamedGroup;

    #[test]
    fn targets_split_into_host_and_port() {
        assert_eq!(split_target("example.com").unwrap(), ("example.com", 443));
        assert_eq!(
            split_target("example.com:8443").unwrap(),
            ("example.com", 8443)
        );
        assert_eq!(split_target("[::1]:444").unwrap(), ("::1", 444));
        assert_eq!(split_target("[::1]").unwrap(), ("::1", 443));
        assert_eq!(split_target("::1").unwrap(), ("::1", 443));
        assert!(split_target("example.com:http").is_err());
        assert!(split_target("[::1]x").is_err());
    }

    #[test]
    fn classical_preference_with_pq_fallback_still_needs_action() {
        let r = Report {
            target: "x:443".into(),
            finding: Finding::Prefers(NamedGroup::X25519),
            pq_fallback: Some(NamedGroup::X25519_MLKEM768),
        };
        assert_eq!(r.verdict(), Verdict::QuantumVulnerable);
    }
}
