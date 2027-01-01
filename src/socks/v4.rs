//! SOCKS4 and SOCKS4a `CONNECT`.
//!
//! Request: `VN=0x04 | CD | DSTPORT(2) | DSTIP(4) | USERID | 0x00`, followed for SOCKS4a
//! (`DSTIP = 0.0.0.x`, `x != 0`) by `DOMAIN | 0x00`. The user ID is metadata only (never
//! authenticated). Only `CD=0x01` (`CONNECT`) is supported; everything else, and every
//! upstream failure — including a `block` route or a filter denial — is answered with
//! `0x5B` (request rejected or failed). The target is routed through the Auto Switch router
//! and dialed via the decision's failover chain; SOCKS4a domains reach proxy upstreams
//! unresolved.
//!
//! When inbound authentication is configured, every request is refused with `0x5B` before it is
//! routed: SOCKS4 has no password, and its user ID proves nothing.
//!
//! Reply: `VN=0x00 | CD (0x5A granted / 0x5B rejected) | DSTPORT(2) | DSTIP(4)`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::{bound_addr, Failure, Session, SocksProxy, SocksTarget, TargetHost, MAX_CSTRING_LEN};
use crate::server::Connection;
use crate::upstream::{validate_target, validate_target_host};

pub const VERSION: u8 = 0x04;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const REPLY_GRANTED: u8 = 0x5A;
pub const REPLY_REJECTED: u8 = 0x5B;

/// A parsed SOCKS4/4a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub cmd: u8,
    pub target: SocksTarget,
    pub user_id: String,
    /// `true` when the domain-name (SOCKS4a) form was used.
    pub socks4a: bool,
}

/// Malformed SOCKS4 handshakes.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("unexpected SOCKS version 0x{0:02x}")]
    Version(u8),
    #[error("{0} exceeds {MAX_CSTRING_LEN} bytes")]
    TooLong(&'static str),
    #[error("SOCKS4a domain name or port is not valid")]
    BadDomain,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Read a null-terminated string byte by byte so no post-handshake payload is consumed.
async fn read_cstring<R: AsyncRead + Unpin>(
    r: &mut R,
    what: &'static str,
) -> Result<Vec<u8>, RequestError> {
    let mut out = Vec::new();
    loop {
        let b = r.read_u8().await?;
        if b == 0 {
            return Ok(out);
        }
        if out.len() == MAX_CSTRING_LEN {
            return Err(RequestError::TooLong(what));
        }
        out.push(b);
    }
}

/// Read one SOCKS4/4a request (including the version byte).
///
/// A malformed SOCKS4a domain, or port 0 on a `CONNECT`, is [`RequestError::BadDomain`].
pub async fn read_request<R: AsyncRead + Unpin>(r: &mut R) -> Result<Request, RequestError> {
    let mut head = [0u8; 8];
    r.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(RequestError::Version(head[0]));
    }
    let cmd = head[1];
    let port = u16::from_be_bytes([head[2], head[3]]);
    let ip = Ipv4Addr::new(head[4], head[5], head[6], head[7]);
    let user_id = String::from_utf8_lossy(&read_cstring(r, "user ID").await?).into_owned();
    let socks4a = head[4..7] == [0, 0, 0] && head[7] != 0;
    let host = if socks4a {
        let raw = read_cstring(r, "SOCKS4a domain").await?;
        match String::from_utf8(raw) {
            Ok(d) => TargetHost::Domain(d),
            Err(_) => return Err(RequestError::BadDomain),
        }
    } else {
        TargetHost::Ip(IpAddr::V4(ip))
    };
    let target = SocksTarget { host, port };
    let valid = if cmd == CMD_CONNECT {
        validate_target(&target.dial_host(), port)
    } else {
        validate_target_host(&target.dial_host())
    };
    if valid.is_err() {
        return Err(RequestError::BadDomain);
    }
    Ok(Request {
        cmd,
        target,
        user_id,
        socks4a,
    })
}

/// Encode a SOCKS4 reply.
pub fn reply(code: u8, bound: Option<SocketAddr>) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[1] = code;
    if let Some(SocketAddr::V4(a)) = bound {
        out[2..4].copy_from_slice(&a.port().to_be_bytes());
        out[4..8].copy_from_slice(&a.ip().octets());
    }
    out
}

fn cmd_label(cmd: u8) -> String {
    match cmd {
        CMD_CONNECT => "CONNECT".into(),
        CMD_BIND => "BIND".into(),
        other => format!("0x{other:02x}"),
    }
}

pub(super) async fn serve(proxy: &SocksProxy, mut conn: Connection) {
    let peer = conn.peer;
    let logger = &proxy.logger;
    let shutdown = conn.shutdown.clone();
    let handshake = read_request(&mut conn.stream);
    let req = match proxy
        .bounded(&shutdown, peer, "SOCKS4 handshake", handshake)
        .await
    {
        None => return,
        Some(Ok(r)) => r,
        Some(Err(e)) => {
            logger.debug(format!("invalid SOCKS4 request from {peer}: {e}"));
            let _ = conn.stream.write_all(&reply(REPLY_REJECTED, None)).await;
            return;
        }
    };

    let mut session = Session::new(peer, if req.socks4a { "socks4a" } else { "socks4" });
    session.cmd = cmd_label(req.cmd);
    session.target = req.target.to_string();
    logger.debug(format!(
        "{} {} {} from {peer} (user id {:?})",
        session.proto, session.cmd, req.target, req.user_id
    ));

    if proxy.auth.is_some() {
        logger.info(format!(
            "{} from {peer} refused: this proxy requires a password, which SOCKS4 cannot send",
            session.proto
        ));
        let _ = conn.stream.write_all(&reply(REPLY_REJECTED, None)).await;
        session.finish(&proxy.access, "auth_required", 0, 0).await;
        return;
    }

    if req.cmd != CMD_CONNECT {
        let _ = conn.stream.write_all(&reply(REPLY_REJECTED, None)).await;
        session
            .finish(&proxy.access, Failure::CommandNotSupported.label(), 0, 0)
            .await;
        return;
    }

    let upstream = match proxy
        .route_and_dial(&mut session, &req.target, &shutdown)
        .await
    {
        None => return,
        Some(Ok(u)) => u,
        Some(Err(failure)) => {
            let _ = conn.stream.write_all(&reply(REPLY_REJECTED, None)).await;
            session.finish(&proxy.access, failure.label(), 0, 0).await;
            return;
        }
    };
    if let Err(e) = conn
        .stream
        .write_all(&reply(REPLY_GRANTED, bound_addr(&upstream)))
        .await
    {
        logger.debug(format!("SOCKS4 reply to {peer} failed: {e}"));
        session.finish(&proxy.access, "ok", 0, 0).await;
        return;
    }
    let (status, bin, bout) = proxy.relay(&mut conn, upstream, &req.target).await;
    session.finish(&proxy.access, &status, bin, bout).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{BAD_TARGET_HOSTS, NON_CANONICAL_IPV4};

    fn v4_request(cmd: u8, port: u16, ip: [u8; 4], user: &[u8], domain: Option<&[u8]>) -> Vec<u8> {
        let mut req = vec![VERSION, cmd];
        req.extend_from_slice(&port.to_be_bytes());
        req.extend_from_slice(&ip);
        req.extend_from_slice(user);
        req.push(0);
        if let Some(d) = domain {
            req.extend_from_slice(d);
            req.push(0);
        }
        req
    }

    #[tokio::test]
    async fn parses_socks4_and_socks4a_requests() {
        let raw = v4_request(1, 80, [0, 0, 0, 7], b"alice", Some(b"example.com"));
        let req = read_request(&mut raw.as_slice()).await.unwrap();
        assert!(req.socks4a);
        assert_eq!(req.user_id, "alice");
        assert_eq!(req.target.to_string(), "example.com:80");
        let raw = v4_request(1, 8080, [10, 0, 0, 1], b"", None);
        let req = read_request(&mut raw.as_slice()).await.unwrap();
        assert!(!req.socks4a);
        assert_eq!(req.target.to_string(), "10.0.0.1:8080");
        let long = vec![b'a'; 300];
        let raw = v4_request(1, 80, [1, 2, 3, 4], &long, None);
        assert!(matches!(
            read_request(&mut raw.as_slice()).await,
            Err(RequestError::TooLong(_))
        ));
    }

    #[tokio::test]
    async fn rejects_malformed_domains_and_port_zero() {
        // A NUL ends the SOCKS4a field, so it can never be part of the domain.
        let bad = BAD_TARGET_HOSTS
            .iter()
            .chain(NON_CANONICAL_IPV4)
            .filter(|h| !h.contains('\0'));
        let bad = bad.map(|h| (h.as_bytes(), 80));
        for (domain, port) in bad.chain([(&b"\xff"[..], 80), (b"example.com", 0), (b"::1", 0)]) {
            let raw = v4_request(CMD_CONNECT, port, [0, 0, 0, 1], b"", Some(domain));
            let res = read_request(&mut raw.as_slice()).await;
            assert!(
                matches!(res, Err(RequestError::BadDomain)),
                "{:?}:{port}: {res:?}",
                String::from_utf8_lossy(domain)
            );
        }
        let raw = v4_request(CMD_CONNECT, 0, [10, 0, 0, 1], b"", None);
        assert!(matches!(
            read_request(&mut raw.as_slice()).await,
            Err(RequestError::BadDomain)
        ));
    }

    #[tokio::test]
    async fn nul_ends_the_domain_and_the_rest_is_not_read_into_it() {
        let raw = v4_request(CMD_CONNECT, 80, [0, 0, 0, 1], b"", Some(b"a\0b"));
        let mut rest = raw.as_slice();
        let req = read_request(&mut rest).await.unwrap();
        assert_eq!(req.target.host, TargetHost::Domain("a".into()));
        assert_eq!(rest, b"b\0");
    }

    #[tokio::test]
    async fn accepts_valid_domains() {
        for domain in [
            "my_host-1.internal",
            "example.com.",
            "b\u{fc}cher.example",
            "10.0.0.1",
            "::1",
        ] {
            let raw = v4_request(CMD_CONNECT, 443, [0, 0, 0, 1], b"", Some(domain.as_bytes()));
            let req = read_request(&mut raw.as_slice()).await.unwrap();
            assert_eq!(req.target.host, TargetHost::Domain(domain.into()));
        }
    }

    #[test]
    fn reply_encoding() {
        assert_eq!(reply(REPLY_REJECTED, None), [0, 0x5B, 0, 0, 0, 0, 0, 0]);
        let r = reply(REPLY_GRANTED, Some("1.2.3.4:258".parse().unwrap()));
        assert_eq!(r, [0, 0x5A, 1, 2, 1, 2, 3, 4]);
    }
}
