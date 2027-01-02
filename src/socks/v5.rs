//! SOCKS5 (RFC 1928) `CONNECT`, with optional username/password authentication (RFC 1929).
//!
//! 1. Greeting `VER=0x05 | NMETHODS | METHODS…`: method `0x00` (No Authentication) is
//!    selected; if the client does not offer it the reply is `0x05 0xFF` and the
//!    connection is closed. When inbound authentication is configured, `0x02`
//!    (Username/Password) is the only accepted method instead, and the client then sends
//!    `VER=0x01 | ULEN | UNAME | PLEN | PASSWD`; the answer is `0x01 0x00`, or `0x01 0x01` and
//!    the connection is closed.
//! 2. Request `VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT` with `ATYP` IPv4 (`0x01`),
//!    Domain (`0x03`), or IPv6 (`0x04`). Only `CONNECT` (`0x01`) is supported; `BIND` and
//!    `UDP ASSOCIATE` get `0x07`, unknown address types `0x08`.
//! 3. Reply `VER | REP | RSV | ATYP | BND.ADDR | BND.PORT`; upstream dial failures map to
//!    `0x01` general, `0x03` network unreachable, `0x04` host unreachable, or `0x05`
//!    connection refused; a `block` route or filter denial maps to `0x02` (connection not
//!    allowed by ruleset).
//!
//! The target is routed through the Auto Switch router and dialed via the decision's
//! failover chain; domain targets reach proxy upstreams unresolved.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use zeroize::Zeroizing;

use super::{bound_addr, Failure, Session, SocksProxy, SocksTarget, TargetHost};
use crate::logging::log_debug;
use crate::server::Connection;
use crate::upstream::{validate_target, validate_target_host};

pub const VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const METHOD_USER_PASS: u8 = 0x02;
pub const METHOD_NONE_ACCEPTABLE: u8 = 0xFF;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_BIND: u8 = 0x02;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;
pub const REPLY_SUCCEEDED: u8 = 0x00;
/// Version of the RFC 1929 username/password exchange.
pub const USER_PASS_VERSION: u8 = 0x01;
pub const USER_PASS_SUCCESS: u8 = 0x00;
pub const USER_PASS_FAILURE: u8 = 0x01;

/// Malformed SOCKS5 handshakes.
#[derive(Debug, thiserror::Error)]
pub enum RequestError {
    #[error("unexpected SOCKS version 0x{0:02x}")]
    Version(u8),
    #[error("address type 0x{0:02x} not supported")]
    AddressType(u8),
    #[error("domain name or port is not valid")]
    BadDomain,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// A parsed SOCKS5 request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub cmd: u8,
    pub target: SocksTarget,
}

#[cfg(test)]
/// Read the method-selection greeting; returns `true` if No-Auth was offered.
pub async fn read_greeting<R: AsyncRead + Unpin>(r: &mut R) -> Result<bool, RequestError> {
    Ok(read_methods(r).await?.contains(&METHOD_NO_AUTH))
}

/// Read the method-selection greeting; returns the offered methods.
async fn read_methods<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<u8>, RequestError> {
    let mut head = [0u8; 2];
    r.read_exact(&mut head).await?;
    if head[0] != VERSION {
        return Err(RequestError::Version(head[0]));
    }
    let mut methods = vec![0u8; usize::from(head[1])];
    r.read_exact(&mut methods).await?;
    Ok(methods)
}

/// A username or password as the client sent it, wiped when dropped.
type SecretBytes = Zeroizing<Vec<u8>>;

/// Read an RFC 1929 request; returns the username and the password.
async fn read_user_pass<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(SecretBytes, SecretBytes), RequestError> {
    let version = r.read_u8().await?;
    if version != USER_PASS_VERSION {
        return Err(RequestError::Version(version));
    }
    let mut fields = [SecretBytes::default(), SecretBytes::default()];
    for field in &mut fields {
        // Allocated once: a buffer that grows leaves unwiped copies behind.
        *field = Zeroizing::new(vec![0u8; usize::from(r.read_u8().await?)]);
        r.read_exact(field).await?;
    }
    let [username, password] = fields;
    Ok((username, password))
}

/// Read a request. On [`RequestError::AddressType`] the command byte is returned alongside.
///
/// A malformed domain, or port 0 on a `CONNECT`, is [`RequestError::BadDomain`]. Port 0 is
/// left alone for the other commands (it is normal in `UDP ASSOCIATE`), so they still get
/// their "command not supported" reply.
pub async fn read_request<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<Request, (Option<u8>, RequestError)> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)
        .await
        .map_err(|e| (None, e.into()))?;
    if head[0] != VERSION {
        return Err((None, RequestError::Version(head[0])));
    }
    let cmd = head[1];
    let wrap = |e: io::Error| (Some(cmd), RequestError::from(e));
    let host = match head[3] {
        ATYP_IPV4 => {
            let mut a = [0u8; 4];
            r.read_exact(&mut a).await.map_err(wrap)?;
            TargetHost::Ip(IpAddr::V4(Ipv4Addr::from(a)))
        }
        ATYP_IPV6 => {
            let mut a = [0u8; 16];
            r.read_exact(&mut a).await.map_err(wrap)?;
            TargetHost::Ip(IpAddr::V6(Ipv6Addr::from(a)))
        }
        ATYP_DOMAIN => {
            let len = r.read_u8().await.map_err(wrap)?;
            let mut d = vec![0u8; usize::from(len)];
            r.read_exact(&mut d).await.map_err(wrap)?;
            match String::from_utf8(d) {
                Ok(d) => TargetHost::Domain(d),
                Err(_) => return Err((Some(cmd), RequestError::BadDomain)),
            }
        }
        other => return Err((Some(cmd), RequestError::AddressType(other))),
    };
    let port = r.read_u16().await.map_err(wrap)?;
    let target = SocksTarget { host, port };
    let valid = if cmd == CMD_CONNECT {
        validate_target(&target.dial_host(), port)
    } else {
        validate_target_host(&target.dial_host())
    };
    if valid.is_err() {
        return Err((Some(cmd), RequestError::BadDomain));
    }
    Ok(Request { cmd, target })
}

/// Encode a reply with the given `REP` code and bound address (`0.0.0.0:0` if `None`).
pub fn reply(rep: u8, bound: Option<SocketAddr>) -> Vec<u8> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
    let mut out = vec![VERSION, rep, 0x00];
    match bound.ip() {
        IpAddr::V4(ip) => {
            out.push(ATYP_IPV4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(ATYP_IPV6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&bound.port().to_be_bytes());
    out
}

fn cmd_label(cmd: u8) -> String {
    match cmd {
        CMD_CONNECT => "CONNECT".into(),
        CMD_BIND => "BIND".into(),
        CMD_UDP_ASSOCIATE => "UDP_ASSOCIATE".into(),
        other => format!("0x{other:02x}"),
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, bytes: &[u8]) {
    let _ = w.write_all(bytes).await;
}

pub(super) async fn serve(proxy: &SocksProxy, mut conn: Connection) {
    let peer = conn.peer;
    let logger = &proxy.logger;
    let shutdown = conn.shutdown.clone();
    let mut session = Session::new(peer, "socks5");

    // Method negotiation + request, bounded together by the handshake timeout.
    let handshake = async {
        let stream = &mut conn.stream;
        let method = match proxy.auth {
            Some(_) => METHOD_USER_PASS,
            None => METHOD_NO_AUTH,
        };
        match read_methods(stream).await {
            Ok(offered) if offered.contains(&method) => {}
            Ok(_) => {
                send(stream, &[VERSION, METHOD_NONE_ACCEPTABLE]).await;
                return Err(Some("no_acceptable_auth"));
            }
            Err(e) => {
                logger.debug(format!("invalid SOCKS5 greeting from {peer}: {e}"));
                return Err(None);
            }
        }
        if stream.write_all(&[VERSION, method]).await.is_err() {
            return Err(None);
        }
        if let Some(auth) = &proxy.auth {
            let accepted = match read_user_pass(stream).await {
                Ok((username, password)) => auth.verify(&username, &password),
                Err(RequestError::Io(e)) => {
                    log_debug!(logger, "SOCKS5 authentication from {peer} failed: {e}");
                    return Err(None);
                }
                Err(_) => false,
            };
            if !accepted {
                logger.info(format!("SOCKS5 from {peer} refused: wrong credentials"));
                send(stream, &[USER_PASS_VERSION, USER_PASS_FAILURE]).await;
                return Err(Some("auth_failed"));
            }
            let accept = [USER_PASS_VERSION, USER_PASS_SUCCESS];
            if stream.write_all(&accept).await.is_err() {
                return Err(None);
            }
        }
        match read_request(stream).await {
            Ok(req) => Ok(req),
            Err((cmd, e)) => {
                logger.debug(format!("invalid SOCKS5 request from {peer}: {e}"));
                let failure = match e {
                    RequestError::AddressType(_) => Failure::AddressTypeNotSupported,
                    RequestError::BadDomain => Failure::General,
                    _ => return Err(None),
                };
                send(stream, &reply(failure.socks5_reply(), None)).await;
                session.cmd = cmd.map_or_else(|| "-".into(), cmd_label);
                Err(Some(failure.label()))
            }
        }
    };
    let req = match proxy
        .bounded(&shutdown, peer, "SOCKS5 handshake", handshake)
        .await
    {
        None | Some(Err(None)) => return,
        Some(Err(Some(status))) => {
            session.finish(&proxy.access, status, 0, 0).await;
            return;
        }
        Some(Ok(req)) => req,
    };

    session.cmd = cmd_label(req.cmd);
    session.target = req.target.to_string();
    logger.debug(format!("socks5 {} {} from {peer}", session.cmd, req.target));

    if req.cmd != CMD_CONNECT {
        let failure = Failure::CommandNotSupported;
        send(&mut conn.stream, &reply(failure.socks5_reply(), None)).await;
        session.finish(&proxy.access, failure.label(), 0, 0).await;
        return;
    }

    let upstream = match proxy
        .route_and_dial(&mut session, &req.target, &shutdown)
        .await
    {
        None => return,
        Some(Ok(u)) => u,
        Some(Err(failure)) => {
            send(&mut conn.stream, &reply(failure.socks5_reply(), None)).await;
            session.finish(&proxy.access, failure.label(), 0, 0).await;
            return;
        }
    };
    if let Err(e) = conn
        .stream
        .write_all(&reply(REPLY_SUCCEEDED, bound_addr(&upstream)))
        .await
    {
        logger.debug(format!("SOCKS5 reply to {peer} failed: {e}"));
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

    #[tokio::test]
    async fn parses_requests_for_every_address_type() {
        let raw = [5, 1, 0, ATYP_IPV4, 127, 0, 0, 1, 0, 80];
        let req = read_request(&mut raw.as_slice()).await.unwrap();
        assert_eq!(req.target.to_string(), "127.0.0.1:80");
        let mut raw = vec![5, 1, 0, ATYP_IPV6];
        raw.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        raw.extend_from_slice(&443u16.to_be_bytes());
        let req = read_request(&mut raw.as_slice()).await.unwrap();
        assert_eq!(req.target.to_string(), "[::1]:443");
        let mut raw = vec![5, 1, 0, ATYP_DOMAIN, 19];
        raw.extend_from_slice(b"nonexistent.invalid");
        raw.extend_from_slice(&80u16.to_be_bytes());
        let req = read_request(&mut raw.as_slice()).await.unwrap();
        assert_eq!(
            req.target.host,
            TargetHost::Domain("nonexistent.invalid".into())
        );
        let raw = [5, 1, 0, 0x09];
        assert!(matches!(
            read_request(&mut raw.as_slice()).await,
            Err((Some(1), RequestError::AddressType(9)))
        ));
    }

    fn domain_request(cmd: u8, domain: &[u8], port: u16) -> Vec<u8> {
        let mut raw = vec![5, cmd, 0, ATYP_DOMAIN, u8::try_from(domain.len()).unwrap()];
        raw.extend_from_slice(domain);
        raw.extend_from_slice(&port.to_be_bytes());
        raw
    }

    #[tokio::test]
    async fn rejects_malformed_domains_and_port_zero() {
        let bad = BAD_TARGET_HOSTS
            .iter()
            .chain(NON_CANONICAL_IPV4)
            .map(|h| (h.as_bytes(), 80));
        for (domain, port) in bad.chain([(&b"\xff"[..], 80), (b"example.com", 0), (b"::1", 0)]) {
            let raw = domain_request(CMD_CONNECT, domain, port);
            let res = read_request(&mut raw.as_slice()).await;
            assert!(
                matches!(res, Err((Some(CMD_CONNECT), RequestError::BadDomain))),
                "{:?}:{port}: {res:?}",
                String::from_utf8_lossy(domain)
            );
        }
        let v4 = [5, 1, 0, ATYP_IPV4, 127, 0, 0, 1, 0, 0];
        let mut v6 = vec![5, 1, 0, ATYP_IPV6];
        v6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6.extend_from_slice(&[0, 0]);
        for raw in [&v4[..], &v6[..]] {
            assert!(matches!(
                read_request(&mut &raw[..]).await,
                Err((Some(CMD_CONNECT), RequestError::BadDomain))
            ));
        }
    }

    #[tokio::test]
    async fn accepts_valid_domains_and_unsupported_commands_with_port_zero() {
        for domain in [
            "my_host-1.internal",
            "example.com.",
            "b\u{fc}cher.example",
            "10.0.0.1",
            "::1",
        ] {
            let raw = domain_request(CMD_CONNECT, domain.as_bytes(), 443);
            let req = read_request(&mut raw.as_slice()).await.unwrap();
            assert_eq!(req.target.host, TargetHost::Domain(domain.into()));
        }
        // Clients send 0.0.0.0:0 here; `serve` must still answer 0x07.
        let raw = [5, CMD_UDP_ASSOCIATE, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0];
        let req = read_request(&mut raw.as_slice()).await.unwrap();
        assert_eq!(req.cmd, CMD_UDP_ASSOCIATE);
    }

    #[tokio::test]
    async fn greeting_requires_no_auth() {
        assert!(read_greeting(&mut [5u8, 2, 2, 0].as_slice()).await.unwrap());
        assert!(!read_greeting(&mut [5u8, 1, 2].as_slice()).await.unwrap());
    }

    #[test]
    fn reply_encoding() {
        assert_eq!(reply(0x02, None), [5, 0x02, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]);
    }
}
