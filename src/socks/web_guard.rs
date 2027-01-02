//! `--socks-block-web`: block HTTP/HTTPS traffic over SOCKS
//! (for example to keep web traffic on the HTTP/HTTPS listener, with or without MITM enabled).
//!
//! Installed as the SOCKS [`RelayGuard`] whenever SOCKS web blocking is enabled. The
//! SOCKS relay forwards upstream → client bytes immediately (server-speaks-first protocols
//! such as SSH, SMTP, or Postgres are never delayed) and hands the **first**
//! client → upstream chunk to [`WebGuard::inspect`]. It is blocked when it is:
//!
//! * **plaintext HTTP** — starts with `GET `, `POST `, `HEAD `, `PUT `, `DELETE `,
//!   `OPTIONS `, `PATCH `, `CONNECT `, `TRACE `, or `PRI ` (the HTTP/2 preface, `h2c`); or
//! * **HTTPS** — a TLS handshake record (`0x16 0x03 …`) carrying a `ClientHello` (`0x01`)
//!   that either advertises an HTTP ALPN protocol (`http/1.1` or `h2`), or targets port
//!   `443` without advertising any non-HTTP ALPN protocol (no ALPN, or a `ClientHello` too
//!   fragmented to read the extensions from).
//!
//! A first chunk that is only the beginning of such a request line or TLS record (a client
//! sending a few bytes at a time) is held back until enough has arrived to tell
//! ([`RelayGuard::needs_more`], at most 200 ms).
//!
//! Blocked sessions are closed without forwarding the chunk and logged with
//! `status=blocked_web_in_mitm`. Everything else is forwarded unchanged.

use super::{GuardVerdict, RelayGuard, SocksTarget};

/// SOCKS log status for blocked sessions.
pub const BLOCKED_STATUS: &str = "blocked_web_in_mitm";

/// Plaintext HTTP request-line prefixes.
pub const HTTP_METHOD_PREFIXES: [&[u8]; 10] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PRI ",
];

/// ALPN protocol IDs treated as web traffic.
pub const HTTP_ALPN: [&[u8]; 2] = [b"http/1.1", b"h2"];

const HTTPS_PORT: u16 = 443;
const ALPN_EXTENSION: u16 = 0x0010;

/// The SOCKS web-traffic guard.
#[derive(Debug, Clone, Copy, Default)]
#[allow(clippy::exhaustive_structs, reason = "there is nothing to configure")]
pub struct WebGuard;

impl RelayGuard for WebGuard {
    fn inspect(&self, target: &SocksTarget, first_chunk: &[u8]) -> GuardVerdict {
        if is_web_traffic(target.port, first_chunk) {
            GuardVerdict::Block {
                status: BLOCKED_STATUS.to_string(),
            }
        } else {
            GuardVerdict::Allow
        }
    }

    fn needs_more(&self, _target: &SocksTarget, chunk: &[u8]) -> bool {
        is_partial_http_method(chunk) || is_partial_client_hello_record(chunk)
    }
}

/// Whether the first client chunk of a session to `port` is HTTP or HTTPS.
pub fn is_web_traffic(port: u16, chunk: &[u8]) -> bool {
    if is_plain_http(chunk) {
        return true;
    }
    match parse_client_hello(chunk) {
        TlsHello::NotClientHello => false,
        TlsHello::ClientHello { alpn: Some(protos) } => {
            protos.iter().any(|p| HTTP_ALPN.contains(&p.as_slice()))
                || (port == HTTPS_PORT && protos.is_empty())
        }
        TlsHello::ClientHello { alpn: None } | TlsHello::Truncated => port == HTTPS_PORT,
    }
}

/// Starts with one of [`HTTP_METHOD_PREFIXES`].
pub fn is_plain_http(chunk: &[u8]) -> bool {
    HTTP_METHOD_PREFIXES.iter().any(|m| chunk.starts_with(m))
}

/// A proper prefix of one of [`HTTP_METHOD_PREFIXES`].
fn is_partial_http_method(chunk: &[u8]) -> bool {
    HTTP_METHOD_PREFIXES
        .iter()
        .any(|m| chunk.len() < m.len() && m.starts_with(chunk))
}

/// Every byte present fits a TLS handshake record (type `0x16`, legacy version `0x03 0x0?`,
/// 2-byte length) that starts with a `ClientHello` (`0x01`).
fn starts_client_hello(chunk: &[u8]) -> bool {
    chunk.first() == Some(&0x16)
        && chunk.get(1).is_none_or(|b| *b == 0x03)
        && chunk.get(5).is_none_or(|b| *b == 0x01)
}

/// A `ClientHello` record that has not arrived completely.
fn is_partial_client_hello_record(chunk: &[u8]) -> bool {
    starts_client_hello(chunk)
        && match chunk {
            [_, _, _, hi, lo, body @ ..] => {
                body.len() < usize::from(u16::from_be_bytes([*hi, *lo]))
            }
            _ => true,
        }
}

/// Result of looking for a TLS `ClientHello` at the start of a chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsHello {
    /// Not a TLS handshake record carrying a `ClientHello`.
    NotClientHello,
    /// A `ClientHello`; `alpn` is `None` when it has no ALPN extension.
    ClientHello { alpn: Option<Vec<Vec<u8>>> },
    /// A `ClientHello` whose extensions are cut off or malformed, or a chunk of 1 to 5 bytes
    /// that can still become one.
    Truncated,
}

/// Parse the leading TLS record of `chunk` far enough to read the ALPN extension.
pub fn parse_client_hello(chunk: &[u8]) -> TlsHello {
    if !starts_client_hello(chunk) {
        return TlsHello::NotClientHello;
    }
    match chunk.get(5..).and_then(read_hello) {
        Some(alpn) => TlsHello::ClientHello { alpn },
        None => TlsHello::Truncated,
    }
}

/// Minimal big-endian byte reader; every accessor returns `None` past the end.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(head)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// Parse a handshake message starting at its type byte. Returns the ALPN list
/// (`Some(None)` = no ALPN extension) or `None` when truncated / malformed.
fn read_hello(handshake: &[u8]) -> Option<Option<Vec<Vec<u8>>>> {
    let mut r = Reader(handshake);
    r.u8()?; // msg_type = client_hello
    let len = r.u24()?;
    let mut body = Reader(r.take(len).unwrap_or(r.0));
    body.take(2 + 32)?; // legacy_version + random
    body.vec8()?; // legacy_session_id
    body.vec16()?; // cipher_suites
    body.vec8()?; // legacy_compression_methods
    if body.0.is_empty() {
        return Some(None); // no extensions at all
    }
    let mut exts = Reader(body.vec16()?);
    while !exts.0.is_empty() {
        let ty = exts.u16()?;
        let data = exts.vec16()?;
        if ty == ALPN_EXTENSION {
            let mut list = Reader(Reader(data).vec16()?);
            let mut protos = Vec::new();
            while !list.0.is_empty() {
                protos.push(list.vec8()?.to_vec());
            }
            return Some(Some(protos));
        }
    }
    Some(None)
}

#[cfg(test)]
pub(crate) mod test_support {
    /// Build a TLS 1.2-style record containing a `ClientHello` with optional SNI and ALPN.
    pub fn client_hello(sni: Option<&str>, alpn: Option<&[&[u8]]>) -> Vec<u8> {
        let mut exts = Vec::new();
        if let Some(name) = sni {
            let mut entry = vec![0u8];
            entry.extend_from_slice(&(name.len() as u16).to_be_bytes());
            entry.extend_from_slice(name.as_bytes());
            let mut list = (entry.len() as u16).to_be_bytes().to_vec();
            list.extend_from_slice(&entry);
            exts.extend_from_slice(&0u16.to_be_bytes());
            exts.extend_from_slice(&(list.len() as u16).to_be_bytes());
            exts.extend_from_slice(&list);
        }
        if let Some(protos) = alpn {
            let mut list = Vec::new();
            for p in protos {
                list.push(p.len() as u8);
                list.extend_from_slice(p);
            }
            let mut data = (list.len() as u16).to_be_bytes().to_vec();
            data.extend_from_slice(&list);
            exts.extend_from_slice(&0x0010u16.to_be_bytes());
            exts.extend_from_slice(&(data.len() as u16).to_be_bytes());
            exts.extend_from_slice(&data);
        }
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[7u8; 32]);
        body.push(0); // session id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::client_hello;
    use super::*;
    use crate::socks::{guarded_first_chunk, TargetHost, GUARD_MORE_TIMEOUT};

    use std::net::{IpAddr, Ipv4Addr};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn target(port: u16) -> SocksTarget {
        SocksTarget {
            host: TargetHost::Ip(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            port,
        }
    }

    fn blocked(port: u16, chunk: &[u8]) -> bool {
        WebGuard.inspect(&target(port), chunk)
            == GuardVerdict::Block {
                status: BLOCKED_STATUS.into(),
            }
    }

    #[test]
    fn blocks_plaintext_http_methods() {
        for m in HTTP_METHOD_PREFIXES {
            let mut req = m.to_vec();
            req.extend_from_slice(b"/ HTTP/1.1\r\nHost: x\r\n\r\n");
            assert!(blocked(8080, &req), "{}", String::from_utf8_lossy(m));
        }
        assert!(!blocked(8080, b"GETX / HTTP/1.1\r\n"));
        assert!(!blocked(8080, b"get / HTTP/1.1\r\n"));
    }

    #[test]
    fn parses_client_hello_alpn() {
        let hello = client_hello(Some("example.com"), Some(&[b"h2", b"http/1.1"]));
        assert_eq!(
            parse_client_hello(&hello),
            TlsHello::ClientHello {
                alpn: Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
            }
        );
        assert_eq!(
            parse_client_hello(&client_hello(Some("example.com"), None)),
            TlsHello::ClientHello { alpn: None }
        );
        assert_eq!(
            parse_client_hello(&hello[..hello.len() - 4]),
            TlsHello::Truncated
        );
        assert_eq!(
            parse_client_hello(b"SSH-2.0-x\r\n"),
            TlsHello::NotClientHello
        );
        // TLS record that is not a ClientHello (e.g. ServerHello type 0x02).
        let mut server_hello = hello.clone();
        server_hello[5] = 0x02;
        assert_eq!(parse_client_hello(&server_hello), TlsHello::NotClientHello);
    }

    #[test]
    fn blocks_tls_with_http_alpn_on_any_port() {
        for alpn in [
            &[b"h2" as &[u8]][..],
            &[b"http/1.1"],
            &[b"acme-tls/1", b"h2"],
        ] {
            assert!(blocked(8443, &client_hello(Some("a.example"), Some(alpn))));
            assert!(blocked(443, &client_hello(Some("a.example"), Some(alpn))));
        }
    }

    #[test]
    fn port_443_tls_blocked_unless_non_http_alpn() {
        assert!(blocked(443, &client_hello(Some("a.example"), None)));
        assert!(blocked(443, &client_hello(None, Some(&[]))));
        let hello = client_hello(Some("a.example"), Some(&[b"h2"]));
        assert!(blocked(443, &hello[..20]), "fragmented ClientHello on 443");
        // Non-HTTP ALPN on 443 is allowed (e.g. DNS-over-TLS style / custom protocols).
        assert!(!blocked(
            443,
            &client_hello(Some("a.example"), Some(&[b"imap"]))
        ));
        // Without HTTP ALPN, TLS to other ports is allowed.
        assert!(!blocked(993, &client_hello(Some("a.example"), None)));
        assert!(!blocked(
            993,
            &client_hello(Some("a.example"), Some(&[b"imap"]))
        ));
        assert!(!blocked(993, &hello[..20]));
    }

    #[test]
    fn allows_non_web_payloads() {
        assert!(!blocked(22, b"SSH-2.0-OpenSSH_9.6\r\n"));
        assert!(!blocked(443, b"\x00\x01\x02binary"));
        assert!(!blocked(5432, &[0, 0, 0, 8, 4, 210, 22, 47]));
        assert!(!blocked(443, b""));
    }

    #[tokio::test]
    async fn guarded_first_chunk_blocks_web_and_forwards_other_bytes() {
        // Blocked: the HTTP request never reaches the upstream side.
        let (mut client, mut client_peer) = tokio::io::duplex(1024);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(1024);
        client_peer
            .write_all(b"GET / HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let v = guarded_first_chunk(&mut client, &mut upstream, &WebGuard, &target(80))
            .await
            .unwrap();
        assert_eq!(
            v,
            GuardVerdict::Block {
                status: BLOCKED_STATUS.into()
            }
        );
        drop(upstream);
        let mut seen = Vec::new();
        upstream_peer.read_to_end(&mut seen).await.unwrap();
        assert!(seen.is_empty());

        // Allowed: a server banner flows to the client first, then the chunk is forwarded.
        let (mut client, mut client_peer) = tokio::io::duplex(1024);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(1024);
        upstream_peer
            .write_all(b"SSH-2.0-server\r\n")
            .await
            .unwrap();
        let mut banner = [0u8; 16];
        let ssh = target(22);
        let relay = guarded_first_chunk(&mut client, &mut upstream, &WebGuard, &ssh);
        let peer = async {
            client_peer.read_exact(&mut banner).await.unwrap();
            client_peer.write_all(b"SSH-2.0-client\r\n").await.unwrap();
        };
        let (v, ()) = tokio::join!(relay, peer);
        assert_eq!(v.unwrap(), GuardVerdict::Allow);
        assert_eq!(&banner, b"SSH-2.0-server\r\n");
        let mut fwd = [0u8; 16];
        upstream_peer.read_exact(&mut fwd).await.unwrap();
        assert_eq!(&fwd, b"SSH-2.0-client\r\n");
    }

    #[test]
    fn partial_client_hello_prefixes_are_truncated() {
        let hello = client_hello(Some("a.example"), Some(&[b"http/1.1"]));
        for n in 1..hello.len() {
            assert!(WebGuard.needs_more(&target(8443), &hello[..n]), "{n}");
        }
        for n in 1..6 {
            assert_eq!(parse_client_hello(&hello[..n]), TlsHello::Truncated, "{n}");
            assert!(blocked(443, &hello[..n]), "{n}");
            assert!(!blocked(8443, &hello[..n]), "{n}");
        }
        assert!(!WebGuard.needs_more(&target(8443), &hello));
        for other in [&b""[..], b"\x17", b"\x16\x02", b"\x16\xfe\xfd"] {
            assert_eq!(parse_client_hello(other), TlsHello::NotClientHello);
        }
    }

    #[test]
    fn waits_only_for_web_prefixes() {
        let more = |chunk: &[u8]| WebGuard.needs_more(&target(22), chunk);
        for m in HTTP_METHOD_PREFIXES {
            for n in 1..m.len() {
                assert!(more(&m[..n]), "{}", String::from_utf8_lossy(&m[..n]));
            }
            assert!(!more(m));
        }
        for other in [
            &b"S"[..],
            b"SSH-2.0-OpenSSH_9.6\r\n",
            b"EHLO x\r\n",
            b"GETX",
            b"get",
            b"\0\0\0\x08",
            b"\x17\x03\x03",
            b"\x16\x02",
            b"\x16\x03\x01\x00\x20\x02",
        ] {
            assert!(!more(other), "{other:?}");
        }
    }

    /// Run the guard over `pieces`, sent one by one. Returns the verdict
    /// and the bytes that reached the upstream.
    async fn run_pieces(port: u16, pieces: &[&[u8]]) -> (GuardVerdict, Vec<u8>) {
        // The pause after each piece lets the guard read it on its own.
        let size = pieces.iter().map(|p| p.len()).max().unwrap();
        let (mut client, mut client_peer) = tokio::io::duplex(size);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64 * 1024);
        let target = target(port);
        let relay = async {
            let v = guarded_first_chunk(&mut client, &mut upstream, &WebGuard, &target).await;
            // Unblocks a peer that is still writing, and ends the upstream side.
            drop((client, upstream));
            v.unwrap()
        };
        let peer = async {
            for piece in pieces {
                if client_peer.write_all(piece).await.is_err() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
            client_peer
        };
        let (verdict, _peer) = tokio::join!(relay, peer);
        let mut seen = Vec::new();
        upstream_peer.read_to_end(&mut seen).await.unwrap();
        (verdict, seen)
    }

    fn block_verdict() -> GuardVerdict {
        GuardVerdict::Block {
            status: BLOCKED_STATUS.into(),
        }
    }

    #[tokio::test]
    async fn fragmented_http_is_blocked() {
        for req in [
            &b"GET / HTTP/1.1\r\n\r\n"[..],
            b"OPTIONS * HTTP/1.1\r\n\r\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ] {
            let bytes: Vec<&[u8]> = req.chunks(1).collect();
            for pieces in [&bytes[..], &[req]] {
                let (verdict, seen) = run_pieces(8080, pieces).await;
                assert_eq!(verdict, block_verdict());
                assert!(seen.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn fragmented_client_hello_is_blocked_on_any_port() {
        let hello = client_hello(Some("a.example"), Some(&[b"http/1.1"]));
        for port in [443, 8443] {
            for n in 1..=5 {
                let (verdict, seen) = run_pieces(port, &[&hello[..n], &hello[n..]]).await;
                assert_eq!(verdict, block_verdict(), "{port} {n}");
                assert!(seen.is_empty());
            }
            let (head, tail) = hello.split_at(5);
            let mut pieces: Vec<&[u8]> = head.chunks(1).collect();
            pieces.extend(tail.chunks(40));
            assert_eq!(run_pieces(port, &pieces).await.0, block_verdict());
        }
    }

    #[tokio::test]
    async fn fragmented_non_web_hello_is_forwarded_whole() {
        let hello = client_hello(Some("a.example"), Some(&[b"imap"]));
        let (verdict, seen) = run_pieces(443, &[&hello[..3], &hello[3..]]).await;
        assert_eq!(verdict, GuardVerdict::Allow);
        assert_eq!(seen, hello);
    }

    #[tokio::test]
    async fn stalled_prefix_is_judged_after_the_deadline() {
        for (port, sent, verdict) in [
            (23, &b"GE"[..], GuardVerdict::Allow),
            (8443, b"\x16\x03", GuardVerdict::Allow),
            (443, b"\x16\x03", block_verdict()),
        ] {
            let (mut client, mut client_peer) = tokio::io::duplex(64);
            let (mut upstream, mut upstream_peer) = tokio::io::duplex(64);
            let start = std::time::Instant::now();
            client_peer.write_all(sent).await.unwrap();
            // The client stays connected and silent.
            let v = guarded_first_chunk(&mut client, &mut upstream, &WebGuard, &target(port))
                .await
                .unwrap();
            assert_eq!(v, verdict, "{port}");
            assert!(start.elapsed() >= GUARD_MORE_TIMEOUT);
            drop(upstream);
            let mut seen = Vec::new();
            upstream_peer.read_to_end(&mut seen).await.unwrap();
            let forwarded = if v == GuardVerdict::Allow { sent } else { b"" };
            assert_eq!(seen, forwarded);
        }
    }

    #[tokio::test]
    async fn prefix_then_client_eof_is_forwarded() {
        let (mut client, mut client_peer) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64);
        client_peer.write_all(b"GE").await.unwrap();
        client_peer.shutdown().await.unwrap();
        let v = guarded_first_chunk(&mut client, &mut upstream, &WebGuard, &target(23))
            .await
            .unwrap();
        assert_eq!(v, GuardVerdict::Allow);
        drop(upstream);
        let mut seen = Vec::new();
        upstream_peer.read_to_end(&mut seen).await.unwrap();
        assert_eq!(seen, b"GE");
    }

    #[tokio::test]
    async fn upstream_bytes_flow_while_client_bytes_are_held_back() {
        let (mut client, mut client_peer) = tokio::io::duplex(64);
        let (mut upstream, mut upstream_peer) = tokio::io::duplex(64);
        let smtp = target(25);
        let relay = guarded_first_chunk(&mut client, &mut upstream, &WebGuard, &smtp);
        let peer = async {
            client_peer.write_all(b"P").await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            upstream_peer.write_all(b"220 ready\r\n").await.unwrap();
            // The rest is sent only after the banner arrived: a banner held back until the
            // deadline would let the lone `P` through as non-web traffic.
            let mut banner = [0u8; 11];
            client_peer.read_exact(&mut banner).await.unwrap();
            client_peer.write_all(b"OST / HTTP/1.1\r\n").await.unwrap();
            banner
        };
        let both = async { tokio::join!(relay, peer) };
        let (v, banner) = tokio::time::timeout(std::time::Duration::from_secs(5), both)
            .await
            .expect("banner never reached the client");
        assert_eq!(&banner, b"220 ready\r\n");
        assert_eq!(v.unwrap(), block_verdict());
    }

    #[tokio::test]
    async fn guards_without_needs_more_still_judge_the_first_read() {
        struct FirstRead;
        impl RelayGuard for FirstRead {
            fn inspect(&self, _target: &SocksTarget, first_chunk: &[u8]) -> GuardVerdict {
                assert_eq!(first_chunk, b"G");
                GuardVerdict::Allow
            }
        }
        let (mut client, mut client_peer) = tokio::io::duplex(1);
        let (mut upstream, _upstream_peer) = tokio::io::duplex(64);
        client_peer.write_all(b"G").await.unwrap();
        let v = guarded_first_chunk(&mut client, &mut upstream, &FirstRead, &target(80))
            .await
            .unwrap();
        assert_eq!(v, GuardVerdict::Allow);
    }
}
