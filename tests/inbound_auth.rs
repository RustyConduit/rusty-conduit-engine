//! Optional inbound authentication over real connections: HTTP forward, `CONNECT`, MITM, and
//! SOCKS, with and without the right credentials, and nothing changed when it is off.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::RootCertStore;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use rusty_conduit_engine::auth::InboundAuth;
use rusty_conduit_engine::http::client_config_with_roots;
use rusty_conduit_engine::logging::{
    AccessLogConfig, AccessLogger, AccessRecord, LogFormat, LogLevel, Logger,
};
use rusty_conduit_engine::mitm::{crypto_provider, MitmOptions, MitmState};
use rusty_conduit_engine::routing::{ProfileConfig, ProfileType, RoutingInput, RoutingState};
use rusty_conduit_engine::server::{EngineHandlers, ListenPlan, Server};
use rusty_conduit_engine::upstream::DialerOptions;

const USER: &str = "alice";
const PASS: &str = "s3cret-pw";

/// Everything the proxy logged, at every level.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Proxy {
    addr: SocketAddr,
    records: UnboundedReceiver<AccessRecord>,
    log: Log,
    shutdown: CancellationToken,
}

impl Proxy {
    async fn start(auth: bool, mitm: Option<&MitmState>, input: RoutingInput) -> Self {
        let log = Log::default();
        let logger = Logger::with_writer(LogLevel::Verbose, Box::new(log.clone()));
        let (tx, records) = tokio::sync::mpsc::unbounded_channel();
        let access = AccessLogger::start(
            AccessLogConfig::new(LogLevel::Quiet, LogFormat::Text, None, None),
            logger.clone(),
        )
        .await
        .unwrap()
        .with_channel(tx);
        let routing = RoutingState::from_input(&input, DialerOptions::default())
            .unwrap()
            .shared();
        let mut handlers = EngineHandlers::from_routing(routing, access, logger.clone())
            .with_auth(auth.then(|| InboundAuth::new(USER, PASS).unwrap()));
        assert_eq!(handlers.http_engine().auth_enabled(), auth);
        assert_eq!(handlers.socks_engine().auth_enabled(), auth);
        if let Some(m) = mitm {
            handlers = handlers.with_mitm(Arc::new(m.interceptor.clone()));
        }
        let plan = ListenPlan::Multiplexed("127.0.0.1:0".parse().unwrap());
        let server = Server::bind(plan, Arc::new(handlers), logger)
            .await
            .unwrap()
            .with_drain_timeout(Duration::from_millis(200));
        let addr = server.local_http_addr().unwrap();
        let shutdown = server.shutdown_token();
        tokio::spawn(server.run());
        Self {
            addr,
            records,
            log,
            shutdown,
        }
    }

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// `(status, target)` of the next HTTP record, or `(status, target)` of a SOCKS one.
    async fn record(&mut self) -> (String, String) {
        let record = tokio::time::timeout(Duration::from_secs(5), self.records.recv());
        match record.await.expect("an access record").unwrap() {
            AccessRecord::Http(r) => (r.status.to_string(), r.target),
            AccessRecord::Socks(r) => (r.status, r.target),
            other => panic!("unexpected record {other:?}"),
        }
    }

    /// No credential, in clear or encoded, may reach the log.
    fn assert_no_secret_logged(&self) {
        let log = String::from_utf8_lossy(&self.log.0.lock().unwrap()).into_owned();
        for secret in [
            PASS,
            &token(USER, PASS),
            "wrong-pw",
            &token(USER, "wrong-pw"),
        ] {
            assert!(!log.contains(secret), "{secret} in {log}");
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

fn token(user: &str, pass: &str) -> String {
    base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
}

fn header(user: &str, pass: &str) -> String {
    format!("Proxy-Authorization: Basic {}\r\n", token(user, pass))
}

/// An HTTP origin that answers with the request head it got, and counts connections.
async fn spawn_origin() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let head = read_head(&mut s).await;
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", head.len());
                let _ = s.write_all((reply + &head).as_bytes()).await;
            });
        }
    });
    (addr, hits)
}

async fn spawn_echo() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    addr
}

async fn read_head<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read_u8().await {
            Ok(b) => buf.push(b),
            Err(_) => break,
        }
    }
    String::from_utf8(buf).unwrap()
}

/// Send one request and read a whole `Content-Length` response.
async fn exchange<S>(s: &mut S, request: &str) -> (String, String)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    s.write_all(request.as_bytes()).await.unwrap();
    let head = read_head(s).await;
    let len = head
        .lines()
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.trim().parse().unwrap());
    let mut body = vec![0; len];
    s.read_exact(&mut body).await.unwrap();
    (head, String::from_utf8(body).unwrap())
}

fn assert_407(head: &str, body: &str) {
    assert!(head.starts_with("HTTP/1.1 407 "), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("\r\nproxy-authenticate: basic realm=\"rustyconduit\"\r\n"),
        "{head}"
    );
    assert!(body.contains("proxy authentication required"), "{body}");
}

#[tokio::test]
async fn http_forward_requires_credentials_and_keeps_them_from_the_origin() {
    let (origin, hits) = spawn_origin().await;
    let mut proxy = Proxy::start(true, None, RoutingInput::default()).await;
    let request =
        |auth: &str| format!("GET http://{origin}/a HTTP/1.1\r\nHost: {origin}\r\n{auth}\r\n");
    let target = format!("http://{origin}/a");

    // One kept-alive connection: each request is checked on its own.
    let mut client = proxy.connect().await;
    let good = header(USER, PASS);
    for bad in [
        String::new(),
        header(USER, "wrong-pw"),
        header("bob", PASS),
        good.replace("Basic", "Bearer"),
        good.repeat(2),
    ] {
        let (head, body) = exchange(&mut client, &request(&bad)).await;
        assert_407(&head, &body);
        assert_eq!(proxy.record().await, ("407".into(), target.clone()));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "nothing may be dialed");

    let (head, seen) = exchange(&mut client, &request(&good)).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    assert!(
        !seen.to_ascii_lowercase().contains("proxy-authorization"),
        "{seen}"
    );
    assert_eq!(proxy.record().await, ("200".into(), target));

    let (head, body) = exchange(&mut client, &request("")).await;
    assert_407(&head, &body);
    proxy.assert_no_secret_logged();
}

#[tokio::test]
async fn upstream_proxy_gets_its_own_credentials_not_the_clients() {
    let (upstream, _) = spawn_origin().await;
    let mut profile = ProfileConfig::of_kind(ProfileType::Http);
    profile.host = Some(upstream.ip().to_string());
    profile.port = Some(upstream.port());
    let mut input = RoutingInput::default();
    input.routing.default = rusty_conduit_engine::routing::OneOrMany::One("up".into());
    for upstream_password in [None, Some("upstream-pw".to_string())] {
        profile.username = upstream_password.as_ref().map(|_| "up-user".into());
        profile.password = upstream_password.clone().map(Into::into);
        input.profiles.insert("up".into(), profile.clone());
        let proxy = Proxy::start(true, None, input.clone()).await;
        let mut client = proxy.connect().await;
        let request = format!(
            "GET http://origin.example/ HTTP/1.1\r\nHost: origin.example\r\n{}\r\n",
            header(USER, PASS)
        );
        let (_, seen) = exchange(&mut client, &request).await;
        assert!(!seen.contains(&token(USER, PASS)), "{seen}");
        assert_eq!(
            seen.contains(&token("up-user", "upstream-pw")),
            upstream_password.is_some(),
            "{seen}"
        );
    }
}

#[tokio::test]
async fn connect_requires_credentials_and_can_be_retried_on_the_connection() {
    let echo = spawn_echo().await;
    let mut proxy = Proxy::start(true, None, RoutingInput::default()).await;
    let request = |auth: &str| format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n{auth}\r\n");
    let mut client = proxy.connect().await;
    for bad in [String::new(), header(USER, "wrong-pw")] {
        let (head, body) = exchange(&mut client, &request(&bad)).await;
        assert_407(&head, &body);
        assert_eq!(proxy.record().await, ("407".into(), echo.to_string()));
    }
    client
        .write_all(request(&header(USER, PASS)).as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut client).await;
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
    client.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    client.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
    proxy.assert_no_secret_logged();
}

#[tokio::test]
async fn an_unauthenticated_client_learns_nothing_about_its_target() {
    // A malformed target and a denied one look the same as any other.
    let mut proxy = Proxy::start(true, None, RoutingInput::default()).await;
    for request in [
        "GET /not-absolute HTTP/1.1\r\nHost: x\r\n\r\n",
        "CONNECT user:hidden@host.example:443 HTTP/1.1\r\nHost: x\r\n\r\n",
    ] {
        let mut client = proxy.connect().await;
        let (head, body) = exchange(&mut client, request).await;
        assert_407(&head, &body);
        let (status, target) = proxy.record().await;
        assert_eq!(status, "407");
        assert!(!target.contains("hidden"), "{target}");
    }
}

#[tokio::test]
async fn mitm_connect_requires_credentials_before_interception() {
    let now = OffsetDateTime::now_utc();
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, "Auth CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    let ca = params.self_signed(&key).unwrap();
    let mitm = MitmState::from_pem_bytes(
        ca.pem().as_bytes(),
        key.serialize_pem().as_bytes(),
        &MitmOptions::default(),
    )
    .unwrap();
    // A URL rule keeps the tunnel undialed and answers the decrypted request.
    let mut input = RoutingInput::default();
    input.routing =
        toml::from_str("default = \"block\"\n[[rules]]\nkeyword = \"any\"\ntarget = \"block\"\n")
            .unwrap();
    let mut proxy = Proxy::start(true, Some(&mitm), input).await;

    let request = |auth: &str| {
        format!("CONNECT site.example:443 HTTP/1.1\r\nHost: site.example\r\n{auth}\r\n")
    };
    let mut client = proxy.connect().await;
    let (head, body) = exchange(&mut client, &request("")).await;
    assert_407(&head, &body);
    assert_eq!(
        proxy.record().await,
        ("407".into(), "site.example:443".into())
    );
    client
        .write_all(request(&header(USER, PASS)).as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));

    // The tunnel is intercepted, and requests inside it need no credentials of their own.
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(ca.der().to_vec())).unwrap();
    let cfg = client_config_with_roots(crypto_provider(), roots).unwrap();
    let mut tls = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("site.example").unwrap(), client)
        .await
        .unwrap();
    let (head, _) = exchange(&mut tls, "GET /any HTTP/1.1\r\nHost: site.example\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 403 "), "{head}");
    proxy.assert_no_secret_logged();
}

fn socks5_connect(addr: SocketAddr) -> Vec<u8> {
    let SocketAddr::V4(a) = addr else {
        panic!("IPv4 only")
    };
    let mut out = vec![5, 1, 0, 1];
    out.extend_from_slice(&a.ip().octets());
    out.extend_from_slice(&a.port().to_be_bytes());
    out
}

fn user_pass(user: &str, pass: &str) -> Vec<u8> {
    let mut out = vec![1, u8::try_from(user.len()).unwrap()];
    out.extend_from_slice(user.as_bytes());
    out.push(u8::try_from(pass.len()).unwrap());
    out.extend_from_slice(pass.as_bytes());
    out
}

/// Write `bytes`, then read exactly `n`.
async fn step(s: &mut TcpStream, bytes: &[u8], n: usize) -> Vec<u8> {
    s.write_all(bytes).await.unwrap();
    let mut out = vec![0; n];
    s.read_exact(&mut out).await.unwrap();
    out
}

async fn assert_closed(mut s: TcpStream) {
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut rest));
    let _ = read.await.expect("the proxy closes the connection");
    assert!(rest.is_empty(), "{rest:?}");
}

#[tokio::test]
async fn socks5_requires_username_and_password() {
    let echo = spawn_echo().await;
    let mut proxy = Proxy::start(true, None, RoutingInput::default()).await;

    let mut s = proxy.connect().await;
    // Username/password is chosen even when the client would rather not authenticate.
    assert_eq!(step(&mut s, &[5, 2, 0, 2], 2).await, [5, 2]);
    assert_eq!(step(&mut s, &user_pass(USER, PASS), 2).await, [1, 0]);
    assert_eq!(step(&mut s, &socks5_connect(echo), 10).await[..2], [5, 0]);
    assert_eq!(step(&mut s, b"ping", 4).await, b"ping");
    drop(s);
    assert_eq!(proxy.record().await, ("ok".into(), echo.to_string()));

    for (user, pass) in [(USER, "wrong-pw"), ("bob", PASS), (USER, ""), ("", "")] {
        let mut s = proxy.connect().await;
        assert_eq!(step(&mut s, &[5, 1, 2], 2).await, [5, 2]);
        assert_eq!(step(&mut s, &user_pass(user, pass), 2).await, [1, 1]);
        assert_closed(s).await;
        assert_eq!(proxy.record().await, ("auth_failed".into(), "-".into()));
    }

    // A wrong exchange version is a failure too.
    let mut s = proxy.connect().await;
    assert_eq!(step(&mut s, &[5, 1, 2], 2).await, [5, 2]);
    assert_eq!(step(&mut s, &[5], 2).await, [1, 1]);
    assert_closed(s).await;
    assert_eq!(proxy.record().await.0, "auth_failed");

    // Not offering it ends the connection.
    let mut s = proxy.connect().await;
    assert_eq!(step(&mut s, &[5, 1, 0], 2).await, [5, 0xFF]);
    assert_closed(s).await;
    assert_eq!(proxy.record().await.0, "no_acceptable_auth");
    proxy.assert_no_secret_logged();
}

fn socks4(addr: SocketAddr, domain: Option<&str>) -> Vec<u8> {
    let SocketAddr::V4(a) = addr else {
        panic!("IPv4 only")
    };
    let mut out = vec![4, 1];
    out.extend_from_slice(&a.port().to_be_bytes());
    out.extend_from_slice(&domain.map_or(a.ip().octets(), |_| [0, 0, 0, 1]));
    // The user ID is no credential, even when it is the right username.
    out.extend_from_slice(USER.as_bytes());
    out.push(0);
    if let Some(d) = domain {
        out.extend_from_slice(d.as_bytes());
        out.push(0);
    }
    out
}

#[tokio::test]
async fn socks4_is_refused_when_authentication_is_on() {
    let (origin, hits) = spawn_origin().await;
    let mut proxy = Proxy::start(true, None, RoutingInput::default()).await;
    for domain in [None, Some("localhost")] {
        let mut s = proxy.connect().await;
        let reply = step(&mut s, &socks4(origin, domain), 8).await;
        assert_eq!(reply, [0, 0x5B, 0, 0, 0, 0, 0, 0]);
        assert_closed(s).await;
        assert_eq!(proxy.record().await.0, "auth_required");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn without_authentication_nothing_changes() {
    let (origin, _) = spawn_origin().await;
    let echo = spawn_echo().await;
    let proxy = Proxy::start(false, None, RoutingInput::default()).await;

    // Credentials nobody asked for are ignored, and never forwarded.
    for auth in [String::new(), header("any", "thing")] {
        let mut client = proxy.connect().await;
        let request = format!("GET http://{origin}/ HTTP/1.1\r\nHost: {origin}\r\n{auth}\r\n");
        let (head, seen) = exchange(&mut client, &request).await;
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert!(!seen.to_ascii_lowercase().contains("proxy-authorization"));
    }
    let mut client = proxy.connect().await;
    client
        .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut client).await.starts_with("HTTP/1.1 200 "));

    let mut s = proxy.connect().await;
    assert_eq!(step(&mut s, &[5, 2, 2, 0], 2).await, [5, 0]);
    assert_eq!(step(&mut s, &socks5_connect(echo), 10).await[..2], [5, 0]);
    let mut s = proxy.connect().await;
    assert_eq!(step(&mut s, &[5, 1, 2], 2).await, [5, 0xFF]);
    let mut s = proxy.connect().await;
    assert_eq!(step(&mut s, &socks4(echo, None), 8).await[..2], [0, 0x5A]);
}
