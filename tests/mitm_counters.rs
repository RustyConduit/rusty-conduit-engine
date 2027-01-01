//! MITM built from in-memory PEM CA bytes (`MitmState::from_pem_bytes_with_upstream`)
//! intercepts a `CONNECT`, and every decrypted request is counted in the routing state's
//! per-rule / per-profile traffic counters. A client that names another host than its
//! `CONNECT` target (SNI, decrypted authority, `Host`) is held to the same policy.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{RootCertStore, ServerConfig};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_util::sync::CancellationToken;

use rusty_conduit_engine::blocklist::{BlocklistPolicy, Blocklists};
use rusty_conduit_engine::filter::HostFilter;
use rusty_conduit_engine::http::mitm_tunnel::client_config_with_roots;
use rusty_conduit_engine::http::HttpProxy;
use rusty_conduit_engine::logging::{
    AccessLogConfig, AccessLogger, AccessRecord, LogFormat, LogLevel, Logger,
};
use rusty_conduit_engine::mitm::ca::CaMaterial;
use rusty_conduit_engine::mitm::cache::CertCache;
use rusty_conduit_engine::mitm::signer::LeafSigner;
use rusty_conduit_engine::mitm::{
    crypto_provider, MitmOptions, MitmState, UpstreamTlsVerification,
};
use rusty_conduit_engine::router::DEFAULT_RULE_LABEL;
use rusty_conduit_engine::routing::{
    OneOrMany, ProfileConfig, ProfileType, RoutingInput, RoutingState, RuleConfig, TrafficSnapshot,
};
use rusty_conduit_engine::server::{EngineHandlers, ListenPlan, Server, ShutdownReport};
use rusty_conduit_engine::socks::SocksProxy;
use rusty_conduit_engine::upstream::{DialFuture, DialerOptions, UpstreamDialer, UpstreamStream};

/// `(cert PEM, key PEM, cert DER)` of an ephemeral CA.
fn test_ca(cn: &str) -> (String, String, Vec<u8>) {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(DnType::CommonName, cn);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    let cert = params.self_signed(&key).unwrap();
    (cert.pem(), key.serialize_pem(), cert.der().to_vec())
}

#[derive(Debug)]
struct FixedCert(Arc<CertifiedKey>);

impl ResolvesServerCert for FixedCert {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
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

/// HTTPS/1.1 origin for `localhost` answering every request with a 5-byte body.
async fn spawn_origin() -> (u16, CertificateDer<'static>) {
    let (cert_pem, key_pem, ca_der) = test_ca("Engine Origin CA");
    let ca = CaMaterial::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), None).unwrap();
    let leaf = LeafSigner::new(&ca, Duration::from_secs(3600), crypto_provider())
        .unwrap()
        .sign_at("localhost", OffsetDateTime::now_utc())
        .unwrap();
    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCert(leaf.certified)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                read_head(&mut tls).await;
                let _ = tls
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                    )
                    .await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, CertificateDer::from(ca_der))
}

#[tokio::test]
async fn mitm_from_pem_bytes_counts_decrypted_requests() {
    let (origin_port, origin_ca) = spawn_origin().await;
    let (mitm_cert, mitm_key, mitm_ca_der) = test_ca("Engine MITM CA");

    let mut origin_roots = RootCertStore::empty();
    origin_roots.add(origin_ca).unwrap();
    let upstream = client_config_with_roots(crypto_provider(), origin_roots).unwrap();
    let mitm = MitmState::from_pem_bytes_with_upstream(
        mitm_cert.as_bytes(),
        mitm_key.as_bytes(),
        &MitmOptions::default(),
        crypto_provider(),
        upstream,
    )
    .unwrap();
    assert!(mitm.ca_subject.contains("Engine MITM CA"));

    let state = RoutingState::from_input(&RoutingInput::default(), DialerOptions::default())
        .unwrap()
        .with_connect_timeout(Duration::from_secs(3));
    let counters = state.counters().clone();
    let logger = Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink()));
    let access = AccessLogger::start(
        AccessLogConfig::new(LogLevel::Quiet, LogFormat::Text, None, None),
        logger.clone(),
    )
    .await
    .unwrap();
    let handlers = EngineHandlers::from_resolver(state.shared(), access, logger.clone())
        .with_mitm(Arc::new(mitm.interceptor));
    let server = Server::bind(
        ListenPlan::Separate {
            http: Some("127.0.0.1:0".parse().unwrap()),
            socks: None,
        },
        Arc::new(handlers),
        logger,
    )
    .await
    .unwrap();
    let proxy = server.local_http_addr().unwrap();
    let token = server.shutdown_token();
    let run = tokio::spawn(server.run());

    // CONNECT, then TLS to the MITM leaf (trusting only the in-memory MITM CA).
    let authority = format!("localhost:{origin_port}");
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut tcp).await.contains(" 200"));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(mitm_ca_der)).unwrap();
    let mut client_cfg = client_config_with_roots(crypto_provider(), roots).unwrap();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!("GET /counted HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    assert!(
        resp.ends_with(b"hello"),
        "{}",
        String::from_utf8_lossy(&resp)
    );
    drop(tls);

    let expected = TrafficSnapshot {
        active: 0,
        bytes_in: 0,
        bytes_out: 5,
        hits: 1,
    };
    for _ in 0..200 {
        if counters.rule(DEFAULT_RULE_LABEL) == Some(expected) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(counters.rule(DEFAULT_RULE_LABEL), Some(expected));
    assert_eq!(counters.profile("direct"), Some(expected));

    token.cancel();
    run.await.unwrap();
}

#[tokio::test]
async fn bypass_mitm_rule_tunnels_opaquely_while_mitm_is_enabled() {
    let (origin_port, origin_ca) = spawn_origin().await;
    let (mitm_cert, mitm_key, _mitm_ca_der) = test_ca("Engine MITM CA");

    let mut origin_roots = RootCertStore::empty();
    origin_roots.add(origin_ca.clone()).unwrap();
    let upstream = client_config_with_roots(crypto_provider(), origin_roots.clone()).unwrap();
    let mitm = MitmState::from_pem_bytes_with_upstream(
        mitm_cert.as_bytes(),
        mitm_key.as_bytes(),
        &MitmOptions::default(),
        crypto_provider(),
        upstream,
    )
    .unwrap();

    let mut input = RoutingInput::default();
    input.mitm_enabled = true;
    input.routing.rules.push(RuleConfig {
        name: Some("bypass-localhost".to_string()),
        inbound: None,
        host: Some(OneOrMany::One("localhost".to_string())),
        host_wildcard: None,
        host_regex: None,
        cidr: None,
        ip: None,
        port: None,
        host_levels: None,
        bypass: None,
        weekday: None,
        time: None,
        url_wildcard: None,
        url_regex: None,
        keyword: None,
        match_all: false,
        disabled: false,
        resolve_dns: None,
        bypass_mitm: true,
        target: OneOrMany::One("direct".to_string()),
    });

    let state = RoutingState::from_input(&input, DialerOptions::default())
        .unwrap()
        .with_connect_timeout(Duration::from_secs(3));
    let counters = state.counters().clone();
    let records: Arc<Mutex<Vec<AccessRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_records = Arc::clone(&records);
    let logger = Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink()));
    let access = AccessLogger::start(
        AccessLogConfig::new(LogLevel::Info, LogFormat::Text, None, None),
        logger.clone(),
    )
    .await
    .unwrap()
    .with_sink(Arc::new(move |rec| {
        sink_records.lock().unwrap().push(rec.clone());
    }));
    let handlers = EngineHandlers::from_resolver(state.shared(), access, logger.clone())
        .with_mitm(Arc::new(mitm.interceptor));
    let server = Server::bind(
        ListenPlan::Separate {
            http: Some("127.0.0.1:0".parse().unwrap()),
            socks: None,
        },
        Arc::new(handlers),
        logger,
    )
    .await
    .unwrap();
    let proxy = server.local_http_addr().unwrap();
    let token = server.shutdown_token();
    let run = tokio::spawn(server.run());

    // Client trusts ONLY the origin CA (not the MITM CA): handshake succeeds only if MITM is bypassed.
    let authority = format!("localhost:{origin_port}");
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut tcp).await.contains(" 200"));
    let mut client_cfg = client_config_with_roots(crypto_provider(), origin_roots).unwrap();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!("GET /bypass HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    assert!(
        resp.ends_with(b"hello"),
        "{}",
        String::from_utf8_lossy(&resp)
    );
    drop(tls);

    for _ in 0..200 {
        if counters
            .rule("bypass-localhost")
            .is_some_and(|s| s.hits == 1 && s.active == 0)
            && !records.lock().unwrap().is_empty()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let snap = counters.rule("bypass-localhost").expect("rule counter");
    assert_eq!(snap.hits, 1);
    assert_eq!(snap.active, 0);
    assert!(snap.bytes_out > 0);

    {
        let recs = records.lock().unwrap();
        assert!(
            recs.iter().any(|r| matches!(
                r,
                AccessRecord::Http(h) if !h.mitm && h.method == "CONNECT" && h.rule == "bypass-localhost"
            )),
            "expected non-MITM CONNECT access record for bypass-localhost, got {recs:?}"
        );
    }

    token.cancel();
    run.await.unwrap();
}

#[tokio::test]
async fn mitm_bypass_hosts_tunnels_opaquely_without_routing_rule() {
    let (origin_port, origin_ca) = spawn_origin().await;
    let (mitm_cert, mitm_key, _mitm_ca_der) = test_ca("Engine MITM CA");

    let mut origin_roots = RootCertStore::empty();
    origin_roots.add(origin_ca.clone()).unwrap();
    let upstream = client_config_with_roots(crypto_provider(), origin_roots.clone()).unwrap();
    let mut opts = MitmOptions::default();
    opts.bypass_hosts = vec!["localhost".parse().unwrap()];
    let mitm = MitmState::from_pem_bytes_with_upstream(
        mitm_cert.as_bytes(),
        mitm_key.as_bytes(),
        &opts,
        crypto_provider(),
        upstream,
    )
    .unwrap();

    let state = RoutingState::from_input(&RoutingInput::default(), DialerOptions::default())
        .unwrap()
        .with_connect_timeout(Duration::from_secs(3));
    let records: Arc<Mutex<Vec<AccessRecord>>> = Arc::new(Mutex::new(Vec::new()));
    let sink_records = Arc::clone(&records);
    let logger = Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink()));
    let access = AccessLogger::start(
        AccessLogConfig::new(LogLevel::Info, LogFormat::Text, None, None),
        logger.clone(),
    )
    .await
    .unwrap()
    .with_sink(Arc::new(move |rec| {
        sink_records.lock().unwrap().push(rec.clone());
    }));
    let handlers = EngineHandlers::from_resolver(state.shared(), access, logger.clone())
        .with_mitm(Arc::new(mitm.interceptor));
    let server = Server::bind(
        ListenPlan::Separate {
            http: Some("127.0.0.1:0".parse().unwrap()),
            socks: None,
        },
        Arc::new(handlers),
        logger,
    )
    .await
    .unwrap();
    let proxy = server.local_http_addr().unwrap();
    let token = server.shutdown_token();
    let run = tokio::spawn(server.run());

    let authority = format!("localhost:{origin_port}");
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    assert!(read_head(&mut tcp).await.contains(" 200"));
    let mut client_cfg = client_config_with_roots(crypto_provider(), origin_roots).unwrap();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let mut tls = TlsConnector::from(Arc::new(client_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), tcp)
        .await
        .unwrap();
    tls.write_all(
        format!("GET /bypass-host HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut resp = Vec::new();
    let _ = tls.read_to_end(&mut resp).await;
    assert!(
        resp.ends_with(b"hello"),
        "{}",
        String::from_utf8_lossy(&resp)
    );
    drop(tls);

    for _ in 0..200 {
        if !records.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    {
        let recs = records.lock().unwrap();
        assert!(
            recs.iter().any(|r| matches!(
                r,
                AccessRecord::Http(h) if !h.mitm && h.method == "CONNECT"
            )),
            "expected non-MITM CONNECT access record, got {recs:?}"
        );
    }

    token.cancel();
    run.await.unwrap();
}

#[test]
fn rule_config_parses_bypass_mitm_in_toml() {
    let default_rule: RuleConfig = toml::from_str(
        r#"
        host = "example.com"
        target = "direct"
        "#,
    )
    .unwrap();
    assert!(!default_rule.bypass_mitm);

    let bypass_rule: RuleConfig = toml::from_str(
        r#"
        host = "bank.example.com"
        bypass_mitm = true
        target = "direct"
        "#,
    )
    .unwrap();
    assert!(bypass_rule.bypass_mitm);
}

// ---------------------------------------------------------------------------
// SNI / decrypted authority that differs from the CONNECT target
// ---------------------------------------------------------------------------

/// Dials every target to one local origin, so tests can use any hostname, and counts dials.
struct ToOrigin {
    port: u16,
    dials: Arc<AtomicUsize>,
}

impl UpstreamDialer for ToOrigin {
    fn connect(&self, _host: &str, _port: u16, _timeout: Duration) -> DialFuture<'_> {
        self.dials.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            TcpStream::connect(("127.0.0.1", self.port))
                .await
                .map(UpstreamStream::Tcp)
        })
    }

    fn redacted_upstream(&self) -> String {
        "external:origin".into()
    }
}

/// HTTPS/1.1 origin with an untrusted certificate answering with the request head it got.
async fn spawn_head_echo_origin() -> u16 {
    let (cert_pem, key_pem, _) = test_ca("Untrusted Origin CA");
    let ca = CaMaterial::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), None).unwrap();
    let leaf = LeafSigner::new(&ca, Duration::from_secs(3600), crypto_provider())
        .unwrap()
        .sign_at("untrusted.example", OffsetDateTime::now_utc())
        .unwrap();
    let mut cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(FixedCert(leaf.certified)));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let head = read_head(&mut tls).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{head}",
                    head.len()
                );
                let _ = tls.write_all(resp.as_bytes()).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    port
}

/// A running MITM proxy whose every upstream dial reaches one local origin.
struct Proxy {
    addr: SocketAddr,
    ca: CertificateDer<'static>,
    cache: Arc<CertCache>,
    dials: Arc<AtomicUsize>,
    token: CancellationToken,
    run: tokio::task::JoinHandle<ShutdownReport>,
}

impl Proxy {
    /// `routing` is the `[routing]` table, without its default target.
    async fn start(
        routing: &str,
        edit: impl FnOnce(&mut RoutingInput, &mut MitmOptions),
        header_read_timeout: Option<Duration>,
    ) -> Self {
        let mut input = RoutingInput::default();
        input.mitm_enabled = true;
        input.routing = toml::from_str(&format!("default = \"origin\"\n{routing}")).unwrap();
        input.profiles.insert(
            "origin".into(),
            ProfileConfig::of_kind(ProfileType::External),
        );
        let mut opts = MitmOptions::default();
        opts.upstream_tls = UpstreamTlsVerification::InsecureAll;
        edit(&mut input, &mut opts);

        let (cert, key, ca_der) = test_ca("Engine MITM CA");
        let mitm = MitmState::from_pem_bytes(cert.as_bytes(), key.as_bytes(), &opts).unwrap();
        let dials = Arc::new(AtomicUsize::new(0));
        let dialer = ToOrigin {
            port: spawn_head_echo_origin().await,
            dials: Arc::clone(&dials),
        };
        let routing = RoutingState::from_input(
            &input,
            DialerOptions::default().with_external("origin", Arc::new(dialer)),
        )
        .unwrap()
        .with_connect_timeout(Duration::from_secs(3))
        .shared();
        let logger = Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink()));
        let access = AccessLogger::start(
            AccessLogConfig::new(LogLevel::Quiet, LogFormat::Text, None, None),
            logger.clone(),
        )
        .await
        .unwrap();
        let http = HttpProxy::new(Arc::clone(&routing), access.clone(), logger.clone())
            .with_header_read_timeout(header_read_timeout)
            .with_mitm(Arc::new(mitm.interceptor));
        let socks = SocksProxy::new(routing, access, logger.clone());
        let server = Server::bind(
            ListenPlan::Separate {
                http: Some("127.0.0.1:0".parse().unwrap()),
                socks: None,
            },
            Arc::new(EngineHandlers::new(http, socks)),
            logger,
        )
        .await
        .unwrap();
        Self {
            addr: server.local_http_addr().unwrap(),
            ca: CertificateDer::from(ca_der),
            cache: mitm.cache,
            dials,
            token: server.shutdown_token(),
            run: tokio::spawn(server.run()),
        }
    }

    /// `CONNECT target:443`, then a TLS handshake with `sni` against the MITM leaf.
    async fn tls(&self, target: &str, sni: &str) -> std::io::Result<TlsStream<TcpStream>> {
        let mut tcp = TcpStream::connect(self.addr).await.unwrap();
        tcp.write_all(
            format!("CONNECT {target}:443 HTTP/1.1\r\nHost: {target}:443\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        assert!(read_head(&mut tcp).await.contains(" 200"));
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        let mut cfg = client_config_with_roots(crypto_provider(), roots).unwrap();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
            .await
    }

    /// Send `request` (without its final blank line) and read the whole response.
    async fn exchange(&self, target: &str, sni: &str, request: &str) -> String {
        let mut tls = self.tls(target, sni).await.unwrap();
        tls.write_all(format!("{request}\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        String::from_utf8(resp).unwrap()
    }

    fn dials(&self) -> usize {
        self.dials.load(Ordering::SeqCst)
    }

    async fn stop(self) {
        self.token.cancel();
        self.run.await.unwrap();
    }
}

/// The `Host` header lines of an echoed request head.
fn host_lines(resp: &str) -> Vec<&str> {
    let (_, body) = resp.split_once("\r\n\r\n").unwrap();
    body.lines()
        .filter(|l| l.to_ascii_lowercase().starts_with("host:"))
        .collect()
}

fn block(hosts: &[&str]) -> Option<HostFilter> {
    Some(HostFilter::Block(
        hosts.iter().map(|h| h.parse().unwrap()).collect(),
    ))
}

#[tokio::test]
async fn insecure_hosts_match_the_connect_target_not_the_sni() {
    let proxy = Proxy::start(
        "",
        |_, opts| {
            opts.upstream_tls =
                UpstreamTlsVerification::AllowInsecureHosts(vec!["insecure.example"
                    .parse()
                    .unwrap()]);
        },
        None,
    )
    .await;
    let get = "GET / HTTP/1.1\r\nHost: insecure.example";
    // The allowed target itself: the origin's untrusted certificate is accepted. This also
    // leaves a resumable TLS session stored under that server name.
    for _ in 0..2 {
        let resp = proxy
            .exchange("insecure.example", "insecure.example", get)
            .await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    }
    // Another target stays strict whatever the SNI says, stored session or not.
    for sni in ["insecure.example", "strict.example"] {
        let dials = proxy.dials();
        assert!(proxy.tls("strict.example", sni).await.is_err(), "{sni}");
        assert_eq!(proxy.dials(), dials + 1, "{sni}: TLS must be what failed");
    }
    // An allowed target stays allowed under another SNI.
    let resp = proxy.exchange("insecure.example", "cdn.example", get).await;
    assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
    proxy.stop().await;
}

/// A URL rule that could match any host, so every tunnel is routed per request.
const ANY_URL_RULE: &str = "[[rules]]\nkeyword = \"never-present\"\ntarget = \"block\"\n";

#[tokio::test]
async fn denied_or_bypassed_sni_is_refused_before_a_leaf_is_signed() {
    for routing in ["", ANY_URL_RULE] {
        let proxy = Proxy::start(
            routing,
            |input, opts| {
                let lists = Arc::new(Blocklists::new(vec!["ads".into()]).unwrap());
                lists.update(vec![(0, Some(lists.parse("||listed.example^")))]);
                input.blocklists = Some(BlocklistPolicy::all(lists));
                input.filter = block(&["blocked.example"]);
                opts.bypass_hosts = vec!["bypassed.example".parse().unwrap()];
            },
            None,
        )
        .await;
        for sni in [
            "blocked.example",
            "BLOCKED.example",
            "x.listed.example",
            "bypassed.example",
        ] {
            let res = proxy.tls("allowed.example", sni).await;
            assert!(res.is_err(), "{sni} was intercepted ({routing:?})");
        }
        assert_eq!(proxy.cache.len(), 0, "a refused SNI got a leaf");
        assert_eq!(proxy.dials(), 0, "a refused SNI was dialed");

        // A differing SNI that nothing denies still works.
        let get = "GET / HTTP/1.1\r\nHost: other.example";
        let resp = proxy
            .exchange("allowed.example", "other.example", get)
            .await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{resp}");
        assert_eq!(proxy.cache.len(), 1);
        proxy.stop().await;
    }
}

#[tokio::test]
async fn target_denied_after_connect_gets_no_leaf_with_url_rules() {
    let lists = Arc::new(Blocklists::new(vec!["ads".into()]).unwrap());
    let shared = Arc::clone(&lists);
    let proxy = Proxy::start(
        ANY_URL_RULE,
        move |input, _| input.blocklists = Some(BlocklistPolicy::all(shared)),
        None,
    )
    .await;
    let mut tcp = TcpStream::connect(proxy.addr).await.unwrap();
    tcp.write_all(b"CONNECT late.example:443 HTTP/1.1\r\nHost: late.example:443\r\n\r\n")
        .await
        .unwrap();
    assert!(read_head(&mut tcp).await.contains(" 200"));
    // The list is updated between the CONNECT and the client's TLS handshake.
    lists.update(vec![(0, Some(lists.parse("||late.example^")))]);
    let cfg = client_config_with_roots(crypto_provider(), RootCertStore::empty()).unwrap();
    let res = TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from("late.example").unwrap(), tcp)
        .await;
    assert!(res.is_err());
    assert_eq!(proxy.cache.len(), 0);
    proxy.stop().await;
}

#[tokio::test]
async fn url_rules_apply_to_sni_and_decrypted_authority() {
    // Neither rule could match a request to the CONNECT target.
    let rules = r#"
        [[rules]]
        host = "sni.example"
        keyword = "/secret"
        target = "block"
        [[rules]]
        host = "named.example"
        keyword = "/secret"
        target = "block"
    "#;
    let proxy = Proxy::start(rules, |_, _| {}, None).await;
    for (sni, host) in [
        ("sni.example", "sni.example"),
        ("target.example", "named.example"),
    ] {
        for (path, status) in [("/open", 200), ("/secret", 403)] {
            let get = format!("GET {path} HTTP/1.1\r\nHost: {host}");
            let resp = proxy.exchange("target.example", sni, &get).await;
            assert!(
                resp.starts_with(&format!("HTTP/1.1 {status} ")),
                "sni={sni} host={host} {path}: {resp}"
            );
        }
    }
    proxy.stop().await;
}

#[tokio::test]
async fn denied_decrypted_host_gets_403() {
    for routing in ["", ANY_URL_RULE] {
        let proxy = Proxy::start(
            routing,
            |input, _| input.filter = block(&["blocked.example"]),
            None,
        )
        .await;
        for (request, status) in [
            ("GET / HTTP/1.1\r\nHost: blocked.example", 403),
            ("GET / HTTP/1.1\r\nHost: Blocked.Example.:443", 403),
            ("GET / HTTP/1.1\r\nHost: user@blocked.example", 403),
            (
                "GET https://blocked.example/ HTTP/1.1\r\nHost: allowed.example",
                403,
            ),
            ("GET / HTTP/1.1\r\nHost: not a host", 400),
            ("GET / HTTP/1.1\r\nHost: other.example", 200),
            ("GET / HTTP/1.1\r\nHost: allowed.example", 200),
        ] {
            let resp = proxy
                .exchange("allowed.example", "allowed.example", request)
                .await;
            assert!(
                resp.starts_with(&format!("HTTP/1.1 {status} ")),
                "{request:?} ({routing:?}): {resp}"
            );
        }
        proxy.stop().await;
    }
}

#[tokio::test]
async fn origin_host_header_is_the_routed_authority() {
    let proxy = Proxy::start("", |_, _| {}, None).await;
    for (request, host) in [
        // Absolute-form wins over a conflicting `Host`; userinfo is never forwarded.
        (
            "GET https://routed.example/ HTTP/1.1\r\nHost: conflict.example",
            "routed.example",
        ),
        (
            "GET https://user:pw@routed.example:8443/ HTTP/1.1\r\nHost: conflict.example",
            "routed.example:8443",
        ),
        // Only the `Host` that was checked reaches the origin.
        (
            "GET / HTTP/1.1\r\nHost: first.example\r\nHost: second.example",
            "first.example",
        ),
        ("GET / HTTP/1.1\r\nAccept: */*", "target.example"),
    ] {
        let resp = proxy
            .exchange("target.example", "target.example", request)
            .await;
        assert!(resp.starts_with("HTTP/1.1 200 "), "{request:?}: {resp}");
        assert_eq!(host_lines(&resp), [format!("host: {host}")], "{request:?}");
    }
    proxy.stop().await;
}

#[tokio::test]
async fn header_read_timeout_closes_silent_decrypted_clients() {
    let limit = Duration::from_millis(300);
    for routing in ["", ANY_URL_RULE] {
        let proxy = Proxy::start(routing, |_, _| {}, Some(limit)).await;
        // One client sends nothing after the TLS handshake, one stalls inside the headers.
        for sent in ["", "GET / HTTP/1.1\r\nHost: slow.example\r\n"] {
            let mut tls = proxy.tls("slow.example", "slow.example").await.unwrap();
            tls.write_all(sent.as_bytes()).await.unwrap();
            let mut buf = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut buf))
                .await
                .unwrap_or_else(|_| panic!("{sent:?}: client was not disconnected"));
            assert!(!buf.starts_with(b"HTTP/1.1 200"), "{sent:?}");
        }
        proxy.stop().await;
    }
}
