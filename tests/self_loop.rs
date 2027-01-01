//! A running proxy refuses to dial its own listeners, and the reverse proxy refuses to bounce
//! its clients to listeners on this machine or to hosts on its blocklists.

#![cfg(feature = "test-support")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rusty_conduit_engine::blocklist::{BlocklistPolicy, Blocklists};
use rusty_conduit_engine::net::SelfLoopGuard;
use rusty_conduit_engine::reverse::{ReverseProxy, ReverseProxyOptions};
use rusty_conduit_engine::routing::{RoutingInput, RoutingState, SharedRouting};
use rusty_conduit_engine::server::{EngineHandlers, ListenPlan, Server};
use rusty_conduit_engine::test_support::{
    capture_access, connect_through, echo_roundtrip, quiet_logger, spawn_echo,
};
use rusty_conduit_engine::upstream::DialerOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Status line of `CONNECT target`.
async fn connect_status(proxy: SocketAddr, target: &str) -> String {
    request(
        proxy,
        format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    )
    .await
}

/// Status line of `GET http://target/`.
async fn get_status(proxy: SocketAddr, target: &str) -> String {
    request(
        proxy,
        format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n\r\n"),
    )
    .await
}

async fn request(proxy: SocketAddr, request: String) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut line = Vec::new();
    while !line.ends_with(b"\r\n") {
        line.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(line).unwrap().trim_end().to_string()
}

/// SOCKS5 reply code for `host:port` (a domain request).
async fn socks5_reply(proxy: SocketAddr, host: &str, port: u16) -> u8 {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let mut out = vec![5, 1, 0, 5, 1, 0, 3, u8::try_from(host.len()).unwrap()];
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    s.write_all(&out).await.unwrap();
    let mut reply = [0u8; 12];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[..3], [5, 0, 5]);
    reply[3]
}

async fn serve(bind: &str, routing: SharedRouting, guard: Option<&SelfLoopGuard>) -> Running {
    let (access, _log) = capture_access().await;
    let handlers = EngineHandlers::from_routing(routing, access, quiet_logger());
    let plan = ListenPlan::Multiplexed(bind.parse().unwrap());
    let server = Server::bind(plan, Arc::new(handlers), quiet_logger())
        .await
        .unwrap()
        .with_drain_timeout(Duration::from_millis(200));
    if let Some(guard) = guard {
        server.register_self_loop_guard(guard);
    }
    let port = server.local_http_addr().unwrap().port();
    let token = server.shutdown_token();
    tokio::spawn(server.run());
    Running { port, token }
}

struct Running {
    port: u16,
    token: CancellationToken,
}

impl Running {
    fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

/// Every engine refuses `host:port` as a denied destination.
async fn assert_refused(proxy: SocketAddr, host: &str, port: u16) {
    let target = format!("{host}:{port}");
    let status = connect_status(proxy, &target).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden", "CONNECT {target}");
    let status = get_status(proxy, &target).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden", "GET {target}");
    let bare = host.trim_matches(['[', ']']);
    assert_eq!(
        socks5_reply(proxy, bare, port).await,
        0x02,
        "SOCKS5 {target}"
    );
}

async fn assert_relays(proxy: SocketAddr, target: SocketAddr) {
    let tunnel = connect_through(proxy, &target.to_string()).await;
    assert_eq!(echo_roundtrip(tunnel, b"ping").await, b"ping");
}

#[tokio::test]
async fn a_proxy_refuses_its_own_ephemeral_port() {
    let echo = spawn_echo("127.0.0.1:0").await;
    for bind in ["127.0.0.1:0", "0.0.0.0:0"] {
        // The guard goes to the dialers first; the port is known only after binding.
        let guard = Arc::new(SelfLoopGuard::new());
        let mut opts = DialerOptions::default();
        opts.self_loop_guard = Some(Arc::clone(&guard));
        let routing = RoutingState::from_input(&RoutingInput::default(), opts.clone())
            .unwrap()
            .shared();
        let proxy = serve(bind, Arc::clone(&routing), Some(&guard)).await;
        let hosts = ["127.0.0.1", "localhost", "0.0.0.0", "[::ffff:127.0.0.1]"];
        for host in hosts {
            assert_refused(proxy.addr(), host, proxy.port).await;
        }
        assert_relays(proxy.addr(), echo).await;

        // A reloaded snapshot built with the same guard still knows the port.
        let reloaded = RoutingState::from_input(&RoutingInput::default(), opts).unwrap();
        routing.store(Arc::new(reloaded));
        assert_refused(proxy.addr(), "127.0.0.1", proxy.port).await;
        assert_relays(proxy.addr(), echo).await;
    }
}

#[tokio::test]
async fn configured_listeners_are_refused_without_any_setup() {
    let echo = spawn_echo("127.0.0.1:0").await;
    let other = spawn_echo("127.0.0.1:0").await;
    for listener in [echo, SocketAddr::from(([0, 0, 0, 0], echo.port()))] {
        let mut input = RoutingInput::default();
        input.listeners = vec![listener];
        let state = RoutingState::from_input(&input, DialerOptions::default()).unwrap();
        let guard = Arc::clone(state.self_loop_guard().unwrap());
        assert!(guard.is_listener(echo));
        let proxy = serve("127.0.0.1:0", state.shared(), None).await;
        assert_refused(proxy.addr(), "127.0.0.1", echo.port()).await;
        assert_relays(proxy.addr(), other).await;
        // The state's own guard takes later registrations as well.
        guard.register([other]);
        assert_refused(proxy.addr(), "127.0.0.1", other.port()).await;
    }
}

#[tokio::test]
async fn a_snapshots_listeners_do_not_leak_into_a_shared_guard() {
    let shared = Arc::new(SelfLoopGuard::new());
    let mut opts = DialerOptions::default();
    opts.self_loop_guard = Some(Arc::clone(&shared));
    let mut input = RoutingInput::default();
    let addr: SocketAddr = "127.0.0.1:3128".parse().unwrap();
    input.listeners = vec![addr];
    let state = RoutingState::from_input(&input, opts).unwrap();
    assert!(state.self_loop_guard().unwrap().is_listener(addr));
    assert!(!shared.is_listener(addr));
}

#[tokio::test]
async fn reverse_proxy_refuses_bounces_and_listed_hosts() {
    let echo = spawn_echo("127.0.0.1:0").await;
    // Stands for a forward proxy or an `ssh -D` port on this machine.
    let forward = spawn_echo("127.0.0.1:0").await;
    let lists = Arc::new(Blocklists::new(vec!["ads".into()]).unwrap());
    lists.update(vec![(0, Some(lists.parse("||ads.example.com^")))]);

    let start = |blocklists, extra| async move {
        let mut opts = ReverseProxyOptions::default();
        opts.http_port = 8888;
        opts.socks_port = 1081;
        opts.blocklists = blocklists;
        opts.extra_blocked_addrs = extra;
        let (access, _log) = capture_access().await;
        ReverseProxy::start(&opts, None, &quiet_logger(), |routing| {
            Arc::new(EngineHandlers::from_routing(
                routing,
                access,
                quiet_logger(),
            ))
        })
        .await
        .unwrap()
        .unwrap()
    };
    let addrs = |proxy: &ReverseProxy| {
        let local = |port| {
            let forward = proxy.forwards().iter().find(|f| f.remote.port() == port);
            forward.unwrap().local
        };
        (local(8888), local(1081))
    };

    let proxy = start(Some(BlocklistPolicy::all(lists)), vec![forward]).await;
    let (http, socks) = addrs(&proxy);
    // Its own two listeners, and the address it was told about.
    for port in [http.port(), socks.port(), forward.port()] {
        for host in ["127.0.0.1", "localhost"] {
            let target = format!("{host}:{port}");
            let status = connect_status(http, &target).await;
            assert_eq!(status, "HTTP/1.1 403 Forbidden", "{target}");
            assert_eq!(socks5_reply(socks, host, port).await, 0x02, "{target}");
        }
    }
    let status = connect_status(http, "x.ads.example.com:443").await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    assert_eq!(socks5_reply(socks, "x.ads.example.com", 443).await, 0x02);
    assert_relays(http, echo).await;
    proxy.shutdown().await;

    // By default only its own listeners are off limits.
    let proxy = start(None, Vec::new()).await;
    let (http, _) = addrs(&proxy);
    assert_relays(http, forward).await;
    let status = connect_status(http, &http.to_string()).await;
    assert_eq!(status, "HTTP/1.1 403 Forbidden");
    proxy.shutdown().await;
}
