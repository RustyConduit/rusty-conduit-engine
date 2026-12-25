//! A host on a subscribed blocklist is refused by every protocol engine of a running server
//! (HTTP forward, HTTP `CONNECT`, SOCKS5), and other hosts still work.

#![cfg(feature = "test-support")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rusty_conduit_engine::blocklist::{BlocklistPolicy, Blocklists};
use rusty_conduit_engine::routing::{RoutingInput, RoutingState};
use rusty_conduit_engine::server::{EngineHandlers, ListenPlan, Server};
use rusty_conduit_engine::test_support::{
    capture_access, connect_through, echo_roundtrip, quiet_logger, spawn_echo,
};
use rusty_conduit_engine::upstream::DialerOptions;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const LISTED: &str = "x.ads.example.com";

/// Answers one request with a 5-byte body and closes the connection.
async fn http_origin() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(s.read_u8().await.unwrap());
        }
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
            .await
            .unwrap();
        s.shutdown().await.unwrap();
    });
    port
}

/// Send `request` to the proxy and read the whole response.
async fn http_exchange(proxy: SocketAddr, request: String) -> String {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    s.read_to_end(&mut response).await.unwrap();
    String::from_utf8_lossy(&response).into_owned()
}

fn get(host: &str, port: u16) -> String {
    format!(
        "GET http://{host}:{port}/ HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
    )
}

async fn socks5_connect(proxy: SocketAddr, host: &str, port: u16) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0u8; 2];
    s.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    s.write_all(&request).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    (s, reply[1])
}

#[tokio::test]
async fn every_engine_refuses_listed_hosts() {
    let lists = Arc::new(Blocklists::new(vec!["ads".into()]).unwrap());
    lists.update(vec![(0, Some(lists.parse("||ads.example.com^")))]);
    let mut input = RoutingInput::default();
    input.blocklists = Some(BlocklistPolicy::all(lists));
    let routing = RoutingState::from_input(&input, DialerOptions::default())
        .unwrap()
        .with_connect_timeout(Duration::from_secs(3))
        .shared();

    let (access, _log) = capture_access().await;
    let handlers = EngineHandlers::from_resolver(routing as _, access, quiet_logger());
    let server = Server::bind(
        ListenPlan::Separate {
            http: Some("127.0.0.1:0".parse().unwrap()),
            socks: Some("127.0.0.1:0".parse().unwrap()),
        },
        Arc::new(handlers),
        quiet_logger(),
    )
    .await
    .unwrap();
    let http = server.local_http_addr().unwrap();
    let socks = server.local_socks_addr().unwrap();
    let token = server.shutdown_token();
    let run = tokio::spawn(server.run());

    // Plain HTTP.
    let refused = http_exchange(http, get(LISTED, 80)).await;
    assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");
    let origin = http_origin().await;
    let served = http_exchange(http, get("localhost", origin)).await;
    assert!(served.starts_with("HTTP/1.1 200 "), "{served}");
    assert!(served.ends_with("hello"), "{served}");

    // CONNECT.
    let refused = http_exchange(
        http,
        format!("CONNECT {LISTED}:443 HTTP/1.1\r\nHost: {LISTED}:443\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");
    let echo = spawn_echo("127.0.0.1:0").await.port();
    let tunnel = connect_through(http, &format!("localhost:{echo}")).await;
    assert_eq!(echo_roundtrip(tunnel, b"ping").await, b"ping");

    // SOCKS5 by name.
    let (_refused, reply) = socks5_connect(socks, LISTED, 443).await;
    assert_eq!(reply, 0x02);
    let (session, reply) = socks5_connect(socks, "localhost", echo).await;
    assert_eq!(reply, 0x00);
    assert_eq!(echo_roundtrip(session, b"pong").await, b"pong");

    token.cancel();
    run.await.unwrap();
}
