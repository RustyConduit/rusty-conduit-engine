//! Plain HTTP forward proxy (RFC 9110) over the Auto Switch router, streaming with zero
//! caching.
//!
//! For each absolute-form request (`GET http://host[:port]/path HTTP/1.1`):
//! 1. the target is routed with `scheme = Some("http")` and the full URL,
//! 2. hop-by-hop headers are stripped (see [`strip_hop_by_hop`]),
//! 3. the decision's failover chain is dialed (fresh connection, no pooling, no DNS cache):
//!    * an `http` / `https` upstream proxy is connected to **itself** (TCP, plus TLS for
//!      `https`) and the request is forwarded in **absolute-form**
//!      (`GET http://host:port/path HTTP/1.1`) with `Proxy-Authorization` when configured —
//!      never `CONNECT host:80`;
//!    * `direct`, `socks5`, and `socks4a` dial a tunnel to the target through their
//!      [`UpstreamDialer`] and the request is sent in **origin-form** (`GET /path`);
//!    * `block` (or a filter denial) answers `403 Forbidden`,
//! 4. request and response bodies are streamed frame by frame (never buffered in full),
//! 5. one access record (`proto=http`, `mitm=false`, `rule`, `profile`, `upstream`) is
//!    emitted when the response body ends.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;

use super::error_page::page_target;
use super::{dial_error_status, failed_route, CountingBody, ProxyBody, RequestCtx};
use crate::logging::{log_debug, strip_userinfo};
use crate::router::{ResolvedTarget, RouteRequest};
use crate::routing::{resolve_route_async, Inbound};
use crate::server::RoutingState;
use crate::upstream::{
    is_non_canonical_ipv4, DialFuture, FailoverDialer, HttpConnectDialer, UpstreamDialer,
    UpstreamError,
};

/// Fixed hop-by-hop headers removed in both directions (RFC 9110 §7.6.1 plus the legacy
/// `Proxy-Connection`, `Keep-Alive`, and `Upgrade`, which plain forwarding does not support).
const HOP_BY_HOP: [&str; 10] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
];

/// Remove hop-by-hop headers: every header named in `Connection` / `Proxy-Connection`,
/// then the fixed `HOP_BY_HOP` set.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = [
        header::CONNECTION,
        HeaderName::from_static("proxy-connection"),
    ]
    .iter()
    .flat_map(|h| headers.get_all(h))
    .filter_map(|v| v.to_str().ok())
    .flat_map(|v| v.split(','))
    .filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok())
    .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Upstream target derived from an absolute-form request URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardTarget {
    pub host: String,
    pub port: u16,
    /// Value for the upstream `Host` header (authority without userinfo).
    pub host_header: String,
    /// Origin-form URI (`/path?query`).
    pub origin: Uri,
}

impl ForwardTarget {
    /// Absolute-form URI without userinfo (`http://host[:port]/path?query`), used both as
    /// the routing URL and as the request target sent to `http` / `https` upstream proxies.
    pub fn absolute(&self) -> String {
        format!("http://{}{}", self.host_header, self.origin)
    }
}

/// Validate an absolute-form `http://` URI and derive the upstream target.
pub fn parse_target(uri: &Uri) -> Result<ForwardTarget, &'static str> {
    match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("http") => {}
        Some(_) => return Err("only http:// URIs can be forwarded (use CONNECT for https)"),
        None => return Err("proxy requests must use an absolute-form http:// URI"),
    }
    let authority = uri.authority().ok_or("missing host in request URI")?;
    let host = authority.host();
    if host.is_empty() {
        return Err("missing host in request URI");
    }
    let port = authority.port_u16().unwrap_or(80);
    if port == 0 {
        return Err("invalid port in request URI");
    }
    let host_header = authority
        .as_str()
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_, h)| h)
        .to_string();
    let origin = uri
        .path_and_query()
        .map_or("/", |pq| pq.as_str())
        .parse::<Uri>()
        .map_err(|_| "invalid request path")?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    if is_non_canonical_ipv4(&host) {
        return Err("IPv4 address in request URI must be four decimal octets");
    }
    Ok(ForwardTarget {
        host,
        port,
        host_header,
        origin,
    })
}

/// Connects to an `http` / `https` upstream proxy itself (no `CONNECT`), so the request can
/// be forwarded to it in absolute-form. The target host/port are carried by the request.
struct ProxyEndpointDialer(HttpConnectDialer);

impl UpstreamDialer for ProxyEndpointDialer {
    fn connect(&self, _host: &str, _port: u16, timeout: Duration) -> DialFuture<'_> {
        Box::pin(self.0.connect_proxy(timeout))
    }

    fn redacted_upstream(&self) -> String {
        self.0.redacted_upstream()
    }
}

/// Build the failover chain for a plain HTTP request: `http` / `https` profiles registered
/// as forward proxies connect to the proxy itself; everything else uses its tunnel dialer.
pub fn forward_chain(
    state: &RoutingState,
    targets: &[ResolvedTarget],
) -> Result<FailoverDialer, UpstreamError> {
    let mut entries: Vec<(String, Arc<dyn UpstreamDialer>)> = Vec::with_capacity(targets.len());
    for t in targets {
        let dialer: Arc<dyn UpstreamDialer> = match state.forward_proxies.get(&t.profile) {
            Some(proxy) => Arc::new(ProxyEndpointDialer(proxy.clone())),
            None => state
                .registry
                .get(&t.profile)
                .cloned()
                .ok_or_else(|| UpstreamError::UnknownProfile(t.profile.clone()))?,
        };
        entries.push((t.profile.clone(), dialer));
    }
    Ok(FailoverDialer::new(entries))
}

/// Forward one plain HTTP request upstream and stream the response back.
pub(crate) async fn handle(ctx: &RequestCtx, req: Request<Incoming>) -> Response<ProxyBody> {
    let logged = strip_userinfo(&req.uri().to_string()).into_owned();
    let mut guard = ctx.access_guard("http", false, req.method().as_str(), logged);
    let logger = &ctx.proxy.logger;

    let target = match parse_target(req.uri()) {
        Ok(t) => t,
        Err(msg) => {
            guard.set_status(StatusCode::BAD_REQUEST);
            log_debug!(logger, "rejected request from {}: {msg}", ctx.peer);
            let target = req.uri().authority().and_then(|a| page_target(a.as_str()));
            return ctx.error(StatusCode::BAD_REQUEST, msg, target);
        }
    };
    let absolute = target.absolute();
    let page = Some(target.host_header.as_str());

    let state = Arc::clone(&ctx.state);
    let route_req = RouteRequest {
        inbound: Inbound::Http,
        host: &target.host,
        port: target.port,
        scheme: Some("http"),
        url: Some(&absolute),
    };
    let decision = match resolve_route_async(&ctx.route, &route_req, state.connect_timeout).await {
        Ok(d) => d,
        Err(denied) => {
            guard.set_status(StatusCode::FORBIDDEN);
            logger.info(format!(
                "request {absolute} from {} denied by filter: {denied}",
                ctx.peer
            ));
            return ctx.error(StatusCode::FORBIDDEN, "destination not allowed", page);
        }
    };
    let rule = decision.rule_label().to_string();
    let chain = match forward_chain(&state, &decision.targets) {
        Ok(c) => c.with_logger(logger.clone()),
        Err(e) => {
            let (profile, upstream) = failed_route(&state, &decision);
            guard.track(
                &state.counters,
                &rule,
                &RoutingState::counted_profile(&decision, None),
            );
            guard.set_route(&rule, profile, upstream);
            guard.set_status(StatusCode::BAD_GATEWAY);
            logger.error(format!("request {absolute}: {e}"));
            return ctx.error(StatusCode::BAD_GATEWAY, "upstream not configured", page);
        }
    };

    let (mut parts, body) = req.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    parts.version = Version::HTTP_11;
    match HeaderValue::from_str(&target.host_header) {
        Ok(v) => {
            parts.headers.insert(header::HOST, v);
        }
        Err(_) => {
            guard.set_status(StatusCode::BAD_REQUEST);
            return ctx.error(StatusCode::BAD_REQUEST, "invalid host", page);
        }
    }

    let outcome = match chain
        .dial(&target.host, target.port, state.connect_timeout)
        .await
    {
        Ok(o) => o,
        Err(e) => {
            let status = dial_error_status(&e);
            let (profile, upstream) = failed_route(&state, &decision);
            if status == StatusCode::FORBIDDEN {
                logger.info(format!(
                    "request {absolute} blocked: rule={rule} profile={profile} upstream={upstream}"
                ));
            } else {
                logger.error(format!(
                    "request {absolute} failed: rule={rule} profile={profile} \
                     upstream={upstream} error={e}"
                ));
            }
            guard.track(
                &state.counters,
                &rule,
                &RoutingState::counted_profile(&decision, None),
            );
            guard.set_route(&rule, profile, upstream);
            guard.set_status(status);
            return ctx.error(status, "upstream connection failed", page);
        }
    };
    let profile = decision
        .targets
        .get(outcome.attempt)
        .map(|t| t.label())
        .unwrap_or_else(|| outcome.profile.clone());
    let upstream = outcome.upstream.clone();

    // Absolute-form to an HTTP(S) upstream proxy; origin-form over a tunnel otherwise.
    match state.forward_proxies.get(&outcome.profile) {
        Some(proxy) => {
            parts.uri = match absolute.parse::<Uri>() {
                Ok(u) => u,
                Err(_) => {
                    guard.set_status(StatusCode::BAD_REQUEST);
                    return ctx.error(StatusCode::BAD_REQUEST, "invalid request URI", page);
                }
            };
            if let Some(auth) = proxy
                .proxy_authorization()
                .and_then(|a| HeaderValue::from_str(a).ok())
            {
                parts.headers.insert(header::PROXY_AUTHORIZATION, auth);
            }
        }
        None => parts.uri = target.origin.clone(),
    }
    log_debug!(
        logger,
        "{} {absolute} from {}: rule={rule} profile={profile} upstream={upstream}",
        parts.method,
        ctx.peer
    );
    guard.track(
        &state.counters,
        &rule,
        &RoutingState::counted_profile(&decision, Some(outcome.attempt)),
    );
    guard.set_route(&rule, profile, upstream.clone());
    let upstream_req = Request::from_parts(parts, CountingBody::new(body, guard.bytes_in(), None));

    let (mut sender, conn) =
        match hyper::client::conn::http1::handshake(TokioIo::new(outcome.stream)).await {
            Ok(pair) => pair,
            Err(e) => {
                guard.set_status(StatusCode::BAD_GATEWAY);
                logger.error(format!(
                    "upstream handshake for {absolute} via {upstream} failed: {e}"
                ));
                return ctx.error(StatusCode::BAD_GATEWAY, "upstream handshake failed", page);
            }
        };
    let shutdown = ctx.shutdown.clone();
    let conn_logger = logger.clone();
    ctx.tasks.spawn(async move {
        tokio::select! {
            res = conn => {
                if let Err(e) = res {
                    log_debug!(conn_logger, "upstream connection error: {e}");
                }
            }
            () = shutdown.cancelled() => {}
        }
    });

    let resp = match sender.send_request(upstream_req).await {
        Ok(r) => r,
        Err(e) => {
            guard.set_status(StatusCode::BAD_GATEWAY);
            logger.error(format!(
                "upstream request {absolute} via {upstream} failed: {e}"
            ));
            return ctx.error(StatusCode::BAD_GATEWAY, "upstream request failed", page);
        }
    };
    // One request per upstream connection: dropping the sender lets the driver finish.
    drop(sender);

    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    guard.set_status(parts.status);
    let bytes_out = guard.bytes_out();
    let body = CountingBody::new(body, Arc::clone(&bytes_out), Some(guard)).boxed();
    Response::from_parts(parts, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_target_rewrites_to_origin_form() {
        let t = parse_target(&"http://user:pw@example.com:8080/a/b?q=1".parse().unwrap()).unwrap();
        assert_eq!(
            (
                t.host.as_str(),
                t.port,
                t.host_header.as_str(),
                t.origin.to_string().as_str()
            ),
            ("example.com", 8080, "example.com:8080", "/a/b?q=1")
        );
        assert_eq!(t.absolute(), "http://example.com:8080/a/b?q=1");
        let t = parse_target(&"http://example.com".parse().unwrap()).unwrap();
        assert_eq!((t.port, t.origin.to_string().as_str()), (80, "/"));
        assert_eq!(t.absolute(), "http://example.com/");
        let t = parse_target(&"http://[::1]:81/x".parse().unwrap()).unwrap();
        assert_eq!(
            (t.host.as_str(), t.host_header.as_str()),
            ("::1", "[::1]:81")
        );
        assert!(parse_target(&"/relative".parse().unwrap()).is_err());
        assert!(parse_target(&"https://example.com/".parse().unwrap()).is_err());
    }

    #[test]
    fn parse_target_rejects_non_canonical_ipv4() {
        use crate::upstream::{CANONICAL_HOSTS, NON_CANONICAL_IPV4};
        let parse = |host: &str| parse_target(&format!("http://{host}:80/").parse().unwrap());
        for host in NON_CANONICAL_IPV4 {
            assert!(parse(host).unwrap_err().contains("IPv4"), "{host}");
        }
        for host in CANONICAL_HOSTS {
            assert_eq!(parse(host).unwrap().host, host.trim_matches(['[', ']']));
        }
    }

    #[tokio::test]
    async fn access_records_never_carry_userinfo() {
        use crate::http::HttpProxy;
        use crate::logging::{AccessLogConfig, AccessLogger, AccessRecord};
        use crate::logging::{LogFormat, LogLevel, Logger};
        use crate::routing::{RoutingInput, PROFILE_BLOCK};
        use crate::server::Connection;
        use crate::upstream::DialerOptions;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_util::sync::CancellationToken;

        let logger = Logger::with_writer(LogLevel::Quiet, Box::new(std::io::sink()));
        let (tx, mut records) = tokio::sync::mpsc::unbounded_channel();
        let access = AccessLogger::start(
            AccessLogConfig::new(LogLevel::Quiet, LogFormat::Text, None, None),
            logger.clone(),
        )
        .await
        .unwrap()
        .with_channel(tx);
        let mut input = RoutingInput::default();
        input.routing.default = crate::routing::OneOrMany::One(PROFILE_BLOCK.into());
        let routing = RoutingState::from_input(&input, DialerOptions::default())
            .unwrap()
            .shared();
        let proxy = HttpProxy::new(routing, access, logger);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local = listener.local_addr().unwrap();

        // Routed (and blocked), refused by `parse_target`, and a refused `CONNECT`.
        for (request, status, target) in [
            (
                "GET http://user:pass@example.test:8080/a?b=c@d",
                "403",
                "http://example.test:8080/a?b=c@d",
            ),
            (
                "GET https://user:pass@example.test/a",
                "400",
                "https://example.test/a",
            ),
            (
                "CONNECT user:pass@example.test:443",
                "400",
                "example.test:443",
            ),
        ] {
            let mut client = TcpStream::connect(local).await.unwrap();
            let (stream, peer) = listener.accept().await.unwrap();
            let proxy = proxy.clone();
            let serve = tokio::spawn(async move {
                let shutdown = CancellationToken::new();
                proxy
                    .serve(Connection {
                        stream,
                        peer,
                        local,
                        shutdown,
                    })
                    .await;
            });
            client
                .write_all(
                    format!("{request} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
            let mut answer = String::new();
            client.read_to_string(&mut answer).await.unwrap();
            assert!(
                answer.starts_with(&format!("HTTP/1.1 {status}")),
                "{answer}"
            );
            assert!(!answer.contains("user:pass"), "{answer}");
            serve.await.unwrap();
            let AccessRecord::Http(record) = records.recv().await.unwrap() else {
                panic!("expected an HTTP record");
            };
            assert_eq!(record.target, target, "{request}");
        }
    }

    #[test]
    fn strips_connection_listed_and_fixed_hop_by_hop_headers() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("connection", "keep-alive, X-Custom-Hop"),
            ("proxy-connection", "x-legacy"),
            ("x-custom-hop", "1"),
            ("x-legacy", "1"),
            ("keep-alive", "timeout=5"),
            ("proxy-authorization", "Basic abc"),
            ("proxy-authenticate", "Basic"),
            ("te", "trailers"),
            ("trailer", "x-t"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("x-keep", "1"),
            ("content-length", "3"),
        ] {
            h.append(k, HeaderValue::from_static(v));
        }
        strip_hop_by_hop(&mut h);
        let mut left: Vec<&str> = h.keys().map(|k| k.as_str()).collect();
        left.sort_unstable();
        assert_eq!(left, ["content-length", "x-keep"]);
    }
}
