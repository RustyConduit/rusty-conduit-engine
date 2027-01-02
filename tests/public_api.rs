//! Builds the `#[non_exhaustive]` types from outside the crate, the way an app has to: a struct
//! literal does not compile here, so a missing constructor shows up as a compile error.

use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rusty_conduit_engine::filter::{access_denied_error, is_access_denied, AccessDenied};
use rusty_conduit_engine::logging::SocksLogRecord;
use rusty_conduit_engine::mitm::PassphraseError;
use rusty_conduit_engine::net::KeepaliveSettings;
use rusty_conduit_engine::reverse::ReverseForward;
use rusty_conduit_engine::router::{FixedClock, LocalTime, RouteRequest, Router};
use rusty_conduit_engine::routing::{
    HostLevels, Inbound, OneOrMany, ProfileConfig, ProfileType, RoutingConfig, RoutingInput,
    RoutingState, RuleConfig,
};
use rusty_conduit_engine::upstream::{is_route_blocked, DialerOptions, RouteBlocked};

/// Constructors used in constants must stay `const`.
const NOON: FixedClock = FixedClock(LocalTime::new(0, 12, 0));
const KEEPALIVE: KeepaliveSettings =
    KeepaliveSettings::new(Duration::from_secs(30), Duration::from_secs(5), 3);

fn addr(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

#[test]
fn plain_values_keep_what_they_are_given() {
    assert_eq!((NOON.0.weekday, NOON.0.minute_of_day), (0, 720));
    assert_eq!(KEEPALIVE.idle, Duration::from_secs(30));
    assert_eq!(KEEPALIVE.interval, Duration::from_secs(5));
    assert_eq!(KEEPALIVE.retries, 3);

    let forward = ReverseForward::new(addr("10.0.0.1:8080"), addr("127.0.0.1:9090"));
    assert_eq!(forward.spec(), "10.0.0.1:8080:127.0.0.1:9090");

    let levels = HostLevels::new(Some(1), None);
    assert_eq!((levels.min, levels.max), (Some(1), None));

    let request = RouteRequest::new(Inbound::Http, "a.example", 443)
        .with_scheme(Some("https"))
        .with_url(Some("https://a.example/x"));
    assert_eq!((request.host, request.port), ("a.example", 443));
    assert_eq!(request.scheme, Some("https"));
    assert_eq!(request.url, Some("https://a.example/x"));
}

#[test]
fn errors_keep_their_kind_and_text() {
    let denied = access_denied_error(AccessDenied::new("not allowed"));
    assert!(is_access_denied(&denied));
    assert_eq!(denied.to_string(), "not allowed");

    let blocked = RouteBlocked::new("ads").into_io();
    assert!(is_route_blocked(&blocked));
    assert_eq!(blocked.to_string(), "route blocked by profile `ads`");

    let err = PassphraseError::new("/run/pass", io::Error::other("gone"));
    assert_eq!(err.path, Path::new("/run/pass"));
    assert_eq!(
        err.to_string(),
        "failed to read passphrase file /run/pass: gone"
    );
}

#[test]
fn a_new_socks_record_is_empty_apart_from_its_arguments() {
    let record = SocksLogRecord::new(
        std::time::UNIX_EPOCH.into(),
        addr("127.0.0.1:1"),
        "socks5",
        "CONNECT",
        "a.example:443",
    );
    assert_eq!(record.proto, "socks5");
    assert_eq!(record.cmd, "CONNECT");
    assert_eq!(record.target, "a.example:443");
    assert!(record.direction.is_none());
    assert!(record.rule.is_empty() && record.profile.is_empty());
    assert!(record.upstream.is_empty() && record.status.is_empty());
    assert_eq!(
        (record.bytes_in, record.bytes_out, record.duration_ms),
        (0, 0, 0)
    );
}

#[test]
fn a_new_rule_matches_only_what_is_set() {
    let mut rule = RuleConfig::new(OneOrMany::One("block".to_string()));
    rule.host = Some(OneOrMany::One("ads.example".to_string()));
    let mut input = RoutingInput::default();
    input.routing.rules.push(rule);
    let router = Router::from_input(&input).unwrap();
    let profile = |host| {
        router
            .route(&RouteRequest::new(Inbound::Http, host, 80))
            .unwrap()
            .profile_label()
    };
    assert_eq!(profile("ads.example"), "block");
    assert_eq!(profile("a.example"), "direct");
}

#[test]
fn with_router_replaces_only_the_router() {
    let mut input = RoutingInput::default();
    input.keepalive = Some(KEEPALIVE);
    let saved = RoutingState::from_input(&input, DialerOptions::default())
        .unwrap()
        .with_generation(7);

    let mut corp = ProfileConfig::of_kind(ProfileType::Http);
    corp.host = Some("10.0.0.2".to_string());
    corp.port = Some(3128);
    input.profiles.insert("corp".to_string(), corp);
    input.routing = RoutingConfig::all_to("corp");
    let state = saved
        .clone()
        .with_router(Router::from_input(&input).unwrap());

    let request = RouteRequest::new(Inbound::Socks, "a.example", 443);
    let label = |s: &RoutingState| s.router.route(&request).unwrap().profile_label();
    assert_eq!(label(&saved), "direct");
    assert_eq!(label(&state), "corp");
    assert!(Arc::ptr_eq(&state.registry, &saved.registry));
    assert_eq!(state.keepalive, Some(KEEPALIVE));
    assert_eq!(state.config_generation, 7);
}
