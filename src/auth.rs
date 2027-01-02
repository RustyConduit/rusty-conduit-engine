//! Optional inbound authentication: one username and password that clients must present
//! before the proxy serves them.
//!
//! Off by default. With an [`InboundAuth`] set ([`EngineHandlers::with_auth`]):
//!
//! - **HTTP**: every forward request and `CONNECT` needs `Proxy-Authorization: Basic`, checked
//!   before anything is parsed, routed, or intercepted. Anything else gets `407` with
//!   `Proxy-Authenticate: Basic`. The header is removed before the request goes on.
//! - **SOCKS5**: only username/password authentication (RFC 1929) is accepted.
//! - **SOCKS4/4a**: refused, because the protocol has no password.
//!
//! The password crosses the client connection in clear text, as both schemes define it: use it
//! on loopback or a trusted network.
//!
//! [`EngineHandlers::with_auth`]: crate::server::EngineHandlers::with_auth

use std::fmt;
use std::hint::black_box;
use std::sync::Arc;

use crate::secret::Secret;
use base64::Engine;
use http::header::PROXY_AUTHORIZATION;
use http::HeaderMap;
use zeroize::Zeroizing;

/// Longest accepted username or password, in bytes (the RFC 1929 limit).
pub(crate) const MAX_CREDENTIAL_LEN: usize = 255;

/// The `Proxy-Authenticate` value sent with a `407`.
pub(crate) const PROXY_AUTHENTICATE_BASIC: &str = "Basic realm=\"RustyConduit\"";

/// Credentials that no client could present, or that would protect nothing. The message never
/// contains them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InboundAuthError {
    #[error("the {0} is empty")]
    Empty(&'static str),
    #[error("the {0} is longer than {MAX_CREDENTIAL_LEN} bytes")]
    TooLong(&'static str),
    #[error("the {0} contains a control character")]
    ControlCharacter(&'static str),
    #[error("the username contains a colon, which HTTP Basic authentication cannot carry")]
    ColonInUsername,
}

struct Credentials {
    username: Zeroizing<String>,
    password: Secret,
}

/// The credentials inbound clients must present. Cheap to clone; wiped from memory with the
/// last clone. `Debug` redacts the password.
#[derive(Clone)]
pub struct InboundAuth {
    credentials: Arc<Credentials>,
}

impl fmt::Debug for InboundAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundAuth")
            .field("username", &self.credentials.username.as_str())
            .field("password", &"<redacted>")
            .finish()
    }
}

impl InboundAuth {
    /// Require `username` and `password`. Both must be 1 to 255 bytes without control
    /// characters, and the username must not contain `:`, so that HTTP and SOCKS5 clients can
    /// send them alike.
    pub fn new(
        username: impl Into<String>,
        password: impl Into<Secret>,
    ) -> Result<Self, InboundAuthError> {
        let username = Zeroizing::new(username.into());
        let password: Secret = password.into();
        for (what, value) in [
            ("username", username.as_str()),
            ("password", password.expose()),
        ] {
            if value.is_empty() {
                return Err(InboundAuthError::Empty(what));
            }
            if value.len() > MAX_CREDENTIAL_LEN {
                return Err(InboundAuthError::TooLong(what));
            }
            if value.chars().any(char::is_control) {
                return Err(InboundAuthError::ControlCharacter(what));
            }
        }
        if username.contains(':') {
            return Err(InboundAuthError::ColonInUsername);
        }
        Ok(Self {
            credentials: Arc::new(Credentials { username, password }),
        })
    }

    /// The username clients must present.
    pub fn username(&self) -> &str {
        &self.credentials.username
    }

    /// Whether `username` and `password` are the configured ones. Both are always compared in
    /// full, so the time taken says nothing about which one is wrong, or where.
    pub fn verify(&self, username: &[u8], password: &[u8]) -> bool {
        let user_ok = constant_time_eq(self.credentials.username.as_bytes(), username);
        let pass_ok = constant_time_eq(self.credentials.password.expose().as_bytes(), password);
        black_box(user_ok) & black_box(pass_ok)
    }

    /// Whether `headers` hold exactly one `Proxy-Authorization`, with the right Basic
    /// credentials.
    pub(crate) fn verify_headers(&self, headers: &HeaderMap) -> bool {
        let mut values = headers.get_all(PROXY_AUTHORIZATION).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return false;
        };
        self.verify_basic(value.as_bytes())
    }

    /// Check a `Basic <base64(username:password)>` value.
    fn verify_basic(&self, value: &[u8]) -> bool {
        let Some(space) = value.iter().position(|b| *b == b' ') else {
            return false;
        };
        let (scheme, token) = value.split_at(space);
        if !scheme.eq_ignore_ascii_case(b"basic") {
            return false;
        }
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(token.trim_ascii())
        else {
            return false;
        };
        let decoded = Zeroizing::new(decoded);
        let Some(colon) = decoded.iter().position(|b| *b == b':') else {
            return false;
        };
        self.verify(&decoded[..colon], &decoded[colon + 1..])
    }
}

/// Compare `expected` (at most [`MAX_CREDENTIAL_LEN`] bytes) with `given` in a fixed number of
/// steps, whatever their lengths and wherever they differ.
fn constant_time_eq(expected: &[u8], given: &[u8]) -> bool {
    debug_assert!(expected.len() <= MAX_CREDENTIAL_LEN);
    let mut diff = expected.len() ^ given.len();
    for i in 0..MAX_CREDENTIAL_LEN {
        let e = expected.get(i).copied().unwrap_or(0);
        let g = given.get(i).copied().unwrap_or(0);
        diff |= usize::from(black_box(e ^ g));
    }
    black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn auth() -> InboundAuth {
        InboundAuth::new("alice", "s3cret:pw").unwrap()
    }

    fn basic(credentials: &str) -> String {
        let token = base64::engine::general_purpose::STANDARD.encode(credentials);
        format!("Basic {token}")
    }

    #[test]
    fn constant_time_eq_agrees_with_eq() {
        let long = [b'a'; MAX_CREDENTIAL_LEN];
        let longer = [b'a'; MAX_CREDENTIAL_LEN + 1];
        // The zero byte is what missing positions are compared as.
        let values: [&[u8]; 8] = [b"", b"a", b"b", b"ab", b"a\0", b"\0", &long, &longer];
        for e in values.iter().filter(|e| e.len() <= MAX_CREDENTIAL_LEN) {
            for g in values {
                assert_eq!(constant_time_eq(e, g), *e == g, "{e:?} {g:?}");
            }
        }
    }

    #[test]
    fn verify_needs_both_values() {
        let a = auth();
        assert!(a.verify(b"alice", b"s3cret:pw"));
        for (u, p) in [
            ("alice", "wrong"),
            ("bob", "s3cret:pw"),
            ("alice", ""),
            ("", ""),
            ("alice", "s3cret:pw "),
            ("Alice", "s3cret:pw"),
        ] {
            assert!(!a.verify(u.as_bytes(), p.as_bytes()), "{u:?} {p:?}");
        }
    }

    #[test]
    fn basic_header_is_checked_strictly() {
        let a = auth();
        let check = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(PROXY_AUTHORIZATION, HeaderValue::from_str(v).unwrap());
            }
            a.verify_headers(&h)
        };
        let good = basic("alice:s3cret:pw");
        assert!(check(&[&good]));
        assert!(check(&[&good.replacen("Basic", "bAsIc", 1)]));
        assert!(check(&[&good.replacen(' ', "  ", 1)]));
        assert!(!check(&[]));
        assert!(!check(&[&good, &good]), "a repeated header is ambiguous");
        for bad in [
            "",
            "Basic",
            "Basic ",
            "Basic !!!",
            "Bearer abc",
            &good.replacen("Basic", "Digest", 1),
            &good.replacen("Basic ", "Basic", 1),
            &basic("alice"),
            &basic("alice:wrong"),
            &basic(":"),
        ] {
            assert!(!check(&[bad]), "{bad:?}");
        }
    }

    #[test]
    fn unusable_credentials_are_refused_without_being_quoted() {
        let long = "x".repeat(MAX_CREDENTIAL_LEN + 1);
        for (u, p, want) in [
            ("", "pw", InboundAuthError::Empty("username")),
            ("user", "", InboundAuthError::Empty("password")),
            (&*long, "pw", InboundAuthError::TooLong("username")),
            ("user", &*long, InboundAuthError::TooLong("password")),
            ("us:er", "pw", InboundAuthError::ColonInUsername),
            (
                "user",
                "topsecret\n",
                InboundAuthError::ControlCharacter("password"),
            ),
        ] {
            let err = InboundAuth::new(u, p).unwrap_err();
            assert_eq!(err, want);
            assert!(!err.to_string().contains("topsecret"));
        }
        let max = "x".repeat(MAX_CREDENTIAL_LEN);
        assert!(InboundAuth::new(max.clone(), max).is_ok());
    }

    #[test]
    fn debug_redacts_the_password() {
        let debug = format!("{:?}", auth());
        assert!(debug.contains("alice"), "{debug}");
        assert!(!debug.contains("s3cret"), "{debug}");
    }
}
