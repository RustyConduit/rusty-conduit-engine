//! [`Secret`]: a password or passphrase that is hard to leak by accident.

use std::fmt;
use std::hint::black_box;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// A password or passphrase. Its memory is wiped when it is dropped, `Debug` prints
/// `"<redacted>"`, there is no `Display`, and comparing two secrets does not stop at the first
/// difference. Only [`Secret::expose`] gives the text.
///
/// Serde reads and writes it as a plain string, so a config file holds the secret itself.
///
/// ```
/// use rusty_conduit_engine::secret::Secret;
///
/// let password = Secret::from("hunter2");
/// assert_eq!(format!("{password:?}"), "\"<redacted>\"");
/// assert_eq!(password.expose(), "hunter2");
/// ```
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// The secret text. Do not log it or keep a copy of it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for Secret {
    fn from(text: String) -> Self {
        Self(Zeroizing::new(text))
    }
}

impl From<&str> for Secret {
    fn from(text: &str) -> Self {
        Self::from(text.to_owned())
    }
}

impl From<Zeroizing<String>> for Secret {
    fn from(text: Zeroizing<String>) -> Self {
        Self(text)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt("<redacted>", f)
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        let mut diff = a.len() ^ b.len();
        for i in 0..a.len().max(b.len()) {
            let x = a.get(i).copied().unwrap_or(0);
            let y = b.get(i).copied().unwrap_or(0);
            diff |= usize::from(black_box(x ^ y));
        }
        black_box(diff) == 0
    }
}

impl Eq for Secret {}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.expose())
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_text() {
        let secret = Some(Secret::from("canary"));
        assert_eq!(format!("{secret:?}"), "Some(\"<redacted>\")");
        assert!(!format!("{secret:#?}").contains("canary"));
    }

    #[test]
    fn equality_is_that_of_the_text() {
        // The zero byte is what missing positions are compared as.
        let values = ["", "a", "b", "ab", "a\0", "\0"];
        for a in values {
            for b in values {
                assert_eq!(Secret::from(a) == Secret::from(b), a == b, "{a:?} {b:?}");
            }
        }
    }

    #[test]
    fn serde_uses_a_plain_string() {
        let secret: Secret = serde_json::from_str("\"pa\\\"ss\"").unwrap();
        assert_eq!(secret.expose(), "pa\"ss");
        assert_eq!(serde_json::to_string(&secret).unwrap(), "\"pa\\\"ss\"");
        assert!(serde_json::from_str::<Secret>("5").is_err());
    }
}
