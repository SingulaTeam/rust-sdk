//! The digest a session's own key signs to end it.
//!
//! The Control Plane rebuilds the digest from the fields it receives and
//! checks the signature over its own copy, so this must agree with it byte
//! for byte. It begins with a domain tag that names what is being signed and
//! its version, so a signature over it can never be presented as anything
//! else. The vector in its example is pinned on the Control Plane too
//! (`end_digest_test.go`).

use std::fmt;

use sha3::{Digest as _, Keccak256};

use crate::id::{SessionId, UnixTime};

/// A 32-byte Keccak-256 digest, the message a [`CheckpointKey`] signs.
///
/// [`CheckpointKey`]: crate::CheckpointKey
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Digest([u8; 32]);

impl Digest {
    /// The digest's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl From<[u8; 32]> for Digest {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Digest {
    /// Lowercase hex, without a `0x` prefix.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl fmt::Debug for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Digest({self})")
    }
}

/// The end of a session, signed by that session's key.
///
/// How a client on a right ends its session early: nothing else ties it to
/// the session across calls. Ending it closes the session on its node at
/// once, rather than once its pings stop.
///
/// # Wire format
///
/// ```text
/// keccak256( "singula-end-v1"
///          ‖ session id      (36 ASCII bytes)
///          ‖ bytes up        (u64, big-endian)
///          ‖ bytes down      (u64, big-endian)
///          ‖ timestamp       (i64, big-endian, Unix seconds) )
/// ```
///
/// # Examples
///
/// ```
/// # use singula::{Ending, SessionId, UnixTime};
/// let session: SessionId = "8f14e45f-ceea-467f-a8d5-1a2b3c4d5e6f".parse()?;
/// let digest = Ending {
///     session: &session,
///     up: 1_000,
///     down: 2_000,
///     timestamp: UnixTime(1_760_000_000),
/// }
/// .digest();
/// assert_eq!(
///     digest.to_string(),
///     "1f9cf97a504bc1850b4823ee9ba1a1e93faeb9966622052f71c9881ece793f08",
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ending<'a> {
    /// The session that ends.
    pub session: &'a SessionId,
    /// Bytes sent over the whole session.
    pub up: u64,
    /// Bytes received over the whole session.
    pub down: u64,
    /// When the end was signed.
    pub timestamp: UnixTime,
}

impl Ending<'_> {
    const DOMAIN: &'static [u8] = b"singula-end-v1";

    /// The digest to sign.
    #[must_use]
    pub fn digest(&self) -> Digest {
        let mut h = Keccak256::new();
        h.update(Self::DOMAIN);
        h.update(self.session.as_str());
        h.update(self.up.to_be_bytes());
        h.update(self.down.to_be_bytes());
        h.update(self.timestamp.0.to_be_bytes());
        Digest(h.finalize().into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session() -> SessionId {
        "8f14e45f-ceea-467f-a8d5-1a2b3c4d5e6f"
            .parse()
            .expect("a canonical session id")
    }

    #[test]
    fn every_field_of_an_end_is_signed() {
        let s = session();
        let base = Ending {
            session: &s,
            up: 10,
            down: 20,
            timestamp: UnixTime(1_760_000_000),
        };
        let other: SessionId = "8f14e45f-ceea-467f-a8d5-1a2b3c4d5e70"
            .parse()
            .expect("a canonical session id");
        let variants = [
            Ending { up: 11, ..base },
            Ending { down: 21, ..base },
            Ending {
                timestamp: UnixTime(1),
                ..base
            },
            Ending {
                session: &other,
                ..base
            },
        ];
        for v in variants {
            assert_ne!(v.digest(), base.digest(), "{v:?}");
        }
    }
}
