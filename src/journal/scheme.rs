//! The signature scheme of a right's key, and keys and signatures that name
//! theirs.

use std::fmt;

/// The signature scheme of a right's key.
///
/// Records carry it in front of every key and every signature by one, so a
/// later scheme, a post-quantum one say, is a new value here and not a new
/// record format. A right key lives one day, so a scheme only has to hold
/// while that day is open and settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
#[non_exhaustive]
pub enum KeyScheme {
    /// Ed25519 (RFC 8032), pure: the key signs the message itself.
    Ed25519 = 1,
}

impl KeyScheme {
    /// The byte records write for it.
    #[must_use]
    pub const fn tag(self) -> u8 {
        self as u8
    }
}

/// A right's public key, as records write it: the scheme's tag, then the
/// key.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RightPublicKey {
    /// An Ed25519 public key, 32 bytes.
    Ed25519([u8; 32]),
}

impl RightPublicKey {
    /// Its scheme.
    #[must_use]
    pub const fn scheme(&self) -> KeyScheme {
        match self {
            Self::Ed25519(_) => KeyScheme::Ed25519,
        }
    }

    /// The key without its scheme.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(k) => k,
        }
    }

    /// `u8 scheme ‖ key`: what records and the proof's message carry.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![self.scheme().tag()];
        out.extend_from_slice(self.as_bytes());
        out
    }
}

impl fmt::Debug for RightPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RightPublicKey::{:?}(", self.scheme())?;
        self.as_bytes()
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}

/// A signature by a right's key, as records write it: the scheme's tag,
/// then the signature.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RightSignature {
    /// An Ed25519 signature, 64 bytes.
    Ed25519([u8; 64]),
}

impl RightSignature {
    /// Its scheme.
    #[must_use]
    pub const fn scheme(&self) -> KeyScheme {
        match self {
            Self::Ed25519(_) => KeyScheme::Ed25519,
        }
    }

    /// The signature without its scheme.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Ed25519(s) => s,
        }
    }
}

impl fmt::Debug for RightSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RightSignature::{:?}(", self.scheme())?;
        self.as_bytes()
            .iter()
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}
