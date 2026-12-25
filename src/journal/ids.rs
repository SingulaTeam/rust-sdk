//! What a right's records name it by.

use std::fmt;

use crate::id::Epoch;

/// What a right's pings name it by: its [`Nullifier`]'s bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RightId(pub [u8; 32]);

impl fmt::Debug for RightId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RightId(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}

/// A right's nullifier: the same for one slot all day, and
/// different every day, so it names the slot's day and nothing that links
/// two days.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nullifier(pub [u8; 32]);

impl fmt::Debug for Nullifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Nullifier(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}

/// The scope tag of a right: `3`, apart from every other scope a
/// subscriber's identity proves under, so no other proof passes for one.
const RIGHT_DOMAIN: u8 = 3;

/// The scope a right for `window` is proved under, as 32 bytes big-endian:
/// `3 << 128 | window << 64`. One identity — one slot — has exactly one
/// nullifier per window.
#[must_use]
pub fn right_scope(window: Epoch) -> [u8; 32] {
    let mut be = [0; 32];
    be[15] = RIGHT_DOMAIN;
    be[16..24].copy_from_slice(&window.0.to_be_bytes());
    be
}
