//! What a right's records name it by.

use std::fmt;

use super::{Encoder, JournalParams};
use crate::id::Epoch;

/// What a right's pings name it by: an anonymous right's nullifier, or a
/// wallet right's [`wallet_id`].
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct RightId(pub [u8; 32]);

impl fmt::Debug for RightId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RightId(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}

/// An anonymous right's nullifier: the same for one slot all day, and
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

/// A wallet right's identity, in the place of a nullifier:
///
/// ```text
/// keccak256("singula-wallet-right-v1" ‖ chainId ‖ domain ‖ token ‖ slot (u32) ‖ window)
/// ```
///
/// One slot has one identity a day, whichever device's key it delegated, so
/// every device on the slot shares the day's cap.
#[must_use]
pub fn wallet_id(params: JournalParams, token: u64, slot: u32, window: Epoch) -> RightId {
    let mut e = Encoder::tagged("singula-wallet-right-v1");
    e.params(params).u64(token).u32(slot).u64(window.0);
    RightId(e.keccak())
}
