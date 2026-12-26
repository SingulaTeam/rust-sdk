//! A slot's day, proved anonymously.

use super::key::PublicKey;
use super::{Encoder, Kind, Nullifier, RightId, SCHEME_P256, keccak, right_scope};
use crate::id::Epoch;

/// The message a right is proved with, binding its key and its tag
/// commitment into the proof:
///
/// ```text
/// keccak256("singula-right-v4" ‖ scope ‖ u8 2 ‖ x ‖ y ‖ tagCommit) >> 8
/// ```
///
/// as 32 bytes big-endian, with `scope` [`right_scope`] and 2 naming P-256.
///
/// # Security
///
/// The message is a public input of the proof, so nobody can take a
/// client's proof and attach a key or a tag key of their own.
#[must_use]
pub fn right_message(window: Epoch, key: &PublicKey, tag_commit: &[u8; 32]) -> [u8; 32] {
    let hash = keccak(&[
        b"singula-right-v4",
        &right_scope(window),
        &[SCHEME_P256],
        key.x(),
        key.y(),
        tag_commit,
    ]);
    // Shifted right by one byte, so the value fits the proof's field.
    let mut out = [0; 32];
    out[1..].copy_from_slice(&hash[..31]);
    out
}

/// A slot's day, proved anonymously: a `SingulaRight` proof that a live
/// subscriber leaf under the registry's root `root` delegated the window to
/// `key`, with tag commitment `tag_commit`; see [`right_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Right {
    /// The day.
    pub window: Epoch,
    /// The proof's nullifier, which is also the right's [`RightId`].
    pub nullifier: Nullifier,
    /// The subscriber registry's root the proof was made against, a field
    /// element, 32 bytes big-endian.
    pub root: [u8; 32],
    /// The right key.
    pub key: PublicKey,
    /// The right's [`TagKey::commit`](super::TagKey::commit).
    pub tag_commit: [u8; 32],
    /// The Groth16 proof, in Ethereum calldata order.
    pub points: [[u8; 32]; 8],
}

impl Right {
    /// A right from its parts: a proof made for its window, key and tag
    /// commitment, against the registry's root `root`.
    #[must_use]
    pub const fn new(
        window: Epoch,
        nullifier: Nullifier,
        root: [u8; 32],
        key: PublicKey,
        tag_commit: [u8; 32],
        points: [[u8; 32]; 8],
    ) -> Self {
        Self {
            window,
            nullifier,
            root,
            key,
            tag_commit,
            points,
        }
    }

    /// What its pings name it by: its nullifier.
    #[must_use]
    pub const fn id(&self) -> RightId {
        RightId(self.nullifier.0)
    }

    /// The length of [`encode`](Self::encode)'s record.
    #[cfg(feature = "client")]
    const LEN: usize = 1 + 8 + 13 * 32;

    /// The right a record of [`encode`](Self::encode)'s holds; `None` if it
    /// is none.
    #[cfg(feature = "client")]
    pub(crate) fn decode(record: &[u8]) -> Option<Self> {
        let record: &[u8; Self::LEN] = record.try_into().ok()?;
        let (kind, rest) = record.split_first()?;
        let (window, words) = rest.split_first_chunk::<8>()?;
        if *kind != Kind::Right as u8 {
            return None;
        }
        let word = |i: usize| -> [u8; 32] {
            let mut word = [0; 32];
            word.copy_from_slice(&words[i * 32..(i + 1) * 32]);
            word
        };
        Some(Self {
            window: Epoch(u64::from_be_bytes(*window)),
            nullifier: Nullifier(word(0)),
            root: word(1),
            key: PublicKey::from_coordinates(word(2), word(3))?,
            tag_commit: word(4),
            points: std::array::from_fn(|i| word(5 + i)),
        })
    }

    /// The journal record, 425 bytes, as a Control Plane takes it:
    ///
    /// ```text
    /// 0x09 ‖ window ‖ nullifier ‖ root ‖ x ‖ y ‖ tagCommit ‖ points (8 × 32)
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::Right as u8)
            .u64(self.window.0)
            .bytes(&self.nullifier.0)
            .bytes(&self.root)
            .bytes(self.key.x())
            .bytes(self.key.y())
            .bytes(&self.tag_commit);
        for p in &self.points {
            e.bytes(p);
        }
        e.into_bytes()
    }
}
