//! A slot's day: anonymous or a wallet's.

use std::fmt;

use sha3::{Digest as _, Keccak256};

use super::scheme::RightPublicKey;
use super::wallet::WalletRight;
use super::{Encoder, JournalParams, Kind};
use crate::id::Epoch;

/// What a right's pings name it by: an anonymous right's nullifier, or a
/// wallet right's [`wallet_id`](super::wallet_id).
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

/// The message a right is proved with, binding its key into the proof:
/// `keccak256("singula-right-v2" ‖ scope ‖ scheme ‖ key) >> 8`, as 32 bytes
/// big-endian, with the key as [`RightPublicKey::encode`] writes it.
///
/// # Security
///
/// The message is a public input of the proof, so nobody can take a
/// client's proof and attach a key of their own.
#[must_use]
pub fn right_message(window: Epoch, key: &RightPublicKey) -> [u8; 32] {
    let hash: [u8; 32] = Keccak256::new()
        .chain_update(b"singula-right-v2")
        .chain_update(right_scope(window))
        .chain_update(key.encode())
        .finalize()
        .into();
    // Shifted right by one byte, so the value fits the proof's field.
    let mut out = [0; 32];
    out[1..].copy_from_slice(&hash[..31]);
    out
}

/// A slot's day, proved anonymously: a Semaphore proof of membership in the
/// window's subscriber tree at history position `position`, whose message
/// binds a [`RightKey`](super::RightKey).
///
/// The position says which tree: the subscriber registry as the chain's
/// [`History`](super::History) stood after its first `position` events. A
/// right built on an older position stays good as the chain goes on, so a
/// client cut off from the chain for a while still builds one every Control
/// Plane accepts.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AnonRight {
    /// The day.
    pub window: Epoch,
    /// The history position the proof's tree was built at.
    pub position: u64,
    /// The proof's nullifier, which is also the right's [`RightId`].
    pub nullifier: Nullifier,
    /// The right key.
    pub key: RightPublicKey,
    /// The Groth16 proof as Semaphore packs it, in Ethereum calldata order.
    pub points: [[u8; 32]; 8],
}

impl AnonRight {
    /// A right from its parts: a proof made for its window and key, against
    /// the tree at history position `position`.
    #[must_use]
    pub const fn new(
        window: Epoch,
        position: u64,
        nullifier: Nullifier,
        key: RightPublicKey,
        points: [[u8; 32]; 8],
    ) -> Self {
        Self {
            window,
            position,
            nullifier,
            key,
            points,
        }
    }

    /// The segment record, 338 bytes for an Ed25519 key:
    ///
    /// ```text
    /// 0x06 ‖ window ‖ position ‖ nullifier ‖ scheme ‖ key ‖ points (8 × 32)
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::AnonRight as u8)
            .u64(self.window.0)
            .u64(self.position)
            .bytes(&self.nullifier.0)
            .bytes(&self.key.encode());
        for p in &self.points {
            e.bytes(p);
        }
        e.into_bytes()
    }
}

/// A slot's right for one day, of either kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Right {
    /// Proved anonymously. Boxed: a proof is twice a delegation's size.
    Anon(Box<AnonRight>),
    /// Delegated by the Orbit's owner; public.
    Wallet(WalletRight),
}

impl Right {
    /// The day it is for.
    #[must_use]
    pub fn window(&self) -> Epoch {
        match self {
            Self::Anon(r) => r.window,
            Self::Wallet(r) => r.window,
        }
    }

    /// The key it delegates the day to.
    #[must_use]
    pub fn key(&self) -> RightPublicKey {
        match self {
            Self::Anon(r) => r.key,
            Self::Wallet(r) => r.key,
        }
    }

    /// What its pings name it by.
    #[must_use]
    pub fn id(&self, params: JournalParams) -> RightId {
        match self {
            Self::Anon(r) => RightId(r.nullifier.0),
            Self::Wallet(r) => r.id(params),
        }
    }

    /// Its segment record, as a Control Plane takes it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Anon(r) => r.encode(),
            Self::Wallet(r) => r.encode(),
        }
    }
}

impl From<AnonRight> for Right {
    fn from(r: AnonRight) -> Self {
        Self::Anon(Box::new(r))
    }
}

impl From<WalletRight> for Right {
    fn from(r: WalletRight) -> Self {
        Self::Wallet(r)
    }
}
