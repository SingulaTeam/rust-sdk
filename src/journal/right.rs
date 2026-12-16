//! A slot's day: anonymous or a wallet's.

use std::sync::LazyLock;

use super::eip712::{eip712_digest, keccak, word};
use super::key::PublicKey;
use super::{Encoder, JournalParams, Nullifier, RightId, right_scope, wallet_id};
use super::{Kind, SCHEME_P256};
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
pub struct AnonRight {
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

impl AnonRight {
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

    /// The journal record, 425 bytes:
    ///
    /// ```text
    /// 0x09 ‖ window ‖ nullifier ‖ root ‖ x ‖ y ‖ tagCommit ‖ points (8 × 32)
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::AnonRight as u8)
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

/// A wallet's right: the Orbit owner's EIP-712 grant of slot `slot` of
/// Orbit `token` to a device key and a tag commitment, good for every window
/// up to `not_after`; see [`wallet_key_digest`]. The record carries the
/// window it is shown for.
///
/// Every device of the slot has its own key and its own grant, all with the
/// same tag commitment: the settlement takes up to 16 keys for one right,
/// and drops a key whose commitment differs from the first's.
///
/// # Security
///
/// The record names the Orbit and the slot, and the settlement publishes it
/// with every acknowledged block: anyone can read which nodes and Control
/// Planes the Orbit used, and how much. Prefer an [`AnonRight`] wherever the
/// subscriber can register a commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct WalletRight {
    /// The day it is shown for.
    pub window: Epoch,
    /// The Orbit.
    pub token: u64,
    /// The slot of the Orbit, from 0.
    pub slot: u32,
    /// The device key.
    pub key: PublicKey,
    /// The slot's [`TagKey::commit`](super::TagKey::commit).
    pub tag_commit: [u8; 32],
    /// The last window the grant covers.
    pub not_after: Epoch,
    /// `r ‖ s ‖ v` by the Orbit's owner over [`wallet_key_digest`].
    pub signature: [u8; 65],
}

impl WalletRight {
    /// A right from its parts.
    #[must_use]
    pub const fn new(
        window: Epoch,
        token: u64,
        slot: u32,
        key: PublicKey,
        tag_commit: [u8; 32],
        not_after: Epoch,
        signature: [u8; 65],
    ) -> Self {
        Self {
            window,
            token,
            slot,
            key,
            tag_commit,
            not_after,
            signature,
        }
    }

    /// The same grant shown for another window: a grant is signed once and
    /// shown again every day up to `not_after`.
    #[must_use]
    pub fn for_window(&self, window: Epoch) -> Self {
        Self {
            window,
            ..self.clone()
        }
    }

    /// What its pings name it by; see [`wallet_id`].
    #[must_use]
    pub fn id(&self, params: JournalParams) -> RightId {
        wallet_id(params, self.token, self.slot, self.window)
    }

    /// The journal record, 190 bytes:
    ///
    /// ```text
    /// 0x0a ‖ window ‖ token ‖ slot (u32) ‖ x ‖ y ‖ tagCommit ‖ not_after ‖ signature (65)
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::WalletRight as u8)
            .u64(self.window.0)
            .u64(self.token)
            .u32(self.slot)
            .bytes(self.key.x())
            .bytes(self.key.y())
            .bytes(&self.tag_commit)
            .u64(self.not_after.0)
            .bytes(&self.signature);
        e.into_bytes()
    }
}

/// The EIP-712 digest an Orbit's owner signs to grant slot `slot` of Orbit
/// `token` to the device key `key` with tag commitment `tag_commit`, up to
/// window `not_after`:
///
/// ```text
/// domain: name "Singula", version "1", chainId, verifyingContract = SingulaProtocol
/// WalletKey(uint64 tokenId, uint32 slot, uint8 keyScheme, bytes key, bytes32 tagCommit, uint64 notAfter)
/// ```
///
/// with `keyScheme` 2, P-256, and `key` the 64 bytes `x ‖ y`.
#[must_use]
pub fn wallet_key_digest(
    params: JournalParams,
    token: u64,
    slot: u32,
    key: &PublicKey,
    tag_commit: &[u8; 32],
    not_after: Epoch,
) -> [u8; 32] {
    static WALLET_KEY_TYPE: LazyLock<[u8; 32]> = LazyLock::new(|| {
        keccak(&[
            b"WalletKey(uint64 tokenId,uint32 slot,uint8 keyScheme,bytes key,bytes32 tagCommit,uint64 notAfter)",
        ])
    });
    let message = keccak(&[
        WALLET_KEY_TYPE.as_slice(),
        &word(token),
        &word(u64::from(slot)),
        &word(u64::from(SCHEME_P256)),
        &keccak(&[key.x(), key.y()]),
        tag_commit,
        &word(not_after.0),
    ]);
    eip712_digest(params, &message)
}

/// A slot's right for one day, of either kind.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Right {
    /// Proved anonymously. Boxed: a proof is twice a grant's size.
    Anon(Box<AnonRight>),
    /// Granted by the Orbit's owner; public.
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
    pub fn key(&self) -> PublicKey {
        match self {
            Self::Anon(r) => r.key,
            Self::Wallet(r) => r.key,
        }
    }

    /// Its tag key's commitment.
    #[must_use]
    pub fn tag_commit(&self) -> [u8; 32] {
        match self {
            Self::Anon(r) => r.tag_commit,
            Self::Wallet(r) => r.tag_commit,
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

    /// Its journal record, as a Control Plane takes it.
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
