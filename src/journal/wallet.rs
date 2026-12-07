//! A slot's day, delegated by its Orbit's owner.

use std::sync::LazyLock;

use sha3::{Digest as _, Keccak256};

use super::right::RightId;
use super::scheme::RightPublicKey;
use super::{Encoder, JournalParams, Kind};
use crate::id::Epoch;

/// A wallet's right: the Orbit owner's EIP-712 signature delegating slot
/// `slot` of Orbit `token` to a device key, good for every window up to
/// `not_after`. The record carries the window it is shown for.
///
/// No proof and no identity are needed, only the wallet that holds the
/// Orbit, and one signature per device and slot. A slot takes wallet rights
/// only while it has no commitment in the subscriber registry.
///
/// # Security
///
/// The record names the Orbit and the slot, and the settlement publishes it
/// with every receipt of its sessions: anyone can read which nodes and
/// Control Planes the Orbit used, when, and for how long. Prefer an
/// [`AnonRight`](super::AnonRight) wherever the subscriber can register a
/// commitment.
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
    pub key: RightPublicKey,
    /// The last window the delegation covers.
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
        key: RightPublicKey,
        not_after: Epoch,
        signature: [u8; 65],
    ) -> Self {
        Self {
            window,
            token,
            slot,
            key,
            not_after,
            signature,
        }
    }

    /// The same delegation shown for another window: a delegation is signed
    /// once and shown again every day up to `not_after`.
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

    /// The segment record, 127 bytes for an Ed25519 key:
    ///
    /// ```text
    /// 0x07 ‖ window ‖ token ‖ slot (u32) ‖ scheme ‖ key ‖ not_after ‖ signature (65)
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::WalletRight as u8)
            .u64(self.window.0)
            .u64(self.token)
            .u32(self.slot)
            .bytes(&self.key.encode())
            .u64(self.not_after.0)
            .bytes(&self.signature);
        e.into_bytes()
    }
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

/// The EIP-712 digest an Orbit's owner signs to delegate slot `slot` of
/// Orbit `token` to the device key `key`, up to window `not_after`:
///
/// ```text
/// domain: name "Singula", version "1", chainId, verifyingContract = SingulaProtocol
/// WalletKey(uint64 tokenId, uint32 slot, uint8 keyScheme, bytes key, uint64 notAfter)
/// ```
///
/// with `key` the public key without its scheme.
#[must_use]
pub fn wallet_key_digest(
    params: JournalParams,
    token: u64,
    slot: u32,
    key: &RightPublicKey,
    not_after: Epoch,
) -> [u8; 32] {
    static DOMAIN_TYPE: LazyLock<[u8; 32]> = LazyLock::new(|| {
        keccak(&[
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        ])
    });
    static WALLET_KEY_TYPE: LazyLock<[u8; 32]> = LazyLock::new(|| {
        keccak(&[
            b"WalletKey(uint64 tokenId,uint32 slot,uint8 keyScheme,bytes key,uint64 notAfter)",
        ])
    });
    let mut verifying = [0u8; 32];
    verifying[12..].copy_from_slice(&params.protocol.0);
    let domain = keccak(&[
        DOMAIN_TYPE.as_slice(),
        &keccak(&[b"Singula"]),
        &keccak(&[b"1"]),
        &word(params.chain_id),
        &verifying,
    ]);
    let message = keccak(&[
        WALLET_KEY_TYPE.as_slice(),
        &word(token),
        &word(u64::from(slot)),
        &word(u64::from(key.scheme().tag())),
        &keccak(&[key.as_bytes()]),
        &word(not_after.0),
    ]);
    keccak(&[b"\x19\x01", &domain, &message])
}

/// `v` as an ABI word.
fn word(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    parts
        .iter()
        .fold(Keccak256::new(), sha3::Digest::chain_update)
        .finalize()
        .into()
}
