//! A Control Plane's acknowledgement of a session's blocks.

use super::Kind;
use super::ping::Ping;
use super::tags::Tags;
use super::{Encoder, JournalParams, RightId};
use crate::eth;
use crate::id::{Address, Epoch, StarId};

/// The length of an acknowledgement's record.
const LEN: usize = 190;

/// Control Plane `cp`'s acknowledgement of the blocks tagged `acked` of a
/// session — the one whose ping carried `time_hash` — of right `id` on node
/// `node`: it saw those blocks whole, and takes on posting them before the
/// window's deadline. Its signer signs
///
/// ```text
/// keccak256("singula-ack-v3" ‖ chainId ‖ domain ‖ window ‖ id ‖ node ‖ cp ‖ acked (36) ‖ timeHash)
/// ```
///
/// raw, `r ‖ s ‖ v`. The Control Plane hands the same acknowledgement to the
/// session's node, which may post it itself if the Control Plane does not.
///
/// An acknowledgement proves itself: [`signer`](Self::signer) recovers who
/// signed it, and the client compares that with the Control Plane's signer
/// on chain. Nothing in it is taken on the Control Plane's word.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ack {
    /// The day of the ping's right.
    pub window: Epoch,
    /// The ping's right.
    pub id: RightId,
    /// The ping's node.
    pub node: StarId,
    /// The Control Plane acknowledging it.
    pub cp: StarId,
    /// The tags of the session's blocks that are over and had a ping in
    /// them.
    pub acked: Tags,
    /// The time hash of the ping acknowledged.
    pub time_hash: [u8; 32],
    /// `r ‖ s ‖ v` by the Control Plane's signer over
    /// [`digest`](Self::digest).
    pub signature: [u8; 65],
}

impl Ack {
    /// Reads a journal record, 190 bytes:
    ///
    /// ```text
    /// 0x0c ‖ window ‖ id ‖ node ‖ cp ‖ acked (36) ‖ timeHash ‖ signature (65)
    /// ```
    ///
    /// Returns `None` if the bytes are not one acknowledgement record.
    #[must_use]
    pub fn decode(record: &[u8]) -> Option<Self> {
        let record: &[u8; LEN] = record.try_into().ok()?;
        if record[0] != Kind::Ack as u8 {
            return None;
        }
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&record[at..at + 8]);
            u64::from_be_bytes(b)
        };
        let mut id = [0u8; 32];
        id.copy_from_slice(&record[9..41]);
        let mut acked = [0u8; 36];
        acked.copy_from_slice(&record[57..93]);
        let mut time_hash = [0u8; 32];
        time_hash.copy_from_slice(&record[93..125]);
        let mut signature = [0u8; 65];
        signature.copy_from_slice(&record[125..190]);
        Some(Self {
            window: Epoch(u64_at(1)),
            id: RightId(id),
            node: StarId(u64_at(41)),
            cp: StarId(u64_at(49)),
            acked: Tags::from_bytes(acked),
            time_hash,
            signature,
        })
    }

    /// The journal record; see [`decode`](Self::decode).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::Ack as u8)
            .u64(self.window.0)
            .bytes(&self.id.0)
            .u64(self.node.0)
            .u64(self.cp.0)
            .bytes(self.acked.as_bytes())
            .bytes(&self.time_hash)
            .bytes(&self.signature);
        e.into_bytes()
    }

    /// What the Control Plane's signer signs.
    #[must_use]
    pub fn digest(&self, params: JournalParams) -> [u8; 32] {
        let mut e = Encoder::tagged("singula-ack-v3");
        e.params(params)
            .u64(self.window.0)
            .bytes(&self.id.0)
            .u64(self.node.0)
            .u64(self.cp.0)
            .bytes(self.acked.as_bytes())
            .bytes(&self.time_hash);
        e.keccak()
    }

    /// Who signed it; `None` unless the signature is in the one form the
    /// settlement takes — `v` 27 or 28, `s` in the lower half of the order —
    /// since a node could not post any other.
    #[must_use]
    pub fn signer(&self, params: JournalParams) -> Option<Address> {
        eth::recover_strict(&self.digest(params), &self.signature).ok()
    }

    /// Whether it acknowledges blocks of `ping`'s session: the same right,
    /// node, Control Plane and time hash, and only blocks the ping names.
    #[must_use]
    pub fn acknowledges(&self, ping: &Ping) -> bool {
        self.window == ping.window
            && self.id == ping.id
            && self.node == ping.node
            && self.cp == ping.cp
            && self.time_hash == ping.time_hash
            && self.acked.is_subset(&ping.tags)
    }
}
