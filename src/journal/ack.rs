//! A Control Plane's acknowledgement of a ping.

use super::ping::Ping;
use super::right::RightId;
use super::{Encoder, JournalParams, Kind};
use crate::eth;
use crate::id::{Address, Epoch, SessionId, StarId};

/// The length of an acknowledgement's segment record.
const LEN: usize = 146;

/// Control Plane `cp`'s acknowledgement of a ping: it holds the client's
/// ping of session `session` with `total` seconds, and takes on publishing
/// it in time. Its signer signs
///
/// ```text
/// keccak256("singula-ack-v1" ‖ chainId ‖ domain ‖ window ‖ id ‖ session ‖ node ‖ cp ‖ total)
/// ```
///
/// raw, `r ‖ s ‖ v`. The Control Plane hands the same receipt to the
/// session's node, which keeps serving the session only while new ones
/// come.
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
    /// The ping's session.
    pub session: SessionId,
    /// The ping's node.
    pub node: StarId,
    /// The Control Plane acknowledging it.
    pub cp: StarId,
    /// The ping's total.
    pub total: u64,
    /// `r ‖ s ‖ v` by the Control Plane's signer over
    /// [`digest`](Self::digest).
    pub signature: [u8; 65],
}

impl Ack {
    /// Reads a segment record, 146 bytes:
    ///
    /// ```text
    /// 0x05 ‖ window ‖ id ‖ session ‖ node ‖ cp ‖ total ‖ signature (65)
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
        let mut session = [0u8; 16];
        session.copy_from_slice(&record[41..57]);
        let mut signature = [0u8; 65];
        signature.copy_from_slice(&record[81..146]);
        Some(Self {
            window: Epoch(u64_at(1)),
            id: RightId(id),
            session: SessionId::from_bytes(session),
            node: StarId(u64_at(57)),
            cp: StarId(u64_at(65)),
            total: u64_at(73),
            signature,
        })
    }

    /// The segment record; see [`decode`](Self::decode).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut e = Encoder::default();
        e.u8(Kind::Ack as u8)
            .u64(self.window.0)
            .bytes(&self.id.0)
            .bytes(&self.session.to_bytes())
            .u64(self.node.0)
            .u64(self.cp.0)
            .u64(self.total)
            .bytes(&self.signature);
        e.into_bytes()
    }

    /// What the Control Plane's signer signs.
    #[must_use]
    pub fn digest(&self, params: JournalParams) -> [u8; 32] {
        let mut e = Encoder::tagged("singula-ack-v1");
        e.params(params)
            .u64(self.window.0)
            .bytes(&self.id.0)
            .bytes(&self.session.to_bytes())
            .u64(self.node.0)
            .u64(self.cp.0)
            .u64(self.total);
        e.keccak()
    }

    /// Who signed it, or `None` if the signature recovers to no key.
    #[must_use]
    pub fn signer(&self, params: JournalParams) -> Option<Address> {
        eth::recover(&self.digest(params), &self.signature).ok()
    }

    /// Whether it acknowledges exactly `ping`: the same right, session,
    /// node, Control Plane and total.
    #[must_use]
    pub fn acknowledges(&self, ping: &Ping) -> bool {
        self.window == ping.window
            && self.id == ping.id
            && self.session == ping.session
            && self.node == ping.node
            && self.cp == ping.cp
            && self.total == ping.total
    }
}
