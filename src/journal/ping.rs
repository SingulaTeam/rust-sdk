//! A session's checkpoint.

use sha2::{Digest as _, Sha256};

use super::right::RightId;
use super::{Encoder, JournalParams, Kind};
use crate::id::{Epoch, SessionId, StarId};

/// A session's checkpoint: session `session` of the day's right `id`, on
/// node `node`, opened at Control Plane `cp`, has carried `total` seconds
/// so far.
///
/// The total counts from zero in every session and, past midnight, from
/// zero again under the new day's right. The client signs no time.
///
/// ```text
/// signed = SHA-256("singula-ping-v2" ‖ chainId ‖ domain ‖ window ‖ id ‖ session ‖ node ‖ cp ‖ total)
/// ```
///
/// with `window`, `node`, `cp` and `total` 8 bytes big-endian and `session`
/// the UUID's 16 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ping {
    /// The day of the right the ping is made under.
    pub window: Epoch,
    /// The right it is made under.
    pub id: RightId,
    /// The session, as its node named it.
    pub session: SessionId,
    /// The node carrying the session.
    pub node: StarId,
    /// The Control Plane the session was opened at: the one that
    /// acknowledges its pings, and is paid a commission on them.
    pub cp: StarId,
    /// Seconds the session has carried under this right.
    pub total: u64,
}

impl Ping {
    /// A ping of session `session` on `node`, opened at `cp`, `total`
    /// seconds in, under the right `window`/`id`.
    #[must_use]
    pub fn new(
        window: Epoch,
        id: RightId,
        session: SessionId,
        node: StarId,
        cp: StarId,
        total: u64,
    ) -> Self {
        Self {
            window,
            id,
            session,
            node,
            cp,
            total,
        }
    }

    /// What the right's key signs, as plain ECDSA-SHA256: the signature is
    /// over this preimage's SHA-256, [`hash`](Self::hash).
    #[must_use]
    pub fn preimage(&self, params: JournalParams) -> Vec<u8> {
        let mut e = Encoder::tagged("singula-ping-v2");
        e.params(params)
            .u64(self.window.0)
            .bytes(&self.id.0)
            .bytes(&self.session.to_bytes())
            .u64(self.node.0)
            .u64(self.cp.0)
            .u64(self.total);
        e.into_bytes()
    }

    /// The SHA-256 of [`preimage`](Self::preimage): what names the ping in a
    /// Control Plane's answer. Not the signature, which ECDSA randomises.
    #[must_use]
    pub fn hash(&self, params: JournalParams) -> [u8; 32] {
        Sha256::digest(self.preimage(params)).into()
    }
}

/// A [`Ping`] with the right key's signature, ready for a Control Plane.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedPing {
    /// The ping.
    pub ping: Ping,
    /// The signature's `r`, 32 bytes big-endian.
    pub r: [u8; 32],
    /// The signature's `s`, 32 bytes big-endian.
    pub s: [u8; 32],
}

impl SignedPing {
    /// A ping with a signature made elsewhere — a hardware key, say.
    #[must_use]
    pub const fn new(ping: Ping, r: [u8; 32], s: [u8; 32]) -> Self {
        Self { ping, r, s }
    }

    /// The segment record, 145 bytes:
    ///
    /// ```text
    /// 0x02 ‖ window ‖ id ‖ session ‖ node ‖ cp ‖ total ‖ r ‖ s
    /// ```
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let p = &self.ping;
        let mut e = Encoder::default();
        e.u8(Kind::Ping as u8)
            .u64(p.window.0)
            .bytes(&p.id.0)
            .bytes(&p.session.to_bytes())
            .u64(p.node.0)
            .u64(p.cp.0)
            .u64(p.total)
            .bytes(&self.r)
            .bytes(&self.s);
        e.into_bytes()
    }
}
