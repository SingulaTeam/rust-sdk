//! A session's ping.

use sha2::{Digest as _, Sha256};

use super::Kind;
use super::key::PublicKey;
use super::tags::Tags;
use super::{Encoder, JournalParams, RightId};
use crate::id::{Epoch, StarId};

/// A session's ping: the right `id` was used on node `node`, through
/// Control Plane `cp`, for the blocks tagged `tags` — all of the session's
/// blocks so far, the current one included — at the time behind
/// `time_hash`.
///
/// ```text
/// digest = SHA-256("singula-ping-v4" ‖ chainId ‖ domain ‖ window ‖ id ‖ node ‖ cp ‖ tags (36) ‖ timeHash)
/// ```
///
/// with `chainId`, `window`, `node` and `cp` 8 bytes big-endian. The right's
/// key signs the digest as its message.
///
/// The session goes by the time hash of its first ping. The time itself
/// goes beside the ping to the session's Control Plane, which checks it
/// against its own clock and against the hash.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ping {
    /// The day of the right the ping is made under.
    pub window: Epoch,
    /// The right it is made under.
    pub id: RightId,
    /// The node carrying the session.
    pub node: StarId,
    /// The Control Plane the session was opened at: the only one that
    /// acknowledges its pings.
    pub cp: StarId,
    /// The tags of the session's blocks so far.
    pub tags: Tags,
    /// The ping's time, hidden: [`TagKey::time_hash`](super::TagKey::time_hash).
    pub time_hash: [u8; 32],
}

impl Ping {
    /// A ping of a session on `node`, opened at `cp`, under the right
    /// `window`/`id`.
    #[must_use]
    pub const fn new(
        window: Epoch,
        id: RightId,
        node: StarId,
        cp: StarId,
        tags: Tags,
        time_hash: [u8; 32],
    ) -> Self {
        Self {
            window,
            id,
            node,
            cp,
            tags,
            time_hash,
        }
    }

    /// What the right's key signs.
    #[must_use]
    pub fn digest(&self, params: JournalParams) -> [u8; 32] {
        let mut e = Encoder::tagged("singula-ping-v4");
        e.params(params)
            .u64(self.window.0)
            .bytes(&self.id.0)
            .u64(self.node.0)
            .u64(self.cp.0)
            .bytes(self.tags.as_bytes())
            .bytes(&self.time_hash);
        Sha256::digest(e.into_bytes()).into()
    }
}

/// A [`Ping`] signed by a right's key, as [`RightKey::sign_ping`] makes it.
///
/// [`RightKey::sign_ping`]: super::RightKey::sign_ping
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignedPing {
    /// The ping.
    pub ping: Ping,
    /// The key that signed it.
    pub key: PublicKey,
    /// `r ‖ s` over the ping's [`digest`](Ping::digest), low `s`.
    pub signature: [u8; 64],
}

impl SignedPing {
    /// A ping with its key and signature.
    #[must_use]
    pub const fn new(ping: Ping, key: PublicKey, signature: [u8; 64]) -> Self {
        Self {
            ping,
            key,
            signature,
        }
    }

    /// The journal record, 254 bytes:
    ///
    /// ```text
    /// 0x0b ‖ window ‖ id ‖ node ‖ cp ‖ tags (36) ‖ timeHash ‖ key index (0) ‖ x ‖ y ‖ r ‖ s
    /// ```
    ///
    /// The key index is the key's place among its right's keys on chain,
    /// which the Control Plane fills in when it posts the ping; in the
    /// journal it is always 0.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let p = &self.ping;
        let mut e = Encoder::default();
        e.u8(Kind::Ping as u8)
            .u64(p.window.0)
            .bytes(&p.id.0)
            .u64(p.node.0)
            .u64(p.cp.0)
            .bytes(p.tags.as_bytes())
            .bytes(&p.time_hash)
            .u8(0)
            .bytes(self.key.x())
            .bytes(self.key.y())
            .bytes(&self.signature);
        e.into_bytes()
    }

    /// Whether the signature is its key's over the ping. Whether the key
    /// belongs to the ping's right is the right's business.
    #[must_use]
    pub fn is_signed(&self, params: JournalParams) -> bool {
        self.key.verify(&self.ping.digest(params), &self.signature)
    }
}
