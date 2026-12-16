//! A right's tag key, and the sets of tags its pings carry.

use std::fmt;

use hkdf::Hkdf;
use sha2::Sha256;
use sha3::{Digest as _, Keccak256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::BLOCKS;
use super::{Encoder, JournalParams};
use crate::id::{Epoch, UnixTime};

/// The salt of an anonymous right's tag key.
const WINDOW_SALT: &[u8] = b"singula-tag-key-v1";

/// The salt of a wallet grant's tag key.
const GRANT_SALT: &[u8] = b"singula-grant-tag-key-v1";

/// A right's tag key `k_r`: it permutes the window's block numbers into the
/// tags the chain sees, and hides each ping's time behind a
/// [`time_hash`](Self::time_hash). The right carries its
/// [`commit`](Self::commit); the client gives the key itself to each
/// Control Plane it opens a session through.
///
/// An anonymous right's tag key is new every window ([`for_window`]). A
/// wallet grant's is one for the slot ([`for_grant`]): every key the grant
/// names must carry the same commitment, and a grant covers many windows.
///
/// ```text
/// anonymous  k_r = HKDF-SHA256(salt = "singula-tag-key-v1",
///                              ikm = slot secret, info = chainId ‖ domain ‖ window)
/// wallet     k_r = HKDF-SHA256(salt = "singula-grant-tag-key-v1",
///                              ikm = slot secret, info = chainId ‖ domain ‖ tokenId ‖ u32 slot)
/// ```
///
/// with `chainId`, `window` and `tokenId` 8 bytes big-endian, 32 bytes of
/// output.
///
/// # Security
///
/// Whoever holds the key reads the time of every ping made under it: which
/// blocks a right used, and when each session began. Control Planes hold it
/// for the sessions they carry; settlement evidence publishes it when a
/// right was used in two places at once. A wallet grant's key covers every
/// window of the grant, so what it exposes, it exposes for all of them. The
/// key is wiped when dropped.
///
/// [`for_window`]: Self::for_window
/// [`for_grant`]: Self::for_grant
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct TagKey([u8; 32]);

impl TagKey {
    /// The tag key of an anonymous right of the slot whose secret is
    /// `slot_secret`, for `window`.
    #[must_use]
    pub fn for_window(slot_secret: &[u8; 32], params: JournalParams, window: Epoch) -> Self {
        let mut info = Encoder::default();
        info.params(params).u64(window.0);
        Self::derive(WINDOW_SALT, slot_secret, &info.into_bytes())
    }

    /// The tag key of the wallet grants of slot `slot` of Orbit `token`,
    /// whose secret is `slot_secret`: the same for every grant of the slot,
    /// on every device that derives it.
    ///
    /// A device without the wallet cannot derive it, and takes it from the
    /// device that had the grant signed ([`from_bytes`](Self::from_bytes)).
    #[must_use]
    pub fn for_grant(slot_secret: &[u8; 32], params: JournalParams, token: u64, slot: u32) -> Self {
        let mut info = Encoder::default();
        info.params(params).u64(token).u32(slot);
        Self::derive(GRANT_SALT, slot_secret, &info.into_bytes())
    }

    fn derive(salt: &[u8], slot_secret: &[u8; 32], info: &[u8]) -> Self {
        let mut key = Self([0; 32]);
        Hkdf::<Sha256>::new(Some(salt), slot_secret)
            .expand(info, &mut key.0)
            .unwrap_or_else(|_| unreachable!("32 bytes are within HKDF-SHA256's output"));
        key
    }

    /// A tag key from its bytes, as [`as_bytes`](Self::as_bytes) gave them.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The key's bytes: what a Control Plane is given with a session's
    /// first ping, and what a device without the wallet is given with its
    /// grant.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The commitment a right carries: `keccak256("singula-tags-v1" ‖ k_r)`.
    #[must_use]
    pub fn commit(&self) -> [u8; 32] {
        keccak(&[b"singula-tags-v1", &self.0])
    }

    /// The tag of block `block`; `None` unless `block` < [`BLOCKS`].
    ///
    /// A 4-round Feistel permutation of 9 bits, with halves of 4 and 5 bits
    /// taking turns and round function `keccak256(k_r ‖ u8 round ‖ u16 half)`
    /// taken modulo the half's size, walked until the result is below
    /// [`BLOCKS`]: each block gets its own tag.
    #[must_use]
    pub fn tag(&self, block: u16) -> Option<u16> {
        if block >= BLOCKS {
            return None;
        }
        let mut value = block;
        loop {
            // The 4 high bits and the 5 low bits; each round adds into the
            // half it replaces, modulo that half's size.
            let (mut high, mut low) = (value >> 5, value & 31);
            for round in 0..4u8 {
                let size = if round % 2 == 0 { 16 } else { 32 };
                let next = (high + self.round(round, low) % size) % size;
                (high, low) = (low, next);
            }
            value = high << 5 | low;
            if value < BLOCKS {
                return Some(value);
            }
        }
    }

    /// The set of the tags of `blocks`; `None` if any is not below
    /// [`BLOCKS`].
    pub fn tags(&self, blocks: impl IntoIterator<Item = u16>) -> Option<Tags> {
        let mut tags = Tags::default();
        for block in blocks {
            tags.insert(self.tag(block)?);
        }
        Some(tags)
    }

    /// A ping's time `t` as the chain sees it: `keccak256(k_r ‖ u64 t)`. A
    /// session goes by the time hash of its first ping.
    #[must_use]
    pub fn time_hash(&self, t: UnixTime) -> [u8; 32] {
        // Times before 1970 are no ping's: the cast keeps their bits.
        #[allow(clippy::cast_sign_loss)]
        let t = t.0 as u64;
        keccak(&[&self.0, &t.to_be_bytes()])
    }

    /// The round function's last byte: `m` is a power of two, so its low
    /// bits are the hash's modulo `m`.
    fn round(&self, i: u8, half: u16) -> u16 {
        u16::from(keccak(&[&self.0, &[i], &half.to_be_bytes()])[31])
    }
}

impl fmt::Debug for TagKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TagKey").finish_non_exhaustive()
    }
}

/// A set of tags, as pings and acknowledgements carry it: 36 bytes, tag `t`
/// at byte `t / 8`, bit `0x80 >> (t % 8)`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tags([u8; 36]);

impl Default for Tags {
    /// The empty set.
    fn default() -> Self {
        Self([0; 36])
    }
}

impl Tags {
    /// The set from its 36 bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 36]) -> Self {
        Self(bytes)
    }

    /// The set's 36 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 36] {
        &self.0
    }

    /// Adds tag `tag`, which a [`TagKey`] gave: below [`BLOCKS`].
    fn insert(&mut self, tag: u16) {
        self.0[usize::from(tag >> 3)] |= 0x80 >> (tag & 7);
    }

    /// Whether tag `tag` is in the set.
    #[must_use]
    pub fn contains(&self, tag: u16) -> bool {
        tag < BLOCKS && self.0[usize::from(tag >> 3)] & (0x80 >> (tag & 7)) != 0
    }

    /// How many tags the set has.
    #[must_use]
    pub fn len(&self) -> u32 {
        self.0.iter().map(|b| b.count_ones()).sum()
    }

    /// Whether the set has no tags.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0 == [0; 36]
    }

    /// Whether every tag of the set is in `other`.
    #[must_use]
    pub fn is_subset(&self, other: &Self) -> bool {
        self.0.iter().zip(&other.0).all(|(a, b)| a & !b == 0)
    }

    /// The set's tags, in increasing order.
    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        (0..BLOCKS).filter(|&t| self.contains(t))
    }
}

impl fmt::Debug for Tags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    parts
        .iter()
        .fold(Keccak256::new(), sha3::Digest::chain_update)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::id::Address;

    fn params() -> JournalParams {
        JournalParams::new(421_614, Address([1; 20]), Address([2; 20])).with_domain([0xab; 32])
    }

    #[test]
    fn the_derivations_are_pinned() {
        // A change here changes every right's tags. Recomputed independently
        // from the formulas in the type's docs, with HKDF-SHA256 from Node's
        // crypto.
        let window = TagKey::for_window(&[7; 32], params(), Epoch(170));
        assert_eq!(
            hex::encode(window.as_bytes()),
            "fd1625dd5744c9ebe331947682a503a47f361dabf1a53fba7d2ee8ae60306205"
        );
        let grant = TagKey::for_grant(&[7; 32], params(), 42, 3);
        assert_eq!(
            hex::encode(grant.as_bytes()),
            "1e37774fea8c4434e3e81d129a7f61acb7b4454ab58f28e14abd0dc703f3179d"
        );
    }

    #[test]
    fn anonymous_keys_change_daily_and_a_grants_does_not() {
        let day = |w| *TagKey::for_window(&[7; 32], params(), Epoch(w)).as_bytes();
        assert_ne!(day(170), day(171));
        let grant = |token| *TagKey::for_grant(&[7; 32], params(), token, 3).as_bytes();
        assert_ne!(grant(42), grant(43), "another Orbit with the same identity");
    }

    #[test]
    fn tags_permute_the_blocks() {
        let key = TagKey::from_bytes([5; 32]);
        let mut seen = Tags::default();
        for block in 0..BLOCKS {
            let tag = key.tag(block).expect("a block of the window");
            assert!(!seen.contains(tag), "tag {tag} twice");
            seen.insert(tag);
        }
        assert_eq!(seen.len(), u32::from(BLOCKS));
        assert_eq!(key.tag(BLOCKS), None);
        assert_eq!(key.tags([0, BLOCKS]), None);
    }

    #[test]
    fn a_set_is_read_as_the_contract_writes_it() {
        let tags = Tags::from_bytes({
            let mut b = [0; 36];
            b[0] = 0x80; // tag 0
            b[1] = 0x01; // tag 15
            b[35] = 0x01; // tag 287
            b
        });
        assert_eq!(tags.iter().collect::<Vec<_>>(), [0, 15, 287]);
        assert_eq!(tags.len(), 3);
        assert!(!tags.contains(BLOCKS));
        assert!(Tags::default().is_empty());
        assert!(Tags::default().is_subset(&tags));
        assert!(!tags.is_subset(&Tags::default()));
    }

    #[test]
    fn debug_shows_no_key() {
        assert_eq!(
            format!("{:?}", TagKey::from_bytes([1; 32])),
            "TagKey { .. }"
        );
    }
}
