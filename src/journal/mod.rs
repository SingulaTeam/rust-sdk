//! The journal: what a session on a right signs, what its Control Plane
//! answers, and what the settlement contract checks and pays.
//!
//! A subscriber's slot buys one session at a time, every day: a right with a
//! live session opens no other, at any Control Plane. Each day the
//! client shows that the slot is paid — a [`Right`] — and delegates the day
//! to a [`RightKey`]. The settlement contract checks the right's proof, the
//! pings its key signed, and the Control Plane's acknowledgements, and pays
//! every node for the blocks it carried.
//!
//! # A right
//!
//! A [`Right`] is a zero-knowledge proof that the slot is in the subscriber
//! tree with a term covering the day ([`crate::zk`]). It names the day and
//! the key, and nothing that links it to the subscriber or to another day.
//!
//! # Blocks and tags
//!
//! A window is [`BLOCKS`] blocks of [`BLOCK_SECONDS`] seconds, and a block
//! is paid whole or not at all. On chain a block goes by its tag: its number
//! permuted by the right's [`TagKey`], so the chain sees how many blocks a
//! right used and on which nodes, never when. The client hands the tag key
//! to the Control Plane its session runs through, which computes the tags
//! itself and checks each ping's time.
//!
//! # A session
//!
//! 1. The client shows its [`Right`] for the window and opens a session at a
//!    Control Plane with a signature by the right's [`RightKey`]
//!    ([`RightKey::sign_open`]).
//! 2. Every few seconds it signs a [`Ping`] naming the tags of all the
//!    session's blocks so far, the current block included, and the time,
//!    hidden behind [`TagKey::time_hash`]. Pings go only to the session's
//!    own Control Plane.
//! 3. The Control Plane answers with an [`Ack`] of the blocks that are over
//!    and had a ping in them, signed by its signer; the client checks it
//!    against the signer registered on chain.
//! 4. Done, the client signs the session's end ([`RightKey::sign_end`]),
//!    which frees the right at once. A client that says nothing is found gone
//!    a minute after its last ping.
//!
//! # Wire formats
//!
//! Every record and digest here is the one the settlement contract checks
//! and Control Planes write, byte for byte: fixed-width
//! big-endian integers and 32-byte words, each signed message behind a tag
//! that names it and its version. The tests check them against vectors
//! computed by the contract.

mod ack;
mod ids;
mod key;
mod ping;
mod right;
mod status;
mod tags;

pub use ack::Ack;
pub use ids::{Nullifier, RightId, right_scope};
pub use key::{PublicKey, RightKey, end_digest, open_digest};
pub use ping::{Ping, SignedPing};
pub use right::{Right, right_message};
pub use status::{CloseReason, SessionStatus};
pub use tags::{TagKey, Tags};

use sha3::{Digest as _, Keccak256};

use crate::id::Address;

/// A block's length in seconds.
pub const BLOCK_SECONDS: u64 = 300;

/// The blocks of a window: a day of [`BLOCK_SECONDS`].
pub const BLOCKS: u16 = 288;

/// The tag of a right's key in what the settlement hashes: P-256.
pub(crate) const SCHEME_P256: u8 = 2;

/// What every signature in the journal is bound to: the chain and the
/// settlement contract. A receipt made for one network, or one settlement
/// contract, means nothing on another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct JournalParams {
    /// The chain the protocol runs on.
    pub chain_id: u64,
    /// The settlement contract's domain; see [`settlement_domain`].
    pub domain: [u8; 32],
}

impl JournalParams {
    /// The journal of the settlement contract at `settlement` on chain
    /// `chain_id`.
    ///
    /// The address comes from the chain — from the directory a client is
    /// pinned to — never from a Control Plane.
    ///
    /// # Examples
    ///
    /// ```
    /// # use singula::Address;
    /// # use singula::journal::{JournalParams, settlement_domain};
    /// let settlement: Address = "0x0165878A594ca255338adfa4d48449f69242Eb8F".parse()?;
    /// let params = JournalParams::new(421_614, settlement);
    /// assert_eq!(params.domain, settlement_domain(421_614, settlement));
    /// # Ok::<(), singula::AddressError>(())
    /// ```
    #[must_use]
    pub fn new(chain_id: u64, settlement: Address) -> Self {
        Self {
            chain_id,
            domain: settlement_domain(chain_id, settlement),
        }
    }

    /// The same journal under a domain given outright: for fixtures whose
    /// domain names no contract.
    #[must_use]
    pub const fn with_domain(mut self, domain: [u8; 32]) -> Self {
        self.domain = domain;
        self
    }
}

/// The domain of the settlement contract at `settlement` on chain
/// `chain_id`, as the contract computes it:
///
/// ```text
/// keccak256(abi.encode("singula-settlement", chainId, settlement))
/// ```
#[must_use]
pub fn settlement_domain(chain_id: u64, settlement: Address) -> [u8; 32] {
    const TAG: &[u8] = b"singula-settlement";
    #[allow(clippy::cast_possible_truncation)] // 18 bytes: one byte holds it.
    const TAG_LEN: u8 = TAG.len() as u8;
    // abi.encode(string, uint256, address): three head words — the string's
    // offset, the chain id, the address — then the string's length and its
    // bytes, padded to a word.
    let mut words = [0u8; 32 * 5];
    words[31] = 0x60;
    words[56..64].copy_from_slice(&chain_id.to_be_bytes());
    words[76..96].copy_from_slice(&settlement.0);
    words[127] = TAG_LEN;
    words[128..128 + TAG.len()].copy_from_slice(TAG);
    Keccak256::digest(words).into()
}

/// A record's encoding, or what gets signed, built up field by field.
#[derive(Default)]
struct Encoder(Vec<u8>);

impl Encoder {
    fn tagged(tag: &str) -> Self {
        Self(tag.as_bytes().to_vec())
    }

    fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }

    fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.0.extend_from_slice(v);
        self
    }

    fn params(&mut self, p: JournalParams) -> &mut Self {
        self.u64(p.chain_id).bytes(&p.domain)
    }

    fn keccak(&self) -> [u8; 32] {
        Keccak256::digest(&self.0).into()
    }

    fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// Keccak-256 of the parts, back to back.
fn keccak(parts: &[&[u8]]) -> [u8; 32] {
    parts
        .iter()
        .fold(Keccak256::new(), sha3::Digest::chain_update)
        .finalize()
        .into()
}

/// How a record is tagged.
#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Kind {
    Right = 9,
    Ping = 11,
    Ack = 12,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_domain_is_the_contracts() {
        // The domain a deployed JournalSettlement reported for itself, from
        // the settlement's on-chain vectors.
        let contract: Address = "0x0165878A594ca255338adfa4d48449f69242Eb8F"
            .parse()
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(
            hex::encode(settlement_domain(31_337, contract)),
            "7aeef45bfffb5bec72a1813fbbdf152cef87f59f13f138b350090f4791c3ddbc"
        );
    }
}
