use ark_bn254::Fr;
use ark_ff::PrimeField as _;
use sha2::{Digest as _, Sha256};

use super::circuit::{Circuit, LoadError, ProveError};
use super::field::{FieldElement, poseidon3};
use super::group::Group;
use super::identity::Identity;
use crate::id::Epoch;
use crate::journal::{AnonRight, Nullifier, PublicKey, right_message, right_scope};

/// The proving key the network launched with, from the setup whose
/// verifying key the first `SingulaRightVerifier` holds.
const ZKEY: &[u8] = include_bytes!("../../zk/singula-right-32.zkey");
/// The circuit compiled to a witness graph.
pub(super) const GRAPH: &[u8] = include_bytes!("../../zk/singula-right-32.graph");
/// The depth of the circuit's tree.
const DEPTH: usize = 32;

/// A subscription's term in one slot, in the network's service time: from
/// when the slot serves to when its subscription ends.
///
/// The registry works both out itself when it adds the leaf; a client reads
/// them from the registry's `Registered` event for its Orbit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Term {
    /// When the slot starts to serve, in service time.
    pub start: u64,
    /// When the subscription ends, in service time.
    pub end: u64,
}

impl Term {
    /// The registry's leaf for `commitment` with this term:
    /// `Poseidon3(commitment, start, end)`.
    #[must_use]
    pub fn leaf(self, commitment: FieldElement) -> FieldElement {
        FieldElement(poseidon3([
            commitment.0,
            Fr::from(self.start),
            Fr::from(self.end),
        ]))
    }

    /// Whether a leaf with this term proves the window ending at
    /// `window_end`, in service time: `start < window_end ≤ end`.
    #[must_use]
    pub fn covers(self, window_end: u64) -> bool {
        self.start < window_end && window_end <= self.end
    }
}

/// What an anonymous right is proved for: a window, delegated to a right key
/// and a tag commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Claim {
    /// The day.
    pub window: Epoch,
    /// The end of the window in service time: the settlement's
    /// `ServiceClock.serviceTimeAt(windowStart) + 1 day`, read from the
    /// chain.
    pub window_end: u64,
    /// The right key: [`RightKey::public_key`].
    ///
    /// [`RightKey::public_key`]: crate::journal::RightKey::public_key
    pub key: PublicKey,
    /// The right's [`TagKey::commit`](crate::journal::TagKey::commit).
    pub tag_commit: [u8; 32],
}

impl Claim {
    /// A claim from its parts.
    #[must_use]
    pub const fn new(window: Epoch, window_end: u64, key: PublicKey, tag_commit: [u8; 32]) -> Self {
        Self {
            window,
            window_end,
            key,
            tag_commit,
        }
    }
}

/// Makes anonymous rights: `SingulaRight` proofs.
///
/// # Which proving key
///
/// The settlement checks a window's rights with the verifier
/// `RightVerifiers.verifierAt(window)`, whose `provingKeyHash` is the SHA-256
/// of the proving key that pairs with it. A key changes with a new trusted
/// setup, from some window on, without a new release of this crate:
///
/// - if the hash is [`Prover::BUNDLED_KEY_HASH`], use [`Prover::new`];
/// - otherwise fetch the key from any source and load it with
///   [`Prover::with_key`], which refuses any other bytes than the hash
///   names, so the source need not be trusted.
///
/// Loading takes a moment, so keep one `Prover` per key and share it; it is
/// `Send + Sync`, and proving borrows it immutably.
///
/// # Examples
///
/// ```no_run
/// # use singula::{Address, Epoch};
/// # use singula::journal::JournalParams;
/// # use singula::zk::{Claim, Group, Identity, Prover, Term};
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let (signature, leaves, window_end) = (String::new(), Vec::new(), 0);
/// # let params = JournalParams::new(421_614, Address([1; 20]), Address([2; 20]));
/// let prover = Prover::new()?;
/// let identity = Identity::from_signature(&signature);
/// let term = Term { start: 1_000, end: 2_592_000 };
/// let group = Group::new(&leaves)?;
/// let window = Epoch(170);
/// let key = identity.right_key(params, window);
/// let tags = identity.tag_key(params, window);
/// let claim = Claim::new(window, window_end, key.public_key(), tags.commit());
/// let right = prover.prove(&identity, term, &group, &claim)?;
/// # let _ = right;
/// # Ok(())
/// # }
/// ```
pub struct Prover {
    circuit: Circuit,
    key_hash: [u8; 32],
}

impl Prover {
    /// The SHA-256 of the proving key the crate carries.
    pub const BUNDLED_KEY_HASH: [u8; 32] = [
        0x40, 0x86, 0x7e, 0xe2, 0x85, 0x72, 0xe0, 0x88, 0xdb, 0x2e, 0x88, 0x0c, 0xe8, 0x6c, 0xc7,
        0x28, 0xae, 0x21, 0x81, 0xe6, 0x67, 0x89, 0xf6, 0x17, 0x21, 0x02, 0x40, 0xf1, 0x60, 0xf4,
        0xe6, 0x37,
    ];

    /// Loads the circuit with the proving key the crate carries.
    ///
    /// # Errors
    ///
    /// Returns [`LoadError`] if the bundled files cannot be read, which
    /// means the crate itself is damaged.
    pub fn new() -> Result<Self, LoadError> {
        Ok(Self {
            circuit: Circuit::load(ZKEY, GRAPH)?,
            key_hash: Self::BUNDLED_KEY_HASH,
        })
    }

    /// Loads the circuit with the proving key `zkey`, a snarkjs zkey file,
    /// which must be the one `key_hash` names.
    ///
    /// # Errors
    ///
    /// Returns [`LoadError::OtherKey`] if the SHA-256 of `zkey` is not
    /// `key_hash`, and [`LoadError::OtherCircuit`] if the key is for another
    /// circuit than this crate's.
    pub fn with_key(zkey: &[u8], key_hash: &[u8; 32]) -> Result<Self, LoadError> {
        let hash: [u8; 32] = Sha256::digest(zkey).into();
        if hash != *key_hash {
            return Err(LoadError::OtherKey);
        }
        Ok(Self {
            circuit: Circuit::load(zkey, GRAPH)?,
            key_hash: *key_hash,
        })
    }

    /// The SHA-256 of the proving key: what `provingKeyHash` on chain must be
    /// for the proofs to verify.
    #[must_use]
    pub fn key_hash(&self) -> [u8; 32] {
        self.key_hash
    }

    /// Proves the right `claim` for `identity`, whose leaf with `term` is in
    /// `group`, the registry's tree.
    ///
    /// This takes tens of milliseconds of CPU time; in async code, run it on
    /// a blocking thread.
    ///
    /// # Errors
    ///
    /// Returns [`ProveError::OutsideTerm`] if `term` does not cover the
    /// claim's window, and [`ProveError::NotAMember`] if the identity's leaf
    /// with `term` is not in `group`. The other errors mean the circuit
    /// misbehaved; the proof is checked before it is returned, so a bad one
    /// is never sent.
    pub fn prove(
        &self,
        identity: &Identity,
        term: Term,
        group: &Group,
        claim: &Claim,
    ) -> Result<AnonRight, ProveError> {
        if !term.covers(claim.window_end) {
            return Err(ProveError::OutsideTerm);
        }
        let member = group
            .index_of(term.leaf(identity.commitment()))
            .ok_or(ProveError::NotAMember)?;
        let path = group.proof(member);
        let mut siblings = path.siblings.clone();
        // `Group` holds at most 2^32 leaves, so the path fits the circuit.
        siblings.resize(DEPTH, Fr::from(0u8));

        let message = right_message(claim.window, &claim.key, &claim.tag_commit);
        let proven = self.circuit.prove(&[
            ("secret", &[identity.circuit_secret()]),
            ("start", &[Fr::from(term.start)]),
            ("end", &[Fr::from(term.end)]),
            ("merkleProofLength", &[Fr::from(path.siblings.len() as u64)]),
            ("merkleProofIndex", &[Fr::from(path.index)]),
            ("merkleProofSiblings", &siblings),
            // Both fit the field as they are: the message is shifted right
            // by a byte, and the scope is 3 · 2^128 + window · 2^64.
            ("message", &[Fr::from_be_bytes_mod_order(&message)]),
            (
                "scope",
                &[Fr::from_be_bytes_mod_order(&right_scope(claim.window))],
            ),
            ("windowEnd", &[Fr::from(claim.window_end)]),
        ])?;

        // The public signals: root, nullifier, message, scope, windowEnd.
        let root = group.root();
        if proven.public.first() != Some(&root.0) {
            return Err(ProveError::SelfCheck);
        }
        let nullifier = proven
            .public
            .get(1)
            .map(|n| FieldElement(*n).to_be_bytes())
            .ok_or(ProveError::SelfCheck)?;
        Ok(AnonRight::new(
            claim.window,
            Nullifier(nullifier),
            root.to_be_bytes(),
            claim.key,
            claim.tag_commit,
            proven.points,
        ))
    }
}

impl std::fmt::Debug for Prover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prover")
            .field("constraints", &self.circuit.constraints())
            .field("key_hash", &crate::hex::lower(&self.key_hash))
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_the_key_it_names() {
        let hash: [u8; 32] = Sha256::digest(ZKEY).into();
        assert_eq!(hash, Prover::BUNDLED_KEY_HASH);
        assert_eq!(
            hex::encode(Sha256::digest(GRAPH)),
            "9b3da5e635683854c9f1023ec3f3fcef4b235592d4503f2d722723dfe6a9af5e"
        );
    }

    #[test]
    fn loads_only_the_key_it_is_told_to() {
        let prover = Prover::with_key(ZKEY, &Prover::BUNDLED_KEY_HASH).expect("the bundled key");
        assert_eq!(prover.key_hash(), Prover::BUNDLED_KEY_HASH);

        let mut other = Prover::BUNDLED_KEY_HASH;
        other[0] ^= 1;
        assert_eq!(
            Prover::with_key(ZKEY, &other).err(),
            Some(LoadError::OtherKey)
        );

        // A good zkey, but of another circuit: Semaphore v4, depth 16.
        let semaphore: &[u8] = include_bytes!("../../tests/data/semaphore-16.zkey");
        let hash: [u8; 32] = Sha256::digest(semaphore).into();
        assert_eq!(
            Prover::with_key(semaphore, &hash).err(),
            Some(LoadError::OtherCircuit)
        );
    }

    #[test]
    fn a_term_covers_the_windows_ending_inside_it() {
        let term = Term {
            start: 100,
            end: 200,
        };
        assert!(!term.covers(100));
        assert!(term.covers(101));
        assert!(term.covers(200));
        assert!(!term.covers(201));
    }
}
