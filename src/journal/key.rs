//! The key a slot's day is delegated to.

use std::fmt;

use ed25519_dalek::{Signer as _, SigningKey};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::ping::{Ping, SignedPing};
use super::scheme::{RightPublicKey, RightSignature};
use super::{Encoder, JournalParams};
use crate::id::{Epoch, StarId};

/// The salt of the derivation, naming it and its version.
const SALT: &[u8] = b"singula-right-key-v2";

/// The Ed25519 key a slot's day is delegated to: named in the day's
/// [`Right`](super::Right), it signs the session opens and pings made under
/// it.
///
/// An anonymous right's key is [derived](Self::derive) from the slot's
/// identity, so every device of a subscription derives the same key for the
/// same slot and day. A wallet right's key is a device's own,
/// [generated](Self::generate) once and kept: each device has the Orbit's
/// owner delegate the slot to its key.
///
/// ```text
/// prk  = HKDF-Extract(salt = "singula-right-key-v2", ikm = slot secret, 32 bytes)
/// seed = HKDF-Expand(prk, info = chainId ‖ domain ‖ window, 32 bytes)
/// ```
///
/// with `chainId` and `window` 8 bytes big-endian. The seed is the Ed25519
/// secret key (RFC 8032): every 32 bytes are one.
///
/// # Security
///
/// The key lives in memory and is wiped when dropped. A hardware keystore
/// cannot hold a derived key, because it would generate a different key on
/// every device.
///
/// # Examples
///
/// ```
/// # use singula::{Address, Epoch};
/// # use singula::journal::{JournalParams, RightKey};
/// let params = JournalParams::new(421_614, Address([1; 20]), Address([2; 20]));
/// let today = RightKey::derive(&[7; 32], params, Epoch(170));
/// let again = RightKey::derive(&[7; 32], params, Epoch(170));
/// assert_eq!(today.public_key(), again.public_key());
/// ```
pub struct RightKey {
    key: SigningKey,
}

impl RightKey {
    /// The key of the slot whose secret is `slot_secret`, for `window`.
    #[must_use]
    pub fn derive(slot_secret: &[u8; 32], params: JournalParams, window: Epoch) -> Self {
        let mut info = Encoder::default();
        info.params(params).u64(window.0);
        let mut seed = Zeroizing::new([0u8; 32]);
        Hkdf::<Sha256>::new(Some(SALT), slot_secret)
            .expand(&info.into_bytes(), seed.as_mut())
            .unwrap_or_else(|_| unreachable!("32 bytes are within HKDF-SHA256's output"));
        Self::from_secret_bytes(&seed)
    }

    /// A fresh random key: a device's key for wallet rights.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            key: SigningKey::generate(&mut OsRng),
        }
    }

    /// A key kept before, from [`secret_bytes`](Self::secret_bytes).
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(secret),
        }
    }

    /// The secret key, the 32-byte Ed25519 seed, to keep a generated key
    /// between runs.
    ///
    /// # Security
    ///
    /// Whoever holds these bytes can sign under every right that names the
    /// key. Keep them where the application keeps its other secrets; they
    /// are wiped when the returned value drops.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes())
    }

    /// The public key, as records write it.
    #[must_use]
    pub fn public_key(&self) -> RightPublicKey {
        RightPublicKey::Ed25519(self.key.verifying_key().to_bytes())
    }

    /// Signs `ping`: its 32-byte [`hash`](Ping::hash) is the message.
    #[must_use]
    pub fn sign_ping(&self, params: JournalParams, ping: Ping) -> SignedPing {
        let signature = self.sign(&ping.hash(params));
        SignedPing::new(ping, signature)
    }

    /// The signature that opens a session at Control Plane `cp`: over the
    /// Control Plane's single-use `challenge` and the public key the node's
    /// credentials are to be sealed to; see [`open_digest`]. 64 bytes,
    /// without the scheme: the right's key names it.
    ///
    /// # Security
    ///
    /// A right can be copied — a client hands it to every Control Plane it
    /// uses, and the settlement publishes it — but this signature cannot be
    /// made without the key, and names the Control Plane and the session
    /// key, so a copied right opens nothing.
    #[must_use]
    pub fn sign_open(
        &self,
        params: JournalParams,
        challenge: &[u8; 32],
        cp: StarId,
        session_public_key: &[u8],
    ) -> [u8; 64] {
        let RightSignature::Ed25519(signature) =
            self.sign(&open_digest(params, challenge, cp, session_public_key));
        signature
    }

    /// Ed25519 over a 32-byte digest the caller computed: the digest is the
    /// message, not hashed again.
    fn sign(&self, digest: &[u8; 32]) -> RightSignature {
        RightSignature::Ed25519(self.key.sign(digest).to_bytes())
    }
}

/// What a right's key signs to open a session at Control Plane `cp`:
///
/// ```text
/// SHA-256("singula-open-v1" ‖ chainId ‖ domain ‖ challenge ‖ cp ‖ session key)
/// ```
#[must_use]
pub fn open_digest(
    params: JournalParams,
    challenge: &[u8; 32],
    cp: StarId,
    session_public_key: &[u8],
) -> [u8; 32] {
    let mut e = Encoder::tagged("singula-open-v1");
    e.params(params)
        .bytes(challenge)
        .u64(cp.0)
        .bytes(session_public_key);
    Sha256::digest(e.into_bytes()).into()
}

impl fmt::Debug for RightKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RightKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::{Signature, VerifyingKey};

    use super::*;
    use crate::id::Address;

    fn params(chain: u64) -> JournalParams {
        JournalParams::new(chain, Address([1; 20]), Address([2; 20]))
    }

    #[test]
    fn the_derivation_is_pinned() {
        // A change here changes every subscriber's key for every day.
        // Recomputed independently from the formula in the type's docs, with
        // HKDF-SHA256 and Ed25519 from Node's crypto.
        let p = params(421_614).with_domain([0xab; 32]);
        let key = RightKey::derive(&[7; 32], p, Epoch(170));
        assert_eq!(hex::encode(key.public_key().as_bytes()), DERIVED);
    }

    /// The public key derived from secret `[7; 32]`, chain 421614, domain
    /// `[0xab; 32]`, window 170.
    const DERIVED: &str = "f20afa30a574e1f298424eaf0beb019f523bf13375b483f426f1b0a77c9987fe";

    #[test]
    fn slots_days_and_networks_get_different_keys() {
        let key = |secret: u8, chain: u64, window: u64| {
            RightKey::derive(&[secret; 32], params(chain), Epoch(window)).public_key()
        };
        let base = key(7, 421_614, 170);
        assert_ne!(base, key(8, 421_614, 170), "another slot");
        assert_ne!(base, key(7, 421_614, 171), "another day");
        assert_ne!(base, key(7, 42_161, 170), "another chain");
    }

    #[test]
    fn a_kept_key_comes_back() {
        let key = RightKey::generate();
        let again = RightKey::from_secret_bytes(&key.secret_bytes());
        assert_eq!(key.public_key(), again.public_key());
    }

    #[test]
    fn the_open_signature_is_over_the_digest() {
        let p = params(1);
        let key = RightKey::generate();
        let sig = key.sign_open(p, &[3; 32], StarId(7), b"session key");
        let RightPublicKey::Ed25519(public) = key.public_key();
        let verifying = VerifyingKey::from_bytes(&public).expect("a valid key");
        let digest = open_digest(p, &[3; 32], StarId(7), b"session key");
        assert!(
            verifying
                .verify_strict(&digest, &Signature::from_bytes(&sig))
                .is_ok()
        );
    }

    #[test]
    fn debug_shows_no_secret() {
        let key = RightKey::generate();
        assert_eq!(format!("{key:?}"), "RightKey { .. }");
    }
}
