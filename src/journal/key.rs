//! The key a slot's day is delegated to.

use std::fmt;

use hkdf::Hkdf;
use p256::ecdsa::signature::hazmat::PrehashSigner as _;
use p256::ecdsa::{Signature, SigningKey};
use rand_core::{OsRng, RngCore as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use super::ping::{Ping, SignedPing};
use super::{Encoder, JournalParams};
use crate::id::{Epoch, StarId};

/// The salt of the derivation, naming it and its version.
const SALT: &[u8] = b"singula-right-key-v1";

/// How many candidates the derivation tries before giving up. Each fails
/// with probability about 2⁻³², so the limit is never reached in practice;
/// it only keeps the loop finite.
const MAX_CANDIDATES: u8 = 16;

/// The P-256 key a slot's day is delegated to: named in the day's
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
/// prk       = HKDF-Extract(salt = "singula-right-key-v1", ikm = slot secret, 32 bytes)
/// candidate = HKDF-Expand(prk, info = chainId ‖ domain ‖ window ‖ counter, 32 bytes)
///             counter = 0, 1, …: the first candidate in [1, n − 1] is the key
/// ```
///
/// with `chainId` and `window` 8 bytes big-endian and `counter` one byte —
/// FIPS 186-5's derivation by testing candidates (A.2.2).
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
/// let today = RightKey::derive(&[7; 32], params, Epoch(170))?;
/// let again = RightKey::derive(&[7; 32], params, Epoch(170))?;
/// assert_eq!(today.public_key(), again.public_key());
/// # Ok::<(), singula::journal::RightKeyError>(())
/// ```
pub struct RightKey {
    key: SigningKey,
}

/// Why a right key could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum RightKeyError {
    /// No candidate was a valid scalar: in practice, never.
    #[error("no valid P-256 scalar among the derived candidates")]
    NoScalar,
    /// The bytes given are not a valid P-256 secret key.
    #[error("not a valid P-256 secret key")]
    BadSecret,
}

impl RightKey {
    /// The key of the slot whose secret is `slot_secret`, for `window`.
    ///
    /// # Errors
    ///
    /// Returns [`RightKeyError::NoScalar`] if no candidate is a valid
    /// scalar, which happens with probability about 2⁻⁵¹².
    pub fn derive(
        slot_secret: &[u8; 32],
        params: JournalParams,
        window: Epoch,
    ) -> Result<Self, RightKeyError> {
        let hkdf = Hkdf::<Sha256>::new(Some(SALT), slot_secret);
        for counter in 0..MAX_CANDIDATES {
            let mut info = Encoder::default();
            info.params(params).u64(window.0).u8(counter);
            let mut candidate = Zeroizing::new([0u8; 32]);
            hkdf.expand(&info.into_bytes(), candidate.as_mut())
                .map_err(|_| RightKeyError::NoScalar)?;
            // Rejects zero and anything at or above the group order.
            if let Ok(key) = SigningKey::from_slice(candidate.as_ref()) {
                return Ok(Self { key });
            }
        }
        Err(RightKeyError::NoScalar)
    }

    /// A fresh random key: a device's key for wallet rights.
    #[must_use]
    pub fn generate() -> Self {
        loop {
            let mut secret = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(secret.as_mut());
            // Out of range once in about 2^32 draws.
            if let Ok(key) = SigningKey::from_slice(secret.as_ref()) {
                return Self { key };
            }
        }
    }

    /// A key kept before, from [`secret_bytes`](Self::secret_bytes).
    ///
    /// # Errors
    ///
    /// Returns [`RightKeyError::BadSecret`] if the bytes are zero or not
    /// below the group order.
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Result<Self, RightKeyError> {
        SigningKey::from_slice(secret)
            .map(|key| Self { key })
            .map_err(|_| RightKeyError::BadSecret)
    }

    /// The secret scalar, 32 bytes big-endian, to keep a generated key
    /// between runs.
    ///
    /// # Security
    ///
    /// Whoever holds these bytes can sign under every right that names the
    /// key. Keep them where the application keeps its other secrets; they
    /// are wiped when the returned value drops.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.key.to_bytes().into())
    }

    /// The public key as records write it: `x` and `y`, 32 bytes each,
    /// big-endian.
    #[must_use]
    pub fn public_key(&self) -> ([u8; 32], [u8; 32]) {
        let point = self.key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        let mut x = [0; 32];
        let mut y = [0; 32];
        x.copy_from_slice(&bytes[1..33]);
        y.copy_from_slice(&bytes[33..65]);
        (x, y)
    }

    /// Signs `ping`.
    #[must_use]
    pub fn sign_ping(&self, params: JournalParams, ping: Ping) -> SignedPing {
        let (r, s) = self.sign(&ping.hash(params));
        SignedPing::new(ping, r, s)
    }

    /// The signature that opens a session at Control Plane `cp`, `r ‖ s`:
    /// over the Control Plane's single-use `challenge` and the public key
    /// the node's credentials are to be sealed to; see [`open_digest`].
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
        let (r, s) = self.sign(&open_digest(params, challenge, cp, session_public_key));
        let mut out = [0; 64];
        out[..32].copy_from_slice(&r);
        out[32..].copy_from_slice(&s);
        out
    }

    /// ECDSA over a SHA-256 digest computed by the caller: what Android
    /// Keystore and `WebCrypto` call ECDSA-SHA256 over the digest's preimage.
    fn sign(&self, digest: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
        // Signing a 32-byte prehash with a valid key does not fail.
        let signature: Signature = self
            .key
            .sign_prehash(digest)
            .unwrap_or_else(|_| unreachable!("a 32-byte prehash always signs"));
        let (r, s) = signature.split_bytes();
        (r.into(), s.into())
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
    use super::*;
    use crate::id::Address;

    fn params(chain: u64) -> JournalParams {
        JournalParams::new(chain, Address([1; 20]), Address([2; 20]))
    }

    #[test]
    fn the_derivation_is_pinned() {
        // A change here changes every subscriber's key for every day.
        // Recomputed independently from the formula in the type's docs, with
        // HKDF-SHA256 over the same inputs.
        let p = params(421_614).with_domain([0xab; 32]);
        let key = RightKey::derive(&[7; 32], p, Epoch(170)).expect("derives");
        let (x, _) = key.public_key();
        assert_eq!(hex::encode(x), DERIVED_X);
    }

    /// `x` of the key derived from secret `[7; 32]`, chain 421614, domain
    /// `[0xab; 32]`, window 170.
    const DERIVED_X: &str = "bd543bbe78ce673a3a25c6b3ca7ac861d4102ebe310af731cf617be57eb9cf16";

    #[test]
    fn slots_days_and_networks_get_different_keys() {
        let key = |secret: u8, chain: u64, window: u64| {
            RightKey::derive(&[secret; 32], params(chain), Epoch(window))
                .expect("derives")
                .public_key()
        };
        let base = key(7, 421_614, 170);
        assert_ne!(base, key(8, 421_614, 170), "another slot");
        assert_ne!(base, key(7, 421_614, 171), "another day");
        assert_ne!(base, key(7, 42_161, 170), "another chain");
    }

    #[test]
    fn a_kept_key_comes_back() {
        let key = RightKey::generate();
        let again = RightKey::from_secret_bytes(&key.secret_bytes()).expect("a valid secret");
        assert_eq!(key.public_key(), again.public_key());
        assert_eq!(
            RightKey::from_secret_bytes(&[0; 32]).err(),
            Some(RightKeyError::BadSecret)
        );
    }

    #[test]
    fn debug_shows_no_secret() {
        let key = RightKey::generate();
        assert_eq!(format!("{key:?}"), "RightKey { .. }");
    }
}
