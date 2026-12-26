//! The P-256 key a slot's day is delegated to.

use std::fmt;

use hkdf::Hkdf;
use p256::ecdsa::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use rand_core::{OsRng, RngCore as _};
use sha2::Sha256;
use sha3::{Digest as _, Keccak256};
use zeroize::Zeroizing;

use super::ping::{Ping, SignedPing};
use super::{Encoder, JournalParams, SCHEME_P256};
use crate::id::{Epoch, SessionId, StarId};

/// The salt of the derivation, naming it and its version.
const SALT: &[u8] = b"singula-right-key-v3";

/// A right's public key: a P-256 point, uncompressed, without its leading
/// `0x04`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct PublicKey {
    x: [u8; 32],
    y: [u8; 32],
}

impl PublicKey {
    /// The key with affine coordinates `x` and `y`, big-endian; `None` if
    /// they are not a point on P-256.
    #[must_use]
    pub fn from_coordinates(x: [u8; 32], y: [u8; 32]) -> Option<Self> {
        let key = Self { x, y };
        key.verifying_key().map(|_| key)
    }

    /// The x coordinate, big-endian.
    #[must_use]
    pub const fn x(&self) -> &[u8; 32] {
        &self.x
    }

    /// The y coordinate, big-endian.
    #[must_use]
    pub const fn y(&self) -> &[u8; 32] {
        &self.y
    }

    /// The key's hash, as the settlement stores it:
    /// `keccak256(u8 2 ‖ x ‖ y)`, 2 naming P-256.
    #[must_use]
    pub fn hash(&self) -> [u8; 32] {
        Keccak256::new()
            .chain_update([SCHEME_P256])
            .chain_update(self.x)
            .chain_update(self.y)
            .finalize()
            .into()
    }

    /// Whether `signature`, `r ‖ s`, is the key's over `digest`, taken as it
    /// is and not hashed again, with `s` in the lower half of the order: the
    /// only form the settlement accepts.
    #[must_use]
    pub fn verify(&self, digest: &[u8; 32], signature: &[u8; 64]) -> bool {
        let (Some(key), Ok(signature)) = (self.verifying_key(), Signature::from_slice(signature))
        else {
            return false;
        };
        signature.normalize_s() == signature && key.verify_prehash(digest, &signature).is_ok()
    }

    fn verifying_key(&self) -> Option<VerifyingKey> {
        let mut sec1 = [0u8; 65];
        sec1[0] = 0x04;
        sec1[1..33].copy_from_slice(&self.x);
        sec1[33..].copy_from_slice(&self.y);
        VerifyingKey::from_sec1_bytes(&sec1).ok()
    }

    fn of(key: &VerifyingKey) -> Self {
        let point = key.to_sec1_point(false);
        let mut x = [0u8; 32];
        let mut y = [0u8; 32];
        x.copy_from_slice(&point.as_bytes()[1..33]);
        y.copy_from_slice(&point.as_bytes()[33..65]);
        Self { x, y }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey(04")?;
        self.x
            .iter()
            .chain(&self.y)
            .try_for_each(|b| write!(f, "{b:02x}"))?;
        write!(f, ")")
    }
}

/// The P-256 key a slot's day is delegated to: named in the day's
/// [`Right`](super::Right), it signs the session opens and pings made under
/// it.
///
/// It is [derived](Self::derive) from the slot's identity, so every device
/// of a subscription derives the same key for the same slot and day.
///
/// ```text
/// prk = HKDF-Extract(salt = "singula-right-key-v3", ikm = slot secret)
/// d_i = HKDF-Expand(prk, info = chainId ‖ domain ‖ window ‖ u8 i, 32 bytes)
/// ```
///
/// with `chainId` and `window` 8 bytes big-endian. The secret scalar is the
/// first `d_i`, for `i` = 0, 1, …, that lies in [1, n), read big-endian;
/// `d_0` is out of range about once in 2³².
///
/// Signatures are deterministic (RFC 6979) with `s` in the lower half of the
/// order, the only form the settlement accepts. A digest is signed as it
/// is, not hashed again.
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
/// # use singula::journal::JournalParams;
/// # use singula::journal::RightKey;
/// let params = JournalParams::new(421_614, Address([1; 20]));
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
        let prk = Hkdf::<Sha256>::new(Some(SALT), slot_secret);
        first_scalar(|i| {
            let mut info = Encoder::default();
            info.params(params).u64(window.0).u8(i);
            let mut d = Zeroizing::new([0u8; 32]);
            prk.expand(&info.into_bytes(), d.as_mut())
                .unwrap_or_else(|_| unreachable!("32 bytes are within HKDF-SHA256's output"));
            d
        })
    }

    /// A fresh random key from the operating system's generator. A right can
    /// be proved for any key, but other devices of the subscription cannot
    /// derive this one.
    #[must_use]
    pub fn generate() -> Self {
        first_scalar(|_| {
            let mut d = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(d.as_mut());
            d
        })
    }

    /// A key kept before, from [`secret_bytes`](Self::secret_bytes); `None`
    /// if the bytes are not a scalar in [1, n).
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Option<Self> {
        SigningKey::from_slice(secret).ok().map(|key| Self { key })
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
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(&self.key.to_bytes());
        out
    }

    /// The public key, as records write it.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        PublicKey::of(self.key.verifying_key())
    }

    /// Signs `ping`: its [`digest`](Ping::digest) is the message.
    #[must_use]
    pub fn sign_ping(&self, params: JournalParams, ping: Ping) -> SignedPing {
        let signature = self.sign(&ping.digest(params));
        SignedPing::new(ping, self.public_key(), signature)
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
        self.sign(&open_digest(params, challenge, cp, session_public_key))
    }

    /// The signature that ends `session` at Control Plane `cp`, `r ‖ s`; see
    /// [`end_digest`]. The key is that of the right the session pings under.
    #[must_use]
    pub fn sign_end(&self, params: JournalParams, session: &SessionId, cp: StarId) -> [u8; 64] {
        self.sign(&end_digest(params, session, cp))
    }

    /// `r ‖ s` over a 32-byte digest the caller computed, low `s`.
    fn sign(&self, digest: &[u8; 32]) -> [u8; 64] {
        let signature: Signature = self
            .key
            .sign_prehash(digest)
            .unwrap_or_else(|_| unreachable!("a 32-byte digest is a valid prehash"));
        signature.normalize_s().to_bytes().into()
    }
}

/// The key of the first candidate `next(0)`, `next(1)`, … that is a scalar
/// in [1, n).
fn first_scalar(mut next: impl FnMut(u8) -> Zeroizing<[u8; 32]>) -> RightKey {
    // Each candidate is out of range with probability below 2⁻³²: 256 of
    // them never all are.
    (0..=u8::MAX)
        .find_map(|i| RightKey::from_secret_bytes(&next(i)))
        .unwrap_or_else(|| unreachable!("256 candidates out of range"))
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
    <Sha256 as sha2::Digest>::digest(e.into_bytes()).into()
}

/// What a right's key signs to end `session` at Control Plane `cp`:
///
/// ```text
/// SHA-256("singula-end-v1" ‖ chainId ‖ domain ‖ the session's 16 bytes ‖ cp)
/// ```
#[must_use]
pub fn end_digest(params: JournalParams, session: &SessionId, cp: StarId) -> [u8; 32] {
    let mut e = Encoder::tagged("singula-end-v1");
    e.params(params).bytes(&session.to_bytes()).u64(cp.0);
    <Sha256 as sha2::Digest>::digest(e.into_bytes()).into()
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
        JournalParams::new(chain, Address([1; 20]))
    }

    #[test]
    fn the_derivation_is_pinned() {
        // A change here changes every subscriber's key for every day.
        // Recomputed independently from the formula in the type's docs, with
        // HKDF-SHA256 and P-256 from Node's crypto.
        let p = params(421_614).with_domain([0xab; 32]);
        let key = RightKey::derive(&[7; 32], p, Epoch(170)).public_key();
        assert_eq!(hex::encode(key.x()), DERIVED_X);
        assert_eq!(hex::encode(key.y()), DERIVED_Y);
    }

    /// The public key derived from secret `[7; 32]`, chain 421614, domain
    /// `[0xab; 32]`, window 170.
    const DERIVED_X: &str = "b98a4055612301accaebd6e452bc9a784c4a4a53ebfbb1de6b653d80912dc690";
    const DERIVED_Y: &str = "94ba5eaaa06291e4e332a212bfefe84fc6d2cedd22ad819c2b46b5904c824f88";

    #[test]
    fn a_candidate_out_of_range_is_skipped() {
        // n, the group order, then n − 1: the first is no scalar.
        let n = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
        let n_minus_1 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";
        let mut asked = Vec::new();
        let key = first_scalar(|i| {
            asked.push(i);
            let hex = if i == 0 { n } else { n_minus_1 };
            let mut d = Zeroizing::new([0u8; 32]);
            d.copy_from_slice(&hex::decode(hex).unwrap_or_else(|_| unreachable!()));
            d
        });
        assert_eq!(asked, [0, 1]);
        assert_eq!(hex::encode(key.secret_bytes()), n_minus_1);
        assert!(RightKey::from_secret_bytes(&[0; 32]).is_none(), "zero");
    }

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
        let again = RightKey::from_secret_bytes(&key.secret_bytes()).expect("a scalar");
        assert_eq!(key.public_key(), again.public_key());
    }

    #[test]
    fn signatures_are_deterministic_low_s_and_verify() {
        let key = RightKey::derive(&[7; 32], params(1), Epoch(3));
        let public = key.public_key();
        for i in 0..32u8 {
            let digest = [i; 32];
            let signature = key.sign(&digest);
            assert_eq!(signature, key.sign(&digest), "RFC 6979");
            assert!(public.verify(&digest, &signature));
            // The high-s twin is the same signature to P-256, not to the
            // settlement.
            let rs = Signature::from_slice(&signature).expect("a signature");
            let twin = Signature::from_scalars(rs.r(), -*rs.s()).expect("a signature");
            assert!(!public.verify(&digest, &twin.to_bytes().into()));
        }
        assert!(
            !public.verify(&[1; 32], &key.sign(&[2; 32])),
            "another digest"
        );
    }

    #[test]
    fn the_open_signature_is_over_the_digest() {
        let p = params(1);
        let key = RightKey::generate();
        let signature = key.sign_open(p, &[3; 32], StarId(7), b"session key");
        let digest = open_digest(p, &[3; 32], StarId(7), b"session key");
        assert!(key.public_key().verify(&digest, &signature));
    }

    #[test]
    fn the_end_signature_is_over_the_pinned_digest() {
        // Computed by the Control Plane's own code.
        let p = params(421_614).with_domain([0xab; 32]);
        let session = SessionId::from_bytes(std::array::from_fn(|i| {
            u8::try_from(i + 1).unwrap_or_default()
        }));
        let digest = end_digest(p, &session, StarId(8));
        assert_eq!(
            hex::encode(digest),
            "adfb91d9c15bb0c73f11699a2e84888abdc0da8eb7a5103eddfcc548fe0bcd93"
        );
        let key = RightKey::generate();
        let signature = key.sign_end(p, &session, StarId(8));
        assert!(key.public_key().verify(&digest, &signature));
    }

    #[test]
    fn a_point_off_the_curve_is_no_key() {
        let key = RightKey::generate().public_key();
        assert_eq!(PublicKey::from_coordinates(*key.x(), *key.y()), Some(key));
        let mut y = *key.y();
        y[31] ^= 1;
        assert_eq!(PublicKey::from_coordinates(*key.x(), y), None);
    }

    #[test]
    fn debug_shows_no_secret() {
        let key = RightKey::generate();
        assert_eq!(format!("{key:?}"), "RightKey { .. }");
    }
}
