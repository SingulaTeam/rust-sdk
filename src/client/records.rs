//! The records the SDK keeps in a [`Store`]: what is costly to make again.
//!
//! | Key                                        | Holds                                      | Secret |
//! |--------------------------------------------|--------------------------------------------|--------|
//! | `identity/<wallet>`                        | the wallet's identity secret               | yes    |
//! | `sign-in/<cp>/<wallet>`                    | the wallet's sign-in to a Control Plane    | yes    |
//! | `right/<wallet>/<slot>`                    | the slot's right for its last window       | yes    |
//! | `subscriber-tree/<chain>/<registry>`       | the subscriber tree, every level           | no     |
//! | `proving-key/<sha256>`                     | a circuit's proving key, by its hash       | no     |
//!
//! An identity takes a wallet signature to derive and a sign-in another;
//! keeping them saves the user a prompt on every start. A right takes a phone
//! a second or more to prove, and serves a whole day; it names what the slot
//! did that day, so it is kept as a secret. The tree takes minutes to hash on
//! a phone once it is large, and a proving key megabytes to download.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::auth::WalletAuth;
use super::store::{Key, Store, StoreError};
use super::wallet::WalletSignature;
use crate::chain::DirectSettlement;
use crate::id::{Address, StarId, UnixTime};
use crate::journal::Right;
use crate::zk::{Group, Identity};

/// The [`Store`] seen as the SDK's records.
pub(crate) struct Records<'a, S>(pub(crate) &'a S);

/// A sign-in as stored.
#[derive(Serialize, Deserialize)]
struct StoredSignIn {
    control_plane: u64,
    wallet: String,
    nonce: String,
    issued_at: i64,
    #[serde(with = "hex_bytes")]
    signature: Vec<u8>,
}

impl<S: Store> Records<'_, S> {
    /// The identity this wallet derived before, if it was kept.
    pub(crate) async fn identity(&self, wallet: Address) -> Result<Option<Identity>, StoreError> {
        let key = Key::secret(format!("identity/{}", hex_address(wallet)));
        let Some(bytes) = self.0.get(&key).await? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| StoreError::Corrupt(key.to_string()))?;
        Identity::from_secret(text)
            .map(Some)
            .map_err(|_| StoreError::Corrupt(key.to_string()))
    }

    pub(crate) async fn keep_identity(
        &self,
        wallet: Address,
        identity: &Identity,
    ) -> Result<(), StoreError> {
        let key = Key::secret(format!("identity/{}", hex_address(wallet)));
        self.0.put(&key, identity.secret().as_bytes()).await
    }

    /// The wallet's sign-in to `cp`, while it still has a day to run.
    pub(crate) async fn sign_in(
        &self,
        cp: StarId,
        wallet: Address,
    ) -> Result<Option<WalletAuth>, StoreError> {
        let key = sign_in_key(cp, wallet);
        let Some(stored) = self.json::<StoredSignIn>(&key).await? else {
            return Ok(None);
        };
        let corrupt = || StoreError::Corrupt(key.to_string());
        let signature: [u8; 65] = stored.signature.try_into().map_err(|_| corrupt())?;
        let auth = WalletAuth::from_parts(
            StarId(stored.control_plane),
            stored.wallet.parse().map_err(|_| corrupt())?,
            stored.nonce,
            UnixTime(stored.issued_at),
            WalletSignature(signature),
        )
        .map_err(|_| corrupt())?;
        // A sign-in about to lapse would fail mid-session; sign again instead.
        let fresh = auth.expires_at().0 - UnixTime::now().0 > 24 * 60 * 60;
        Ok(fresh.then_some(auth))
    }

    pub(crate) async fn keep_sign_in(&self, auth: &WalletAuth) -> Result<(), StoreError> {
        let stored = StoredSignIn {
            control_plane: auth.control_plane().0,
            wallet: auth.wallet().to_string(),
            nonce: auth.nonce().to_owned(),
            issued_at: auth.issued_at().0,
            signature: auth.signature().0.to_vec(),
        };
        self.put_json(&sign_in_key(auth.control_plane(), auth.wallet()), &stored)
            .await
    }

    /// The right last made for slot `slot` of `wallet`, if it was made under
    /// `settlement`. `None` too if what was kept does not read as one: it is
    /// proved again then.
    pub(crate) async fn right(
        &self,
        wallet: Address,
        slot: u8,
        settlement: &DirectSettlement,
    ) -> Result<Option<Right>, StoreError> {
        let Some(bytes) = self.0.get(&right_key(wallet, slot)).await? else {
            return Ok(None);
        };
        let Some((record, digest)) = bytes.split_last_chunk::<32>() else {
            return Ok(None);
        };
        Ok((right_digest(record, settlement) == *digest)
            .then(|| Right::decode(record))
            .flatten())
    }

    /// Keeps `right`, made under `settlement`, in place of the slot's last.
    pub(crate) async fn keep_right(
        &self,
        wallet: Address,
        slot: u8,
        settlement: &DirectSettlement,
        right: &Right,
    ) -> Result<(), StoreError> {
        let mut bytes = right.encode();
        let digest = right_digest(&bytes, settlement);
        bytes.extend_from_slice(&digest);
        self.0.put(&right_key(wallet, slot), &bytes).await
    }

    /// The subscriber tree of registry `registry` on chain `chain`, as last
    /// kept; `None` if none was, or what was kept does not read as a tree —
    /// it is built again from the chain then.
    pub(crate) async fn subscriber_tree(
        &self,
        chain: u64,
        registry: Address,
    ) -> Result<Option<Group>, StoreError> {
        let bytes = self.0.get(&tree_key(chain, registry)).await?;
        Ok(bytes.as_deref().and_then(Group::from_bytes))
    }

    pub(crate) async fn keep_subscriber_tree(
        &self,
        chain: u64,
        registry: Address,
        tree: &Group,
    ) -> Result<(), StoreError> {
        self.0
            .put(&tree_key(chain, registry), &tree.to_bytes())
            .await
    }

    /// The proving key whose SHA-256 is `hash`, if one was kept. Not
    /// checked here: the prover checks it against the hash.
    pub(crate) async fn proving_key(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>, StoreError> {
        self.0.get(&proving_key_key(hash)).await
    }

    pub(crate) async fn keep_proving_key(
        &self,
        hash: &[u8; 32],
        zkey: &[u8],
    ) -> Result<(), StoreError> {
        self.0.put(&proving_key_key(hash), zkey).await
    }

    async fn json<T: for<'de> Deserialize<'de>>(&self, key: &Key) -> Result<Option<T>, StoreError> {
        match self.0.get(key).await? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|_| StoreError::Corrupt(key.to_string())),
            None => Ok(None),
        }
    }

    async fn put_json<T: Serialize>(&self, key: &Key, value: &T) -> Result<(), StoreError> {
        let bytes = serde_json::to_vec(value).map_err(|e| StoreError::Backend(e.into()))?;
        self.0.put(key, &bytes).await
    }
}

fn sign_in_key(cp: StarId, wallet: Address) -> Key {
    Key::secret(format!("sign-in/{}/{}", cp.0, hex_address(wallet)))
}

fn right_key(wallet: Address, slot: u8) -> Key {
    Key::secret(format!("right/{}/{slot}", hex_address(wallet)))
}

/// Tells a right kept whole, and made under `settlement`, from any other.
fn right_digest(record: &[u8], settlement: &DirectSettlement) -> [u8; 32] {
    Sha256::new()
        .chain_update(settlement.address.0)
        .chain_update(settlement.subscribers.0)
        .chain_update(record)
        .finalize()
        .into()
}

fn tree_key(chain: u64, registry: Address) -> Key {
    Key::public(format!("subscriber-tree/{chain}/{}", hex_address(registry)))
}

fn proving_key_key(hash: &[u8; 32]) -> Key {
    Key::public(format!("proving-key/{}", crate::hex::lower(hash)))
}

/// An address as a key segment: lowercase hex, no prefix.
fn hex_address(a: Address) -> String {
    crate::hex::lower(&a.0)
}

mod hex_bytes {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::hex::lower(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(d)?;
        alloy_primitives::hex::decode(text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::super::store::MemoryStore;
    use super::super::wallet::{LocalWallet, Wallet as _};
    use super::*;
    use crate::id::Epoch;
    use crate::journal::{JournalParams, Nullifier};

    #[tokio::test]
    async fn keeps_an_identity_and_a_sign_in() {
        let store = MemoryStore::new();
        let records = Records(&store);
        let wallet = LocalWallet::random();
        let identity = Identity::from_signature("0xabc");
        records
            .keep_identity(wallet.address(), &identity)
            .await
            .expect("keeps");
        let back = records
            .identity(wallet.address())
            .await
            .expect("reads")
            .expect("kept");
        assert_eq!(back.commitment(), identity.commitment());

        let auth = WalletAuth::sign(&wallet, StarId(8)).await.expect("signs");
        records.keep_sign_in(&auth).await.expect("keeps");
        assert_eq!(
            records
                .sign_in(StarId(8), wallet.address())
                .await
                .expect("reads"),
            Some(auth)
        );
        assert_eq!(
            records
                .sign_in(StarId(9), wallet.address())
                .await
                .expect("reads"),
            None
        );
    }

    #[tokio::test]
    async fn a_right_comes_back_whole_and_under_its_settlement_only() {
        let store = MemoryStore::new();
        let records = Records(&store);
        let wallet = Address([1; 20]);
        let settlement = |subscribers: u8| DirectSettlement {
            address: Address([2; 20]),
            from: Epoch(1),
            subscribers: Address([subscribers; 20]),
            clock: Address([4; 20]),
            verifiers: Address([5; 20]),
        };
        let key = Identity::from_signature("0xabc")
            .right_key(JournalParams::new(1, Address([6; 20])), Epoch(9))
            .public_key();
        let points = std::array::from_fn(|i| [u8::try_from(i).unwrap_or(0) + 10; 32]);
        let right = Right::new(Epoch(9), Nullifier([7; 32]), [8; 32], key, [9; 32], points);
        records
            .keep_right(wallet, 2, &settlement(3), &right)
            .await
            .expect("keeps");
        let kept = async |slot, subscribers| {
            records
                .right(wallet, slot, &settlement(subscribers))
                .await
                .expect("reads")
        };
        assert_eq!(kept(2, 3).await, Some(right));
        assert_eq!(kept(1, 3).await, None, "another slot's");
        assert_eq!(kept(2, 4).await, None, "made for another registry");

        let name = right_key(wallet, 2);
        assert!(name.is_secret());
        let mut bytes = store.get(&name).await.expect("reads").expect("kept");
        bytes[200] ^= 1;
        store.put(&name, &bytes).await.expect("puts");
        assert_eq!(kept(2, 3).await, None, "spoiled since");
    }

    #[tokio::test]
    async fn keeps_the_tree_and_a_proving_key_in_the_open() {
        let store = MemoryStore::new();
        let records = Records(&store);
        let registry = Address([5; 20]);
        let leaves: Vec<_> = (1..=5u64)
            .map(|i| {
                crate::zk::FieldElement::from_be_bytes(
                    &alloy_primitives::U256::from(i).to_be_bytes(),
                )
                .expect("small")
            })
            .collect();
        let tree = Group::new(&leaves).expect("a tree");
        records
            .keep_subscriber_tree(1, registry, &tree)
            .await
            .expect("keeps");
        let back = records
            .subscriber_tree(1, registry)
            .await
            .expect("reads")
            .expect("kept");
        assert_eq!((back.len(), back.root()), (tree.len(), tree.root()));
        assert!(
            records
                .subscriber_tree(2, registry)
                .await
                .expect("reads")
                .is_none()
        );
        // A tree that does not read is built again, not an error.
        store
            .put(&tree_key(1, registry), b"garbage")
            .await
            .expect("puts");
        assert!(
            records
                .subscriber_tree(1, registry)
                .await
                .expect("reads")
                .is_none()
        );
        assert!(!tree_key(1, registry).is_secret());

        records
            .keep_proving_key(&[3; 32], b"zkey")
            .await
            .expect("keeps");
        assert_eq!(
            records
                .proving_key(&[3; 32])
                .await
                .expect("reads")
                .as_deref(),
            Some(&b"zkey"[..])
        );
        assert!(!proving_key_key(&[3; 32]).is_secret());
    }
}
