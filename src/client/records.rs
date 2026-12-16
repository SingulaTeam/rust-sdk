//! The records the SDK keeps in a [`Store`]: what is costly to make again.
//!
//! | Key                                        | Holds                                      | Secret |
//! |--------------------------------------------|--------------------------------------------|--------|
//! | `identity/<wallet>`                        | the wallet's identity secret               | yes    |
//! | `sign-in/<cp>/<wallet>`                    | the wallet's sign-in to a Control Plane    | yes    |
//! | `wallet-grant/<chain>/<wallet>/<orbit>/<slot>` | a device key and its wallet grant      | yes    |
//! | `subscriber-tree/<chain>/<registry>`       | the subscriber tree, every level           | no     |
//! | `proving-key/<sha256>`                     | a circuit's proving key, by its hash       | no     |
//!
//! An identity takes a wallet signature to derive, a sign-in another, and a
//! wallet grant a third; keeping them saves the user a prompt on every
//! start. The tree takes minutes to hash on a phone once it is large, and a
//! proving key megabytes to download.

use serde::{Deserialize, Serialize};

use super::auth::WalletAuth;
use super::store::{Key, Store, StoreError};
use super::wallet::WalletSignature;
use crate::id::{Address, Epoch, StarId, UnixTime};
use crate::journal::RightKey;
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

/// A device key for a wallet slot, and the owner's grant of the slot to it.
pub(crate) struct KeptGrant {
    pub(crate) key: RightKey,
    pub(crate) not_after: Epoch,
    pub(crate) signature: [u8; 65],
}

/// A grant as stored.
#[derive(Serialize, Deserialize)]
struct StoredGrant {
    #[serde(with = "hex_bytes")]
    secret: Vec<u8>,
    not_after: u64,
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

    /// The device key and grant kept for slot `slot` of the wallet's Orbit
    /// `token` on chain `chain`.
    pub(crate) async fn wallet_grant(
        &self,
        chain: u64,
        wallet: Address,
        token: u64,
        slot: u32,
    ) -> Result<Option<KeptGrant>, StoreError> {
        let key = wallet_grant_key(chain, wallet, token, slot);
        let Some(stored) = self.json::<StoredGrant>(&key).await? else {
            return Ok(None);
        };
        let corrupt = || StoreError::Corrupt(key.to_string());
        let secret: zeroize::Zeroizing<[u8; 32]> =
            zeroize::Zeroizing::new(stored.secret.as_slice().try_into().map_err(|_| corrupt())?);
        Ok(Some(KeptGrant {
            key: RightKey::from_secret_bytes(&secret).ok_or_else(corrupt)?,
            not_after: Epoch(stored.not_after),
            signature: stored.signature.try_into().map_err(|_| corrupt())?,
        }))
    }

    pub(crate) async fn keep_wallet_grant(
        &self,
        chain: u64,
        wallet: Address,
        token: u64,
        slot: u32,
        kept: &KeptGrant,
    ) -> Result<(), StoreError> {
        let stored = StoredGrant {
            secret: kept.key.secret_bytes().to_vec(),
            not_after: kept.not_after.0,
            signature: kept.signature.to_vec(),
        };
        self.put_json(&wallet_grant_key(chain, wallet, token, slot), &stored)
            .await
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

fn wallet_grant_key(chain: u64, wallet: Address, token: u64, slot: u32) -> Key {
    Key::secret(format!(
        "wallet-grant/{chain}/{}/{token}/{slot}",
        hex_address(wallet)
    ))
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
    async fn keeps_a_wallet_grant() {
        let store = MemoryStore::new();
        let records = Records(&store);
        let wallet = Address([7; 20]);
        let kept = KeptGrant {
            key: RightKey::generate(),
            not_after: Epoch(40),
            signature: [9; 65],
        };
        records
            .keep_wallet_grant(421_614, wallet, 3, 1, &kept)
            .await
            .expect("keeps");
        let back = records
            .wallet_grant(421_614, wallet, 3, 1)
            .await
            .expect("reads")
            .expect("kept");
        assert_eq!(back.key.public_key(), kept.key.public_key());
        assert_eq!((back.not_after, back.signature), (Epoch(40), [9; 65]));
        for (chain, slot) in [(1, 1), (421_614, 2)] {
            assert!(
                records
                    .wallet_grant(chain, wallet, 3, slot)
                    .await
                    .expect("reads")
                    .is_none()
            );
        }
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
