//! A slot's right for a window.
//!
//! A slot proves its right against the subscriber tree, whose leaves carry
//! each slot's term: a slot is good for a window when one of the leaves its
//! identity has, in any of the wallet's Orbits, covers the window's end. The
//! tree is kept in the store, every level of it, and
//! grown only by the leaves added since, and only when the slot's own leaf
//! is not in it yet: any root the registry held proves the windows its
//! leaves cover.
//!
//! A right is proved with the proving key the chain names for its window.
//! The crate carries the one the network launched with; another is taken
//! from the store, or downloaded once from where
//! [`Singula::with_proving_keys`] says and checked against its hash.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use super::ClientError;
use super::connect::Singula;
use super::records::Records;
use super::relay::MAX_SLOTS;
use super::slots::{Slot, SlotKey};
use super::store::Store;
use super::wallet::Wallet;
use crate::chain::{ChainError, DirectSettlement, Registration, Rpc};
use crate::id::{Address, Epoch};
use crate::journal::{Right, RightKey, TagKey};
use crate::zk::{Claim, FieldElement, Group, Identity, Prover, Term};

/// Where a proving key the crate does not carry is downloaded from, unless
/// the application says otherwise: the circuits' release of the key.
/// `{hash}` stands for its SHA-256 in lowercase hex.
pub const PROVING_KEYS: &str =
    "https://github.com/SingulaTeam/circuits/releases/download/key-{hash}/singula-right-32.zkey";

/// The largest proving key taken: the circuit's is about 6 MB.
const MAX_PROVING_KEY: usize = 64 << 20;

/// How long a proving key may take to download, on a slow phone network.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);

/// What making rights keeps between calls.
#[derive(Default)]
pub(super) struct Rights {
    /// The subscriber tree, and the registry it is of.
    tree: Option<(Address, Arc<Group>)>,
    /// Provers, by the hash of their key.
    provers: HashMap<[u8; 32], Arc<Prover>>,
    /// The leaves wallets' Orbits added, as read for a window.
    holdings: HashMap<Address, Arc<Holdings>>,
    /// Rights made, by slot and window.
    days: HashMap<(SlotKey, Epoch), Day>,
}

#[cfg(test)]
impl Rights {
    /// How many rights it holds.
    pub(super) fn days_made(&self) -> usize {
        self.days.len()
    }
}

/// The leaves a wallet's Orbits added to the tree.
struct Holdings {
    window: Epoch,
    registrations: Vec<Registration>,
}

impl Holdings {
    /// A term of `commitment`'s that covers the window ending at
    /// `window_end`, in any of the Orbits.
    fn term_of(&self, commitment: FieldElement, window_end: u64) -> Option<Term> {
        let commitment = commitment.to_be_bytes();
        self.registrations
            .iter()
            .filter(|r| r.commitment == commitment)
            .map(Registration::term)
            .find(|t| t.covers(window_end))
    }
}

/// A slot's right for one window, with its keys.
#[derive(Debug, Clone)]
pub(super) struct Day {
    pub(super) right: Right,
    pub(super) key: Arc<RightKey>,
    pub(super) tag_key: TagKey,
}

/// Slot `slot`'s identity, of the wallet whose first is `base`.
pub(super) fn slot_identity(base: &Arc<Identity>, slot: u8) -> Arc<Identity> {
    if slot == 0 {
        Arc::clone(base)
    } else {
        Arc::new(base.for_slot(slot))
    }
}

impl<R: Rpc + 'static, S: Store + 'static> Singula<R, S> {
    /// The settlement that pays for `window`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Mismatch`] if the network settles no such
    /// window, and [`ClientError::Chain`] if the chain cannot be read.
    pub(super) async fn settlement(&self, window: Epoch) -> Result<DirectSettlement, ClientError> {
        self.inner
            .chain
            .direct_settlement()
            .await?
            .filter(|d| d.settles(window))
            .ok_or(ClientError::Mismatch("the network settles no such window"))
    }

    /// The slots of `wallet`'s identities that are good for `window`.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NotRegistered`] if there are none, and any
    /// error deriving the identity or reading the chain.
    pub(super) async fn usable_slots<W: Wallet>(
        &self,
        wallet: &W,
        settlement: &DirectSettlement,
        window: Epoch,
    ) -> Result<Vec<Slot>, ClientError> {
        let base = self.identity(wallet).await?;
        let window_end = self.window_end(settlement, window).await?;
        let mut rights = self.inner.rights.lock().await;
        let holdings = self
            .holdings(&mut rights, settlement, wallet.address(), window)
            .await?;
        let slots: Vec<_> = (0..MAX_SLOTS)
            .map(|slot| (slot, slot_identity(&base, slot)))
            .filter(|(_, identity)| {
                holdings
                    .term_of(identity.commitment(), window_end)
                    .is_some()
            })
            .map(|(number, identity)| Slot {
                number,
                identity,
                owner: wallet.address(),
            })
            .collect();
        if slots.is_empty() {
            return Err(ClientError::NotRegistered);
        }
        Ok(slots)
    }

    /// The right of `slot` for `window`: the one made before, or a new one.
    ///
    /// It is proved against the subscriber tree with a term of the slot's own
    /// that covers the window.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NotRegistered`] if the slot has no leaf that
    /// covers the window, [`ClientError::Mismatch`] if the window has
    /// not begun on chain yet, [`ClientError::ProvingKey`] if the window's
    /// proving key cannot be had, and any error reading the chain or
    /// proving.
    pub(super) async fn day(
        &self,
        settlement: &DirectSettlement,
        slot: &Slot,
        window: Epoch,
    ) -> Result<Day, ClientError> {
        let mut rights = self.inner.rights.lock().await;
        let state = &mut *rights;
        if let Some(day) = state.days.get(&(slot.key(), window)) {
            return Ok(day.clone());
        }
        let params = self.inner.chain.journal_params()?;
        let window_end = self.window_end(settlement, window).await?;
        let holdings = self.holdings(state, settlement, slot.owner, window).await?;
        let term = holdings
            .term_of(slot.identity.commitment(), window_end)
            .ok_or(ClientError::NotRegistered)?;
        let tree = self
            .tree(state, settlement, term.leaf(slot.identity.commitment()))
            .await?;
        let prover = self.prover(state, settlement, window).await?;
        let key = slot.identity.right_key(params, window);
        let tag_key = slot.identity.tag_key(params, window);
        let claim = Claim::new(window, window_end, key.public_key(), tag_key.commit());
        let identity = Arc::clone(&slot.identity);
        let right =
            tokio::task::spawn_blocking(move || prover.prove(&identity, term, &tree, &claim))
                .await
                .map_err(|_| ClientError::Malformed("the prover stopped"))??;
        let day = Day {
            right,
            key: Arc::new(key),
            tag_key,
        };
        state.days.retain(|(_, w), _| *w >= window);
        state.days.insert((slot.key(), window), day.clone());
        Ok(day)
    }

    /// When `window` ends in service time.
    async fn window_end(
        &self,
        settlement: &DirectSettlement,
        window: Epoch,
    ) -> Result<u64, ClientError> {
        self.inner
            .chain
            .window_end(settlement, window)
            .await?
            .ok_or(ClientError::Mismatch(
                "the window has not begun on chain yet",
            ))
    }

    /// The leaves `owner`'s Orbits added, read once a window.
    async fn holdings(
        &self,
        state: &mut Rights,
        settlement: &DirectSettlement,
        owner: Address,
        window: Epoch,
    ) -> Result<Arc<Holdings>, ClientError> {
        if let Some(h) = state.holdings.get(&owner).filter(|h| h.window == window) {
            return Ok(Arc::clone(h));
        }
        let chain = &self.inner.chain;
        let subscriptions = chain.subscriptions(owner).await?;
        let mut registrations = Vec::new();
        for s in subscriptions.iter().filter(|s| s.starts_at.is_some()) {
            registrations.extend(chain.registrations(settlement, s.token).await?);
        }
        let holdings = Arc::new(Holdings {
            window,
            registrations,
        });
        state.holdings.insert(owner, Arc::clone(&holdings));
        Ok(holdings)
    }

    /// The subscriber tree, with `leaf` in it: the one in memory or kept,
    /// grown by the leaves added since when `leaf` is not in it yet, or
    /// built anew when what was kept is not the registry's.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NotRegistered`] if the registry has no such
    /// leaf, and any error reading the chain or the store.
    async fn tree(
        &self,
        state: &mut Rights,
        settlement: &DirectSettlement,
        leaf: FieldElement,
    ) -> Result<Arc<Group>, ClientError> {
        let registry = settlement.subscribers;
        let chain_id = self.inner.chain.journal_params()?.chain_id;
        let records = Records(&self.inner.store);
        let mut kept = match state.tree.take() {
            Some((r, tree)) if r == registry => Some(tree),
            _ => records
                .subscriber_tree(chain_id, registry)
                .await?
                .map(Arc::new),
        };
        if let Some(tree) = kept.as_ref().filter(|t| t.index_of(leaf).is_some()) {
            state.tree = Some((registry, Arc::clone(tree)));
            return Ok(Arc::clone(tree));
        }
        let grown = match kept.take() {
            Some(tree) => match self.grow(settlement, Some(tree)).await {
                Err(ClientError::Chain(ChainError::Inconsistent(_))) => {
                    self.grow(settlement, None).await?
                }
                other => other?,
            },
            None => self.grow(settlement, None).await?,
        };
        records
            .keep_subscriber_tree(chain_id, registry, &grown)
            .await?;
        state.tree = Some((registry, Arc::clone(&grown)));
        if grown.index_of(leaf).is_none() {
            return Err(ClientError::NotRegistered);
        }
        Ok(grown)
    }

    /// `tree` with the leaves added since, or the whole tree when there is
    /// none, checked against the registry's root.
    async fn grow(
        &self,
        settlement: &DirectSettlement,
        tree: Option<Arc<Group>>,
    ) -> Result<Arc<Group>, ClientError> {
        let first = tree.as_ref().map_or(0, |t| t.len() as u64);
        let leaves = self
            .inner
            .chain
            .subscriber_leaves(settlement, first)
            .await?;
        // Hashing a large tree takes seconds to minutes: off the runtime.
        let grown = tokio::task::spawn_blocking(move || match tree {
            Some(tree) => leaves.extend(Arc::unwrap_or_clone(tree)),
            None => leaves.group(),
        })
        .await
        .map_err(|_| ClientError::Malformed("the tree's hashing stopped"))??;
        Ok(Arc::new(grown))
    }

    /// The prover for `window`'s rights: with the key the chain names for
    /// the window.
    async fn prover(
        &self,
        state: &mut Rights,
        settlement: &DirectSettlement,
        window: Epoch,
    ) -> Result<Arc<Prover>, ClientError> {
        let hash = self
            .inner
            .chain
            .proving_key_hash(settlement, window)
            .await?;
        if let Some(prover) = state.provers.get(&hash) {
            return Ok(Arc::clone(prover));
        }
        let records = Records(&self.inner.store);
        let prover = if hash == Prover::BUNDLED_KEY_HASH {
            load(Prover::new).await?
        } else if let Some(zkey) = records.proving_key(&hash).await? {
            // A key kept but spoiled since is downloaded again.
            match load(move || Prover::with_key(&zkey, &hash)).await {
                Ok(prover) => prover,
                Err(_) => self.download_prover(&hash).await?,
            }
        } else {
            self.download_prover(&hash).await?
        };
        let prover = Arc::new(prover);
        state.provers.insert(hash, Arc::clone(&prover));
        Ok(prover)
    }

    /// Downloads the proving key whose SHA-256 is `hash`, loads it — which
    /// checks it is that key — and keeps it.
    pub(super) async fn download_prover(&self, hash: &[u8; 32]) -> Result<Prover, ClientError> {
        let url = self
            .proving_keys()
            .replace("{hash}", &crate::hex::lower(hash));
        let zkey = Arc::new(download(&url).await?);
        let (bytes, hash_copy) = (Arc::clone(&zkey), *hash);
        let prover = load(move || Prover::with_key(&bytes, &hash_copy)).await?;
        Records(&self.inner.store)
            .keep_proving_key(hash, &zkey)
            .await?;
        Ok(prover)
    }
}

/// Runs `make` — loading a prover, which parses megabytes — off the async
/// runtime.
async fn load<F>(make: F) -> Result<Prover, ClientError>
where
    F: FnOnce() -> Result<Prover, crate::zk::LoadError> + Send + 'static,
{
    tokio::task::spawn_blocking(make)
        .await
        .map_err(|_| ClientError::Malformed("the prover's loading stopped"))?
        .map_err(|e| ClientError::ProvingKey(e.into()))
}

/// The bytes at `url`: over HTTPS, or HTTP to this machine, following
/// redirects over HTTPS only — a release asset moves to a storage host —
/// and refusing more than [`MAX_PROVING_KEY`].
///
/// The source need not be trusted: the key is checked against the hash the
/// chain names before it is used or kept.
async fn download(url: &str) -> Result<Vec<u8>, ClientError> {
    let failed = |e: &'static str| ClientError::ProvingKey(e.into());
    let url = reqwest::Url::parse(url).map_err(|_| failed("the address is not a URL"))?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if !(url.scheme() == "https" || (url.scheme() == "http" && local)) {
        return Err(failed("the address must use https"));
    }
    let redirects = reqwest::redirect::Policy::custom(|attempt| {
        if attempt.url().scheme() != "https" || attempt.previous().len() >= 5 {
            attempt.stop()
        } else {
            attempt.follow()
        }
    });
    #[allow(unused_mut)]
    let mut client = reqwest::Client::builder()
        .timeout(DOWNLOAD_TIMEOUT)
        .redirect(redirects);
    #[cfg(target_os = "android")]
    {
        client = client.tls_certs_only(crate::chain::http::android_roots());
    }
    let client = client
        .build()
        .map_err(|e| ClientError::ProvingKey(e.into()))?;
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|e| ClientError::ProvingKey(e.into()))?;
    if !response.status().is_success() {
        return Err(failed("the download was refused"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| ClientError::ProvingKey(e.into()))?
    {
        if bytes.len() + chunk.len() > MAX_PROVING_KEY {
            return Err(failed("the download is larger than any proving key"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
