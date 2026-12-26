//! What direct settlement reads from the chain: whether a window settles
//! directly, the tree a right is proved against, the leaves an Orbit added
//! to it, a window's end in service time, and the proving key a window's
//! rights verify under.
//!
//! The contracts come from the settlement contract itself:
//! `JournalSettlement` names the direct settlement it hands windows over to,
//! and that names the registry, clock and verifiers it checks rights
//! against. A right built on what they say is one the contract accepts.

use alloy_primitives::{B256, U256};
use alloy_sol_types::{SolError as _, SolEvent as _};

use super::batch::Batch;
use super::contracts::{
    IDirectSettlement, IJournalSettlement, IRightVerifiers, IServiceClock, ISingulaRightVerifier,
    ISubscriberRegistryV2,
};
use super::journal::SUBSCRIBER_REGISTRY_FROM;
use super::rpc::{Log, LogFilter, RpcError};
use super::{Block, Chain, ChainError, Rpc, TokenId, entry, required, to_u64};
use crate::id::{Address, Epoch};

/// A window's length, in seconds of service time as of calendar time.
const WINDOW: u64 = 86_400;

/// Leaves per call.
const PAGE: u64 = 500;

/// Pages of leaves per request: about 160 KB of them.
const PAGES_AT_ONCE: usize = 10;

/// A network's direct settlement: the contract, the first window it
/// settles, and the contracts it checks rights against.
///
/// Read it again for each window: the first window may still move while it
/// lies ahead, and the contract can be upgraded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectSettlement {
    /// The `DirectSettlement` contract.
    pub address: Address,
    /// The first window it settles; earlier ones settle through the journal.
    pub from: Epoch,
    /// The subscriber registry whose tree rights are proved against.
    pub subscribers: Address,
    /// The service clock windows end by.
    pub clock: Address,
    /// The registry of each window's verifier.
    pub verifiers: Address,
}

impl DirectSettlement {
    /// Whether `window` settles directly, rather than through the journal.
    #[must_use]
    pub fn settles(&self, window: Epoch) -> bool {
        window >= self.from
    }
}

/// A leaf an Orbit added to the subscriber tree: one slot's identity and
/// the term it serves, as the registry's `Registered` event reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Registration {
    /// The leaf's position in the tree.
    pub index: u64,
    /// The identity commitment, 32 bytes big-endian.
    pub commitment: [u8; 32],
    /// When the slot starts to serve, in service time.
    pub start: u64,
    /// When the subscription ends, in service time.
    pub end: u64,
}

#[cfg(feature = "zk")]
impl Registration {
    /// The term the leaf carries.
    #[must_use]
    pub fn term(&self) -> crate::zk::Term {
        crate::zk::Term {
            start: self.start,
            end: self.end,
        }
    }
}

/// The subscriber tree's leaves as one block held them, from some position
/// on, and the root the registry reported for that block.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SubscriberLeaves {
    /// The position of the first leaf read.
    pub first: u64,
    /// The leaves from [`first`](Self::first) on, in tree order, each 32
    /// bytes big-endian.
    pub leaves: Vec<[u8; 32]>,
    /// The registry's root, 32 bytes big-endian.
    pub root: [u8; 32],
}

#[cfg(feature = "zk")]
impl SubscriberLeaves {
    /// The tree, ready to prove membership of, from leaves read from the
    /// first on.
    ///
    /// Takes as long as hashing the whole tree: about 25 seconds for a
    /// million leaves on a laptop, minutes on a phone. Run it off the async
    /// runtime, and keep the result: [`extend`](Self::extend) brings it up
    /// to date later at the cost of the new leaves alone.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError::Inconsistent`] if the leaves were read from
    /// another position than the first, or do not make the root the
    /// registry reported with them, and [`ChainError::OutOfRange`] if a leaf
    /// is not a field element or the tree is empty.
    pub fn group(&self) -> Result<crate::zk::Group, ChainError> {
        if self.first != 0 {
            return Err(ChainError::Inconsistent("first"));
        }
        let group = crate::zk::Group::new(&self.members()?)
            .map_err(|_| ChainError::OutOfRange("totalLeaves"))?;
        self.check(group)
    }

    /// `group`, a tree of the leaves before the first read, with these
    /// leaves added.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError::Inconsistent`] if `group` does not end where
    /// these leaves begin, or the whole does not make the root the registry
    /// reported — the tree kept is not this registry's; build it anew — and
    /// [`ChainError::OutOfRange`] if a leaf is not a field element.
    pub fn extend(&self, mut group: crate::zk::Group) -> Result<crate::zk::Group, ChainError> {
        if group.len() as u64 != self.first {
            return Err(ChainError::Inconsistent("first"));
        }
        group
            .extend(&self.members()?)
            .map_err(|_| ChainError::OutOfRange("totalLeaves"))?;
        self.check(group)
    }

    fn members(&self) -> Result<Vec<crate::zk::FieldElement>, ChainError> {
        self.leaves
            .iter()
            .map(crate::zk::FieldElement::from_be_bytes)
            .collect::<Result<_, _>>()
            .map_err(|_| ChainError::OutOfRange("leavesSlice"))
    }

    /// `group`, if it makes the registry's root.
    fn check(&self, group: crate::zk::Group) -> Result<crate::zk::Group, ChainError> {
        if group.root().to_be_bytes() != self.root {
            return Err(ChainError::Inconsistent("root"));
        }
        Ok(group)
    }
}

impl<R: Rpc> Chain<R> {
    /// The network's direct settlement, once one is set; `None` while every
    /// window settles through the journal — including on a settlement
    /// contract from before direct settlement, which has no `direct` to ask.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError::NotDeployed`] if the directory names no
    /// `JournalSettlement`, and [`ChainError`] if a read fails.
    pub async fn direct_settlement(&self) -> Result<Option<DirectSettlement>, ChainError> {
        let journal = required(
            self.deployment.contracts.journal_settlement,
            "JournalSettlement",
        )?;
        // The contract and its first window, as one block set them.
        let mut batch = Batch::default();
        let direct = batch.ask(journal, &IJournalSettlement::directCall {}, "direct");
        let from = batch.ask(
            journal,
            &IJournalSettlement::switchWindowCall {},
            "switchWindow",
        );
        let answers = self.read_all(batch).await?;
        let direct = match answers.take(&direct) {
            // No such function: a call that matches none reverts with nothing.
            Err(ChainError::Rpc(RpcError::Reverted(data))) if data.is_empty() => return Ok(None),
            other => other?,
        };
        let Some(address) = entry(direct) else {
            return Ok(None);
        };
        let from = answers.take(&from)?;

        let mut batch = Batch::default();
        let subscribers = batch.ask(
            address,
            &IDirectSettlement::subscribersCall {},
            "subscribers",
        );
        let clock = batch.ask(address, &IDirectSettlement::clockCall {}, "clock");
        let verifiers = batch.ask(address, &IDirectSettlement::verifiersCall {}, "verifiers");
        let answers = self.read_all(batch).await?;
        Ok(Some(DirectSettlement {
            address,
            from: Epoch(from),
            subscribers: entry(answers.take(&subscribers)?)
                .ok_or(ChainError::OutOfRange("subscribers"))?,
            clock: entry(answers.take(&clock)?).ok_or(ChainError::OutOfRange("clock"))?,
            verifiers: entry(answers.take(&verifiers)?)
                .ok_or(ChainError::OutOfRange("verifiers"))?,
        }))
    }

    /// When `window` ends in service time: its start in service time plus a
    /// day. A right for the window proves a term that covers this moment.
    ///
    /// `None` until the window has begun on chain: a pause before then would
    /// move it, so a right for a window is proved once it is under way.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if the read fails.
    pub async fn window_end(
        &self,
        direct: &DirectSettlement,
        window: Epoch,
    ) -> Result<Option<u64>, ChainError> {
        let start = self
            .deployment
            .clock
            .epoch_start(window)
            .and_then(|t| u64::try_from(t.0).ok())
            .ok_or(ChainError::OutOfRange("windowStart"))?;
        let at = self
            .read(
                direct.clock,
                IServiceClock::serviceTimeAtCall {
                    t: U256::from(start),
                },
                Block::Latest,
                "serviceTimeAt",
            )
            .await;
        match at {
            Ok(s) => to_u64(s, "serviceTimeAt")?
                .checked_add(WINDOW)
                .map(Some)
                .ok_or(ChainError::OutOfRange("serviceTimeAt")),
            Err(ChainError::Rpc(RpcError::Reverted(data)))
                if data.as_slice() == IServiceClock::TimeInFuture::SELECTOR =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// SHA-256 of the proving key the verifier of `window` pairs with: a
    /// right for the window must be proved with that key.
    ///
    /// Final once the window has begun: a verifier can be replaced only for
    /// windows that have not.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if a read fails.
    pub async fn proving_key_hash(
        &self,
        direct: &DirectSettlement,
        window: Epoch,
    ) -> Result<[u8; 32], ChainError> {
        let verifier = self
            .read(
                direct.verifiers,
                IRightVerifiers::verifierAtCall { w: window.0 },
                Block::Latest,
                "verifierAt",
            )
            .await?;
        let verifier = entry(verifier).ok_or(ChainError::OutOfRange("verifierAt"))?;
        let hash = self
            .read(
                verifier,
                ISingulaRightVerifier::provingKeyHashCall {},
                Block::Latest,
                "provingKeyHash",
            )
            .await?;
        Ok(hash.0)
    }

    /// The leaves of the subscriber tree from position `first` on, in
    /// order, and the registry's root, all as one block held them: from 0
    /// for the whole tree, or from the size of a tree kept to bring it up
    /// to date.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if a read fails, and
    /// [`ChainError::Inconsistent`] if the tree is smaller than `first` or
    /// the registry's pages do not add up.
    pub async fn subscriber_leaves(
        &self,
        direct: &DirectSettlement,
        first: u64,
    ) -> Result<SubscriberLeaves, ChainError> {
        let registry = direct.subscribers;
        let page_from = |start| ISubscriberRegistryV2::leavesSliceCall {
            start: U256::from(start),
            count: U256::from(PAGE),
        };
        // The root, the size and the first page together, as one block has
        // them: a tree kept is seldom further behind than a page.
        let mut batch = Batch::default();
        let root = batch.ask(registry, &ISubscriberRegistryV2::rootCall {}, "root");
        let total = batch.ask(
            registry,
            &ISubscriberRegistryV2::totalLeavesCall {},
            "totalLeaves",
        );
        let page = batch.ask(registry, &page_from(first), "leavesSlice");
        let answers = self.read_all(batch).await?;
        let root = answers.take(&root)?;
        let total = to_u64(answers.take(&total)?, "totalLeaves")?;
        // The registry only grows: a tree kept that is larger is another's.
        if total < first {
            return Err(ChainError::Inconsistent("totalLeaves"));
        }

        let mut leaves = Vec::with_capacity(usize::try_from(total - first).unwrap_or(0));
        let mut add = |start: u64, page: Vec<U256>| {
            // Leaves are never changed, so a page read after the root holds
            // the same ones, and perhaps some added since.
            let expected = usize::try_from(PAGE.min(total - start)).unwrap_or(usize::MAX);
            if page.len() < expected {
                return Err(ChainError::Inconsistent("leavesSlice"));
            }
            leaves.extend(page[..expected].iter().map(U256::to_be_bytes::<32>));
            Ok(())
        };
        if total > first {
            add(first, answers.take(&page)?)?;
        }
        let starts: Vec<u64> = (first..total)
            .step_by(usize::try_from(PAGE).unwrap_or(usize::MAX))
            .skip(1)
            .collect();
        for starts in starts.chunks(PAGES_AT_ONCE) {
            let mut batch = Batch::default();
            let pages: Vec<_> = starts
                .iter()
                .map(|&start| (start, batch.ask(registry, &page_from(start), "leavesSlice")))
                .collect();
            let answers = self.read_all(batch).await?;
            for (start, page) in &pages {
                add(*start, answers.take(page)?)?;
            }
        }
        Ok(SubscriberLeaves {
            first,
            leaves,
            root: root.to_be_bytes(),
        })
    }

    /// The leaves Orbit `token` added to the subscriber tree, in order: one
    /// per slot whose identity it registered.
    ///
    /// Read from the registry's events, from the block the directory says
    /// the subscriber registries begin at.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if a read fails or an event does not decode.
    pub async fn registrations(
        &self,
        direct: &DirectSettlement,
        token: TokenId,
    ) -> Result<Vec<Registration>, ChainError> {
        let from = self.subscribers_since().await?;
        let to = self.rpc.block_number().await?;
        self.registrations_in(direct, token, from, to).await
    }

    /// The block the directory says the subscriber registries begin at.
    pub(crate) async fn subscribers_since(&self) -> Result<u64, ChainError> {
        self.directory_param(SUBSCRIBER_REGISTRY_FROM).await
    }

    /// [`registrations`](Self::registrations) in blocks `from` to `to`.
    pub(crate) async fn registrations_in(
        &self,
        direct: &DirectSettlement,
        token: TokenId,
        from: u64,
        to: u64,
    ) -> Result<Vec<Registration>, ChainError> {
        let mut filter = LogFilter::new(
            direct.subscribers,
            vec![ISubscriberRegistryV2::Registered::SIGNATURE_HASH.0],
            from,
            to,
        );
        filter.indexed[1] = Some(U256::from(token.0).to_be_bytes());
        self.logs(&filter).await?.iter().map(registration).collect()
    }
}

/// The registration a v2 `Registered` log reports.
fn registration(log: &Log) -> Result<Registration, ChainError> {
    let e = ISubscriberRegistryV2::Registered::decode_raw_log(
        log.topics.iter().map(|t| B256::from(*t)),
        &log.data,
    )
    .map_err(|_| ChainError::Decode("Registered"))?;
    Ok(Registration {
        index: to_u64(e.index, "Registered")?,
        commitment: e.commitment.to_be_bytes(),
        start: to_u64(e.start, "Registered")?,
        end: to_u64(e.end, "Registered")?,
    })
}

#[cfg(test)]
mod tests {
    use super::super::contracts::ISingulaProtocol;
    use super::super::testing::{JOURNAL_SETTLEMENT, MockRpc, name};
    use super::super::{Network, to_alloy};
    use super::*;

    const SEPOLIA: Network = Network::ARBITRUM_SEPOLIA;
    const DIRECT: Address = Address([0xd1; 20]);
    const SUBSCRIBERS: Address = Address([0xd2; 20]);
    const CLOCK: Address = Address([0xd3; 20]);
    const VERIFIERS: Address = Address([0xd4; 20]);
    const VERIFIER: Address = Address([0xd5; 20]);

    /// The Sepolia directory, with a direct settlement from window 200.
    fn with_direct() -> MockRpc {
        let mut rpc = MockRpc::sepolia();
        rpc.answer(
            JOURNAL_SETTLEMENT,
            &IJournalSettlement::directCall {},
            &to_alloy(DIRECT),
        );
        rpc.answer(
            JOURNAL_SETTLEMENT,
            &IJournalSettlement::switchWindowCall {},
            &200,
        );
        rpc.answer(
            DIRECT,
            &IDirectSettlement::subscribersCall {},
            &to_alloy(SUBSCRIBERS),
        );
        rpc.answer(DIRECT, &IDirectSettlement::clockCall {}, &to_alloy(CLOCK));
        rpc.answer(
            DIRECT,
            &IDirectSettlement::verifiersCall {},
            &to_alloy(VERIFIERS),
        );
        rpc
    }

    async fn direct(chain: &Chain<MockRpc>) -> DirectSettlement {
        chain
            .direct_settlement()
            .await
            .expect("reads")
            .expect("is set")
    }

    #[test]
    fn a_window_is_the_journals_blocks() {
        use crate::journal::{BLOCK_SECONDS, BLOCKS};
        assert_eq!(WINDOW, u64::from(BLOCKS) * BLOCK_SECONDS);
    }

    #[tokio::test]
    async fn no_direct_settlement_until_one_is_set() {
        let mut rpc = MockRpc::sepolia();
        rpc.answer(
            JOURNAL_SETTLEMENT,
            &IJournalSettlement::directCall {},
            &alloy_primitives::Address::ZERO,
        );
        let chain = Chain::connect(rpc, SEPOLIA).await.expect("connects");
        assert_eq!(chain.direct_settlement().await.expect("reads"), None);
    }

    #[tokio::test]
    async fn no_direct_settlement_on_a_contract_from_before_it() {
        // The mock reverts, with nothing, every call it has no answer for.
        let chain = Chain::connect(MockRpc::sepolia(), SEPOLIA)
            .await
            .expect("connects");
        assert_eq!(chain.direct_settlement().await.expect("reads"), None);

        let mut rpc = MockRpc::sepolia();
        rpc.revert(
            JOURNAL_SETTLEMENT,
            &IJournalSettlement::directCall {},
            vec![1, 2, 3, 4],
        );
        let chain = Chain::connect(rpc, SEPOLIA).await.expect("connects");
        assert!(
            chain.direct_settlement().await.is_err(),
            "a revert with a reason is an error"
        );
    }

    #[tokio::test]
    async fn reads_the_direct_settlement_and_what_it_checks_against() {
        let chain = Chain::connect(with_direct(), SEPOLIA)
            .await
            .expect("connects");
        let before = chain.rpc().requests();
        let d = direct(&chain).await;
        assert_eq!(chain.rpc().requests() - before, 2);
        assert_eq!(
            (d.address, d.from, d.subscribers, d.clock, d.verifiers),
            (DIRECT, Epoch(200), SUBSCRIBERS, CLOCK, VERIFIERS)
        );
        assert!(!d.settles(Epoch(199)));
        assert!(d.settles(Epoch(200)));
    }

    #[tokio::test]
    async fn a_window_ends_a_day_after_its_start_in_service_time() {
        let mut rpc = with_direct();
        let start = |w: u64| U256::from(1_780_417_577 + w * 86_400);
        // Window 201 began after an hour's pause; 202 has not begun.
        rpc.answer(
            CLOCK,
            &IServiceClock::serviceTimeAtCall { t: start(201) },
            &(start(201) - U256::from(3_600)),
        );
        rpc.revert(
            CLOCK,
            &IServiceClock::serviceTimeAtCall { t: start(202) },
            IServiceClock::TimeInFuture::SELECTOR.to_vec(),
        );
        let chain = Chain::connect(rpc, SEPOLIA).await.expect("connects");
        let d = direct(&chain).await;
        assert_eq!(
            chain.window_end(&d, Epoch(201)).await.expect("reads"),
            Some(1_780_417_577 + 201 * 86_400 - 3_600 + 86_400)
        );
        assert_eq!(chain.window_end(&d, Epoch(202)).await.expect("reads"), None);
        // Any other revert is an error.
        assert!(chain.window_end(&d, Epoch(203)).await.is_err());
    }

    #[tokio::test]
    async fn the_proving_key_is_the_windows_verifiers() {
        let mut rpc = with_direct();
        rpc.answer(
            VERIFIERS,
            &IRightVerifiers::verifierAtCall { w: 201 },
            &to_alloy(VERIFIER),
        );
        rpc.answer(
            VERIFIER,
            &ISingulaRightVerifier::provingKeyHashCall {},
            &B256::from([7; 32]),
        );
        let chain = Chain::connect(rpc, SEPOLIA).await.expect("connects");
        let d = direct(&chain).await;
        assert_eq!(
            chain.proving_key_hash(&d, Epoch(201)).await.expect("reads"),
            [7; 32]
        );
    }

    /// A registry of `total` leaves, `i * 3 + 1` each, with `root`.
    fn with_leaves(total: u64, root: U256) -> MockRpc {
        with_leaves_from(0, total, root)
    }

    /// As [`with_leaves`], answering pages that start at `first`.
    fn with_leaves_from(first: u64, total: u64, root: U256) -> MockRpc {
        let mut rpc = with_direct();
        rpc.answer(SUBSCRIBERS, &ISubscriberRegistryV2::rootCall {}, &root);
        rpc.answer(
            SUBSCRIBERS,
            &ISubscriberRegistryV2::totalLeavesCall {},
            &U256::from(total),
        );
        for start in (first..total).step_by(500) {
            let page: Vec<U256> = (start..total.min(start + 500))
                .map(|i| U256::from(i * 3 + 1))
                .collect();
            rpc.answer(
                SUBSCRIBERS,
                &ISubscriberRegistryV2::leavesSliceCall {
                    start: U256::from(start),
                    count: U256::from(500),
                },
                &page,
            );
        }
        rpc
    }

    #[tokio::test]
    async fn reads_the_tree_page_by_page() {
        let chain = Chain::connect(with_leaves(1_203, U256::from(9)), SEPOLIA)
            .await
            .expect("connects");
        let d = direct(&chain).await;
        let before = chain.rpc().requests();
        let tree = chain.subscriber_leaves(&d, 0).await.expect("reads");
        assert_eq!(
            chain.rpc().requests() - before,
            2,
            "the pages after the first go together"
        );
        assert_eq!(tree.first, 0);
        assert_eq!(tree.leaves.len(), 1_203);
        assert_eq!(
            tree.leaves[1_202],
            U256::from(1_202 * 3 + 1).to_be_bytes::<32>()
        );
        assert_eq!(tree.root, U256::from(9).to_be_bytes::<32>());
    }

    #[tokio::test]
    async fn notices_a_short_page_of_leaves() {
        let mut rpc = with_leaves(3, U256::from(9));
        rpc.answer(
            SUBSCRIBERS,
            &ISubscriberRegistryV2::leavesSliceCall {
                start: U256::ZERO,
                count: U256::from(500),
            },
            &vec![U256::from(1)],
        );
        let chain = Chain::connect(rpc, SEPOLIA).await.expect("connects");
        let d = direct(&chain).await;
        assert!(matches!(
            chain.subscriber_leaves(&d, 0).await,
            Err(ChainError::Inconsistent("leavesSlice"))
        ));
    }

    #[tokio::test]
    async fn reads_only_the_leaves_after_a_tree_kept() {
        let chain = Chain::connect(with_leaves_from(700, 1_203, U256::from(9)), SEPOLIA)
            .await
            .expect("connects");
        let d = direct(&chain).await;
        let tree = chain.subscriber_leaves(&d, 700).await.expect("reads");
        assert_eq!(tree.first, 700);
        assert_eq!(tree.leaves.len(), 503);
        assert_eq!(tree.leaves[0], U256::from(700 * 3 + 1).to_be_bytes::<32>());
        assert!(matches!(
            chain.subscriber_leaves(&d, 1_204).await,
            Err(ChainError::Inconsistent("totalLeaves"))
        ));
    }

    #[cfg(feature = "zk")]
    #[test]
    fn the_tree_must_make_the_registrys_root() {
        let leaves: Vec<[u8; 32]> = (1u64..=5)
            .map(|i| U256::from(i).to_be_bytes::<32>())
            .collect();
        let members: Vec<_> = leaves
            .iter()
            .map(|l| crate::zk::FieldElement::from_be_bytes(l).expect("in the field"))
            .collect();
        let group = crate::zk::Group::new(&members).expect("a group");
        let tree = SubscriberLeaves {
            first: 0,
            leaves: leaves.clone(),
            root: group.root().to_be_bytes(),
        };
        assert_eq!(tree.group().expect("builds").root(), group.root());
        let wrong = SubscriberLeaves {
            first: 0,
            leaves,
            root: [1; 32],
        };
        assert!(matches!(
            wrong.group(),
            Err(ChainError::Inconsistent("root"))
        ));
        let empty = SubscriberLeaves {
            first: 0,
            leaves: Vec::new(),
            root: [0; 32],
        };
        assert!(matches!(
            empty.group(),
            Err(ChainError::OutOfRange("totalLeaves"))
        ));
    }

    #[cfg(feature = "zk")]
    #[test]
    fn a_tree_kept_grows_to_the_registrys() {
        let leaves: Vec<[u8; 32]> = (1u64..=7)
            .map(|i| U256::from(i).to_be_bytes::<32>())
            .collect();
        let members: Vec<_> = leaves
            .iter()
            .map(|l| crate::zk::FieldElement::from_be_bytes(l).expect("in the field"))
            .collect();
        let whole = crate::zk::Group::new(&members).expect("a group");
        let kept = crate::zk::Group::new(&members[..3]).expect("a group");
        let newer = SubscriberLeaves {
            first: 3,
            leaves: leaves[3..].to_vec(),
            root: whole.root().to_be_bytes(),
        };
        let grown = newer.extend(kept.clone()).expect("grows");
        assert_eq!(grown.root(), whole.root());
        assert!(matches!(
            newer.group(),
            Err(ChainError::Inconsistent("first"))
        ));
        let gap = SubscriberLeaves {
            first: 4,
            ..newer.clone()
        };
        assert!(matches!(
            gap.extend(kept.clone()),
            Err(ChainError::Inconsistent("first"))
        ));
        let other = SubscriberLeaves {
            root: [1; 32],
            ..newer
        };
        assert!(matches!(
            other.extend(kept),
            Err(ChainError::Inconsistent("root"))
        ));
        let none = SubscriberLeaves {
            first: 7,
            leaves: Vec::new(),
            root: whole.root().to_be_bytes(),
        };
        assert_eq!(none.extend(grown).expect("as it was").root(), whole.root());
    }

    fn registered(index: u64, token: u64, start: u64) -> ISubscriberRegistryV2::Registered {
        ISubscriberRegistryV2::Registered {
            index: U256::from(index),
            tokenId: U256::from(token),
            commitment: U256::from(100 + index),
            start: U256::from(start),
            end: U256::from(start + 30 * 86_400),
            leaf: U256::from(1),
            root: U256::from(2),
        }
    }

    #[tokio::test]
    async fn reads_an_orbits_own_registrations_from_the_registries_start() {
        let mut rpc = with_direct();
        rpc.answer(
            SEPOLIA.directory,
            &ISingulaProtocol::paramCall {
                name: name(SUBSCRIBER_REGISTRY_FROM).into(),
            },
            &U256::from(100),
        );
        // Token 7's leaves, one of them before the registries' start, and
        // token 8's.
        for (block, e) in [
            (50, registered(0, 7, 10)),
            (300, registered(1, 7, 20)),
            (400, registered(2, 8, 30)),
            (500, registered(3, 7, 40)),
        ] {
            let log = e.encode_log_data();
            rpc.emit(
                SUBSCRIBERS,
                block,
                log.topics().iter().map(|t| t.0).collect(),
                log.data.to_vec(),
            );
        }
        let chain = Chain::connect(rpc, SEPOLIA).await.expect("connects");
        let d = direct(&chain).await;
        let got = chain.registrations(&d, TokenId(7)).await.expect("reads");
        let want = |index: u64, start: u64| Registration {
            index,
            commitment: U256::from(100 + index).to_be_bytes(),
            start,
            end: start + 30 * 86_400,
        };
        assert_eq!(got, [want(1, 20), want(3, 40)]);
    }
}
