//! What the journal reads from the chain: the settlement contract its
//! receipts are signed under, the network's acknowledgement lag, and the
//! history rights are built on.
//!
//! The history is read from events, from the block the registries were
//! deployed at (the directory publishes it), up to the finalized block, and
//! kept: each [`refresh`] reads only the blocks since the last. Nothing here
//! comes from a Control Plane. The tree a right is proved against in
//! particular must not: one that handed a client a tree of its choosing —
//! one where the client is the only member left, say — would learn who it is
//! from the proof.
//!
//! [`refresh`]: ChainHistory::refresh

use std::collections::{HashMap, HashSet};
use std::time::Duration;

use alloy_primitives::{B256, U256};
use alloy_sol_types::SolEvent;

use super::contracts::{
    IServiceClock, ISingulaProtocol, IStarRegistry, ISubscriberRegistry, ISubscriptionNFT,
};
use super::rpc::Log;
use super::{Block, Chain, ChainError, Rpc, required, to_u64};
use crate::id::{Address, StarId, UnixTime};
use crate::journal::{Event, History, JournalParams};

/// The directory parameters naming the blocks the registries were deployed
/// at; zero, or absent, reads from the start of the chain.
const STAR_REGISTRY_FROM: &str = "starRegistryFromBlock";
const SUBSCRIBER_REGISTRY_FROM: &str = "subscriberRegistryFromBlock";

/// The network parameter: how long a node carries a session with no new
/// acknowledged receipt before closing it.
const ACK_LAG: &str = "ackLag";

/// The acknowledgement lag while the network sets none: 15 minutes.
pub const ACK_LAG_DEFAULT: Duration = Duration::from_secs(900);

/// The range a published acknowledgement lag must fall in; a value outside
/// it is taken for a mistake, as the Control Planes and nodes take it.
const ACK_LAG_RANGE: std::ops::RangeInclusive<u64> = 300..=3600;

/// `StarRegistry`'s roles.
const ROLE_NODE: u8 = 1;
const ROLE_CONTROL_PLANE: u8 = 2;

impl<R: Rpc> Chain<R> {
    /// What every receipt on this chain is signed under: the chain, the
    /// settlement contract the directory names, and the directory itself.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError::NotDeployed`] if the directory names no
    /// settlement contract.
    pub fn journal_params(&self) -> Result<JournalParams, ChainError> {
        let settlement = required(
            self.deployment.contracts.journal_settlement,
            "JournalSettlement",
        )?;
        Ok(JournalParams::new(
            self.deployment.chain_id,
            settlement,
            self.network.directory,
        ))
    }

    /// How long a node carries a session with no new acknowledged receipt
    /// before closing it, as the network sets it: [`ACK_LAG_DEFAULT`] while
    /// it sets none, or sets one outside 5 to 60 minutes.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if the directory cannot be read.
    pub async fn ack_lag(&self) -> Result<Duration, ChainError> {
        let v = self.directory_param(ACK_LAG).await?;
        Ok(if ACK_LAG_RANGE.contains(&v) {
            Duration::from_secs(v)
        } else {
            ACK_LAG_DEFAULT
        })
    }

    /// A parameter the directory publishes; zero when it publishes none.
    async fn directory_param(&self, name: &str) -> Result<u64, ChainError> {
        let mut key = [0u8; 32];
        key[..name.len()].copy_from_slice(name.as_bytes());
        let value = self
            .read(
                self.network.directory,
                ISingulaProtocol::paramCall { name: key.into() },
                Block::Latest,
                "param",
            )
            .await?;
        to_u64(value, "param")
    }
}

/// The chain's [`History`], read from the history contracts' events up to
/// the finalized block, as every Control Plane reads it.
///
/// Only finalized blocks count: every Control Plane, and every client
/// building a right, must count the same positions.
#[derive(Debug, Clone, Default)]
pub struct ChainHistory {
    /// The next block to read; `None` before the first read.
    next: Option<u64>,
    /// The finalized block's time at the last read.
    read_to: Option<UnixTime>,
    /// What the history's events are read from, found at the first read.
    sources: Option<Sources>,
    builder: Builder,
    history: History,
}

/// The contracts the history's events come from, and the subscription's
/// length.
#[derive(Debug, Clone, Copy)]
struct Sources {
    orbits: Address,
    subscribers: Address,
    clock: Address,
    stars: Address,
    duration: i64,
}

impl ChainHistory {
    /// An empty history; [`refresh`](Self::refresh) reads it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The history read so far.
    #[must_use]
    pub fn history(&self) -> &History {
        &self.history
    }

    /// The finalized block's time at the last read: how far the history
    /// goes. `None` before the first read.
    #[must_use]
    pub fn read_to(&self) -> Option<UnixTime> {
        self.read_to
    }

    /// Reads the history's events since the last refresh, up to the
    /// finalized block. Nothing is kept unless all of it reads.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if a read fails, or an event does not fit the
    /// history before it — the directory's deployment blocks would then be
    /// wrong, and every position after with them.
    pub async fn refresh<R: Rpc>(&mut self, chain: &Chain<R>) -> Result<(), ChainError> {
        let sources = match self.sources {
            Some(s) => s,
            None => Sources::read(chain).await?,
        };
        let next = match self.next {
            Some(next) => next,
            None => earliest(&[
                chain.directory_param(STAR_REGISTRY_FROM).await?,
                chain.directory_param(SUBSCRIBER_REGISTRY_FROM).await?,
            ]),
        };
        let finalized = chain.rpc.header(Block::Finalized).await?;
        if next > finalized.number {
            self.sources = Some(sources);
            self.read_to = Some(finalized.timestamp);
            return Ok(());
        }
        let mut logs = Vec::new();
        for (address, events) in sources.queries() {
            logs.extend(
                chain
                    .logs_between(address, &events, next, finalized.number)
                    .await?,
            );
        }
        logs.sort_by_key(|l| (l.block, l.index));

        let mut builder = self.builder.clone();
        let mut history = self.history.clone();
        let mut times = HashMap::new();
        for log in &logs {
            let time = if let Some(t) = times.get(&log.block) {
                *t
            } else {
                let t = chain.rpc.header(Block::Number(log.block)).await?.timestamp;
                times.insert(log.block, t);
                t
            };
            let service_end = if log.topics.first()
                == Some(&ISubscriptionNFT::SubscriptionActivated::SIGNATURE_HASH.0)
            {
                Some(sources.service_end(chain, log).await?)
            } else {
                None
            };
            if let Some(event) = builder.apply(log, time, service_end)? {
                history.push(event)?;
            }
        }
        self.sources = Some(sources);
        self.builder = builder;
        self.history = history;
        self.next = Some(finalized.number + 1);
        self.read_to = Some(finalized.timestamp);
        Ok(())
    }
}

impl Sources {
    async fn read<R: Rpc>(chain: &Chain<R>) -> Result<Self, ChainError> {
        let contracts = &chain.deployment.contracts;
        let orbits = required(contracts.subscriptions, "SubscriptionNFT")?;
        let clock = chain
            .read(
                orbits,
                ISubscriptionNFT::clockCall {},
                Block::Latest,
                "clock",
            )
            .await?;
        let duration = chain
            .read(
                orbits,
                ISubscriptionNFT::SUBSCRIPTION_DURATIONCall {},
                Block::Latest,
                "SUBSCRIPTION_DURATION",
            )
            .await?;
        Ok(Self {
            orbits,
            subscribers: required(contracts.subscriber_registry, "SubscriberRegistry")?,
            clock: super::entry(clock).ok_or(ChainError::NotDeployed("ServiceClock"))?,
            stars: required(contracts.star_registry, "StarRegistry")?,
            duration: i64::try_from(duration)
                .map_err(|_| ChainError::OutOfRange("SUBSCRIPTION_DURATION"))?,
        })
    }

    /// Each contract and the events read from it. Each event is asked for
    /// on its own: endpoints allow a far wider span for a query with one
    /// value per topic.
    fn queries(&self) -> [(Address, Vec<[u8; 32]>); 4] {
        [
            (
                self.orbits,
                vec![
                    ISubscriptionNFT::SubscriptionMinted::SIGNATURE_HASH.0,
                    ISubscriptionNFT::SlotsAdded::SIGNATURE_HASH.0,
                    ISubscriptionNFT::SubscriptionActivated::SIGNATURE_HASH.0,
                ],
            ),
            (
                self.subscribers,
                vec![ISubscriberRegistry::Registered::SIGNATURE_HASH.0],
            ),
            (
                self.clock,
                vec![
                    IServiceClock::Paused::SIGNATURE_HASH.0,
                    IServiceClock::Unpaused::SIGNATURE_HASH.0,
                ],
            ),
            (
                self.stars,
                vec![
                    IStarRegistry::StarRegistered::SIGNATURE_HASH.0,
                    IStarRegistry::RoleForced::SIGNATURE_HASH.0,
                    IStarRegistry::SignerUpdated::SIGNATURE_HASH.0,
                ],
            ),
        ]
    }

    /// Where the term of the Orbit `log` activates ends, in service time:
    /// `serviceStart` never changes once set, so reading it now is reading
    /// it at activation.
    async fn service_end<R: Rpc>(
        &self,
        chain: &Chain<R>,
        log: &Log,
    ) -> Result<UnixTime, ChainError> {
        let token = log
            .topics
            .get(1)
            .ok_or(ChainError::Decode("SubscriptionActivated"))?;
        let start = chain
            .read(
                self.orbits,
                ISubscriptionNFT::serviceStartCall {
                    tokenId: U256::from_be_bytes(*token),
                },
                Block::Latest,
                "serviceStart",
            )
            .await?;
        let start = i64::try_from(start).map_err(|_| ChainError::OutOfRange("serviceStart"))?;
        if start == 0 {
            return Err(ChainError::OutOfRange("serviceStart of an activated Orbit"));
        }
        Ok(UnixTime(start.saturating_add(self.duration)))
    }
}

/// The first block the history is read from: the earliest of the
/// registries' deployments that the directory names.
fn earliest(blocks: &[u64]) -> u64 {
    blocks
        .iter()
        .copied()
        .filter(|b| *b != 0)
        .min()
        .unwrap_or(0)
}

/// What turning logs into events needs to remember: Orbits' slots before
/// activation, which Orbits are active, and every Star's signer and role.
#[derive(Debug, Clone, Default)]
struct Builder {
    slots: HashMap<u64, u32>,
    active: HashSet<u64>,
    stars: HashMap<u64, (Address, u8)>,
}

impl Builder {
    /// The event `log`, made at `time`, stands for in the history, if any —
    /// the protocol's mapping, which every client building a right shares
    /// with the Control Planes:
    ///
    /// - `SubscriptionActivated` → [`Event::Activated`], with the Orbit's
    ///   slots at that moment and its service end;
    /// - `SlotsAdded` after activation → [`Event::Slots`]; before it, only
    ///   the count changes;
    /// - `Registered` → [`Event::Registered`];
    /// - `Paused` → [`Event::Paused`] (an open-ended pause ends at
    ///   `i64::MAX`); `Unpaused` → [`Event::Unpaused`];
    /// - `StarRegistered`, `RoleForced`, `SignerUpdated` → [`Event::Signer`],
    ///   with the Star's signer and role after it.
    ///
    /// `SubscriptionMinted` is not an event of the history: nothing is
    /// served before activation.
    fn apply(
        &mut self,
        log: &Log,
        time: UnixTime,
        service_end: Option<UnixTime>,
    ) -> Result<Option<Event>, ChainError> {
        let topics = || log.topics.iter().map(|t| B256::from(*t));
        let Some(first) = log.topics.first() else {
            return Ok(None);
        };
        let event = if *first == ISubscriptionNFT::SubscriptionMinted::SIGNATURE_HASH.0 {
            let e = ISubscriptionNFT::SubscriptionMinted::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("SubscriptionMinted"))?;
            self.slots
                .insert(to_u64(e.tokenId, "SubscriptionMinted")?, u32::from(e.slots));
            None
        } else if *first == ISubscriptionNFT::SlotsAdded::SIGNATURE_HASH.0 {
            let e = ISubscriptionNFT::SlotsAdded::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("SlotsAdded"))?;
            let token = to_u64(e.tokenId, "SlotsAdded")?;
            let slots = self.slots.get_mut(&token).ok_or(ChainError::OutOfRange(
                "slots added to an Orbit never minted",
            ))?;
            *slots = u32::from(e.slots);
            self.active.contains(&token).then_some(Event::Slots {
                time,
                token,
                slots: u32::from(e.slots),
            })
        } else if *first == ISubscriptionNFT::SubscriptionActivated::SIGNATURE_HASH.0 {
            let e = ISubscriptionNFT::SubscriptionActivated::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("SubscriptionActivated"))?;
            let token = to_u64(e.tokenId, "SubscriptionActivated")?;
            let slots = *self
                .slots
                .get(&token)
                .ok_or(ChainError::OutOfRange("an Orbit activated, never minted"))?;
            self.active.insert(token);
            Some(Event::Activated {
                time,
                token,
                owner: Address(e.holder.into_array()),
                slots,
                service_end: service_end.ok_or(ChainError::OutOfRange("serviceStart"))?,
            })
        } else if *first == ISubscriberRegistry::Registered::SIGNATURE_HASH.0 {
            let e = ISubscriberRegistry::Registered::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("Registered"))?;
            Some(Event::Registered {
                time,
                token: to_u64(e.tokenId, "Registered")?,
                leaf: to_u64(e.index, "Registered")?,
                commitment: e.commitment.to_be_bytes(),
            })
        } else if *first == IServiceClock::Paused::SIGNATURE_HASH.0 {
            let e = IServiceClock::Paused::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("Paused"))?;
            Some(Event::Paused {
                time,
                ends_at: UnixTime(i64::try_from(e.endsAt).unwrap_or(i64::MAX)),
            })
        } else if *first == IServiceClock::Unpaused::SIGNATURE_HASH.0 {
            Some(Event::Unpaused { time })
        } else if *first == IStarRegistry::StarRegistered::SIGNATURE_HASH.0 {
            let e = IStarRegistry::StarRegistered::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("StarRegistered"))?;
            let star = to_u64(e.starId, "StarRegistered")?;
            Some(self.star(
                star,
                time,
                Some(Address(e.signer.into_array())),
                Some(ROLE_NODE),
            )?)
        } else if *first == IStarRegistry::RoleForced::SIGNATURE_HASH.0 {
            let e = IStarRegistry::RoleForced::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("RoleForced"))?;
            let star = to_u64(e.starId, "RoleForced")?;
            Some(self.star(star, time, None, Some(e.newRole))?)
        } else if *first == IStarRegistry::SignerUpdated::SIGNATURE_HASH.0 {
            let e = IStarRegistry::SignerUpdated::decode_raw_log(topics(), &log.data)
                .map_err(|_| ChainError::Decode("SignerUpdated"))?;
            let star = to_u64(e.starId, "SignerUpdated")?;
            Some(self.star(star, time, Some(Address(e.newSigner.into_array())), None)?)
        } else {
            None
        };
        Ok(event)
    }

    /// Star `star`'s new signer or role, as an event. A new signer with a
    /// role creates the Star; a change to a Star never created is an error.
    fn star(
        &mut self,
        star: u64,
        time: UnixTime,
        signer: Option<Address>,
        role: Option<u8>,
    ) -> Result<Event, ChainError> {
        let state = match (signer, role, self.stars.get(&star).copied()) {
            (Some(s), Some(r), _)
            | (Some(s), None, Some((_, r)))
            | (None, Some(r), Some((s, _))) => (s, r),
            _ => {
                return Err(ChainError::OutOfRange(
                    "a Star changed before its creation was read",
                ));
            }
        };
        self.stars.insert(star, state);
        Ok(Event::Signer {
            time,
            star: StarId(star),
            signer: state.0,
            control_plane: state.1 == ROLE_CONTROL_PLANE,
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::super::testing::{JOURNAL_SETTLEMENT, MockRpc, name};
    use super::super::{Network, contracts::ISingulaProtocol};
    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/data/settlement-history.json"))
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn hex32(s: &str) -> [u8; 32] {
        let raw = alloy_primitives::hex::decode(s).unwrap_or_default();
        let mut out = [0; 32];
        out[32 - raw.len()..].copy_from_slice(&raw);
        out
    }

    /// The vectors' logs, each with its time, and the service ends.
    fn logs(v: &Value) -> Vec<(Log, UnixTime)> {
        v["logs"]
            .as_array()
            .unwrap_or_else(|| unreachable!())
            .iter()
            .map(|l| {
                let block = l["block"].as_u64().unwrap_or_default();
                let topics = l["topics"]
                    .as_array()
                    .unwrap_or_else(|| unreachable!())
                    .iter()
                    .map(|t| hex32(t.as_str().unwrap_or_default()))
                    .collect();
                let data = alloy_primitives::hex::decode(l["data"].as_str().unwrap_or_default())
                    .unwrap_or_default();
                let index = l["index"].as_u64().unwrap_or_default();
                let time = v["blockTimes"][block.to_string()]
                    .as_i64()
                    .unwrap_or_default();
                (
                    Log::new(block, [0; 32], index, topics, data),
                    UnixTime(time),
                )
            })
            .collect()
    }

    #[test]
    fn logs_make_the_events_the_control_planes_make() {
        let v = vectors();
        let mut builder = Builder::default();
        let mut events = Vec::new();
        for (log, time) in logs(&v) {
            let end = log.topics.get(1).map(|t| {
                let token = u64::from_be_bytes(t[24..].try_into().unwrap_or_default());
                UnixTime(
                    v["serviceEnds"][token.to_string()]
                        .as_i64()
                        .unwrap_or_default(),
                )
            });
            if let Some(e) = builder
                .apply(&log, time, end)
                .unwrap_or_else(|e| panic!("{e}"))
            {
                events.push(e);
            }
        }
        let want = v["events"].as_array().unwrap_or_else(|| unreachable!());
        assert_eq!(events.len(), want.len());
        for (got, want) in events.iter().zip(want) {
            let kind = match got {
                Event::Activated { .. } => 1,
                Event::Slots { .. } => 2,
                Event::Registered { .. } => 3,
                Event::Paused { .. } => 4,
                Event::Unpaused { .. } => 5,
                Event::Signer { .. } => 6,
            };
            assert_eq!(kind, want["kind"].as_u64().unwrap_or_default(), "{got:?}");
            assert_eq!(got.time().0, want["time"].as_i64().unwrap_or_default());
            let addr = |k: &str| {
                want[k]
                    .as_str()
                    .and_then(|s| s.parse::<Address>().ok())
                    .unwrap_or(Address([0; 20]))
            };
            match got {
                Event::Activated {
                    token,
                    owner,
                    slots,
                    service_end,
                    ..
                } => {
                    assert_eq!(*token, want["token"].as_u64().unwrap_or_default());
                    assert_eq!(*owner, addr("owner"));
                    assert_eq!(
                        u64::from(*slots),
                        want["slots"].as_u64().unwrap_or_default()
                    );
                    assert_eq!(
                        service_end.0,
                        want["serviceEnd"].as_i64().unwrap_or_default()
                    );
                }
                Event::Slots { token, slots, .. } => {
                    assert_eq!(*token, want["token"].as_u64().unwrap_or_default());
                    assert_eq!(
                        u64::from(*slots),
                        want["slots"].as_u64().unwrap_or_default()
                    );
                }
                Event::Registered { token, leaf, .. } => {
                    assert_eq!(*token, want["token"].as_u64().unwrap_or_default());
                    assert_eq!(*leaf, want["leaf"].as_u64().unwrap_or_default());
                }
                Event::Paused { ends_at, .. } => {
                    assert_eq!(ends_at.0, want["endsAt"].as_i64().unwrap_or_default());
                }
                Event::Unpaused { .. } => {}
                Event::Signer {
                    star,
                    signer,
                    control_plane,
                    ..
                } => {
                    assert_eq!(star.0, want["star"].as_u64().unwrap_or_default());
                    assert_eq!(*signer, addr("signer"));
                    assert_eq!(*control_plane, want["cp"].as_bool().unwrap_or_default());
                }
            }
        }
    }

    #[test]
    fn a_change_to_an_unseen_orbit_or_star_is_an_error() {
        let mut b = Builder::default();
        let role = IStarRegistry::RoleForced {
            starId: U256::from(4),
            oldRole: ROLE_NODE,
            newRole: ROLE_CONTROL_PLANE,
            withSlashing: false,
        }
        .encode_log_data();
        let log = Log::new(
            1,
            [0; 32],
            0,
            role.topics().iter().map(|t| t.0).collect(),
            role.data.to_vec(),
        );
        assert!(b.apply(&log, UnixTime(1), None).is_err());
        let activated = ISubscriptionNFT::SubscriptionActivated {
            tokenId: U256::from(7),
            holder: alloy_primitives::Address::ZERO,
            activatedAt: U256::from(1),
            expiresAt: U256::from(2),
        }
        .encode_log_data();
        let log = Log::new(
            1,
            [0; 32],
            1,
            activated.topics().iter().map(|t| t.0).collect(),
            activated.data.to_vec(),
        );
        assert!(b.apply(&log, UnixTime(1), Some(UnixTime(9))).is_err());
    }

    #[test]
    fn earliest_skips_what_the_directory_does_not_name() {
        assert_eq!(earliest(&[0, 0]), 0);
        assert_eq!(earliest(&[0, 7]), 7);
        assert_eq!(earliest(&[9, 7]), 7);
    }

    fn param_call(name_: &str) -> ISingulaProtocol::paramCall {
        ISingulaProtocol::paramCall {
            name: name(name_).into(),
        }
    }

    #[tokio::test]
    async fn the_journal_is_the_directorys_settlement() {
        let chain = Chain::connect(MockRpc::sepolia(), Network::ARBITRUM_SEPOLIA)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let params = chain.journal_params().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            params.domain,
            crate::journal::settlement_domain(421_614, JOURNAL_SETTLEMENT)
        );
        assert_eq!(params.protocol, Network::ARBITRUM_SEPOLIA.directory);
    }

    #[tokio::test]
    async fn the_ack_lag_is_the_networks_within_its_range() {
        for (published, want) in [(0u64, 900u64), (600, 600), (60, 900), (7200, 900)] {
            let mut rpc = MockRpc::sepolia();
            rpc.answer(
                Network::ARBITRUM_SEPOLIA.directory,
                &param_call(ACK_LAG),
                &U256::from(published),
            );
            let chain = Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
            let lag = chain.ack_lag().await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(lag, Duration::from_secs(want), "published {published}");
        }
    }

    #[tokio::test]
    async fn the_history_is_read_from_the_chain_up_to_finalized() {
        let v = vectors();
        let mut rpc = MockRpc::sepolia();
        let contracts = Chain::connect(MockRpc::sepolia(), Network::ARBITRUM_SEPOLIA)
            .await
            .unwrap_or_else(|e| panic!("{e}"))
            .deployment
            .contracts
            .clone();
        let orbits = contracts.subscriptions.unwrap_or_else(|| unreachable!());
        let clock = Address([0xc1; 20]);
        rpc.answer(
            orbits,
            &ISubscriptionNFT::clockCall {},
            &alloy_primitives::Address::from(clock.0),
        );
        rpc.answer(
            orbits,
            &ISubscriptionNFT::SUBSCRIPTION_DURATIONCall {},
            &86_400,
        );
        for p in [STAR_REGISTRY_FROM, SUBSCRIBER_REGISTRY_FROM] {
            rpc.answer(
                Network::ARBITRUM_SEPOLIA.directory,
                &param_call(p),
                &U256::ZERO,
            );
        }
        // Each log from the contract that emits it, in a block of its own.
        let from = |topic: &[u8; 32]| {
            let t = *topic;
            if [
                ISubscriptionNFT::SubscriptionMinted::SIGNATURE_HASH.0,
                ISubscriptionNFT::SlotsAdded::SIGNATURE_HASH.0,
                ISubscriptionNFT::SubscriptionActivated::SIGNATURE_HASH.0,
            ]
            .contains(&t)
            {
                orbits
            } else if t == ISubscriberRegistry::Registered::SIGNATURE_HASH.0 {
                contracts
                    .subscriber_registry
                    .unwrap_or_else(|| unreachable!())
            } else if t == IServiceClock::Paused::SIGNATURE_HASH.0
                || t == IServiceClock::Unpaused::SIGNATURE_HASH.0
            {
                clock
            } else {
                contracts.star_registry.unwrap_or_else(|| unreachable!())
            }
        };
        let all = logs(&v);
        let last = all.last().map_or(0, |(l, _)| l.block);
        for (log, time) in &all {
            rpc.emit(
                from(&log.topics[0]),
                log.block,
                log.topics.clone(),
                log.data.clone(),
            );
            rpc.times.insert(log.block, time.0);
            if log.topics[0] == ISubscriptionNFT::SubscriptionActivated::SIGNATURE_HASH.0 {
                let token = U256::from_be_bytes(log.topics[1]);
                let end = v["serviceEnds"][token.to_string()]
                    .as_i64()
                    .unwrap_or_default();
                rpc.answer(
                    orbits,
                    &ISubscriptionNFT::serviceStartCall { tokenId: token },
                    &U256::from(end - 86_400),
                );
            }
        }
        rpc.block = last + 100;
        // The last two events are not final yet.
        rpc.finalized = Some(all[all.len() - 2].0.block - 1);
        let mut chain = Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
            .await
            .unwrap_or_else(|e| panic!("{e}"));

        let mut history = ChainHistory::new();
        history
            .refresh(&chain)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let events = v["events"].as_array().map_or(0, Vec::len) as u64;
        assert_eq!(history.history().len(), events - 2);
        chain.rpc.finalized = Some(last);
        history
            .refresh(&chain)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            history.history().len(),
            events,
            "read on from where it stopped"
        );
        assert_eq!(
            history.read_to().map(|t| t.0),
            chain.rpc.times.get(&last).copied()
        );
    }
}
