//! What the journal reads from the chain: the settlement contract its
//! records are signed under, and the network's parameters. Nothing here
//! comes from a Control Plane.

use std::ops::RangeInclusive;
use std::time::Duration;

use alloy_primitives::U256;

use super::contracts::ISingulaProtocol;
use super::{Block, Chain, ChainError, Rpc, required, to_u64};
use crate::journal::JournalParams;

/// The directory parameter naming the block the subscriber registry was
/// deployed at; zero, or absent, reads from the start of the chain.
pub(super) const SUBSCRIBER_REGISTRY_FROM: &str = "subscriberRegistryFromBlock";

/// The network parameter: how long a node carries a session with no new
/// acknowledged receipt before closing it.
const ACK_LAG: &str = "ackLag";

/// The acknowledgement lag while the network sets none: 15 minutes.
pub const ACK_LAG_DEFAULT: Duration = Duration::from_secs(900);

/// The range a published acknowledgement lag must fall in; a value outside
/// it is taken for a mistake, as the Control Planes and nodes take it.
const ACK_LAG_RANGE: RangeInclusive<u64> = 300..=3600;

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
        self.network_param(ACK_LAG, ACK_LAG_DEFAULT, ACK_LAG_RANGE)
            .await
    }

    /// A network parameter in seconds: `default` while the directory sets
    /// none, or sets one outside `range` — taken for a mistake, as the
    /// Control Planes and nodes take it.
    pub(super) async fn network_param(
        &self,
        name: &str,
        default: Duration,
        range: RangeInclusive<u64>,
    ) -> Result<Duration, ChainError> {
        let v = self.raw_param(name).await?;
        Ok(u64::try_from(v)
            .ok()
            .filter(|v| range.contains(v))
            .map_or(default, Duration::from_secs))
    }

    /// A parameter the directory publishes; zero when it publishes none.
    pub(super) async fn directory_param(&self, name: &str) -> Result<u64, ChainError> {
        to_u64(self.raw_param(name).await?, "param")
    }

    async fn raw_param(&self, name: &str) -> Result<U256, ChainError> {
        let mut key = [0u8; 32];
        key[..name.len()].copy_from_slice(name.as_bytes());
        self.read(
            self.network.directory,
            ISingulaProtocol::paramCall { name: key.into() },
            Block::Latest,
            "param",
        )
        .await
    }
}
