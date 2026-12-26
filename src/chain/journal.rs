//! What the journal reads from the chain: the settlement contract its
//! records are signed under. Nothing here comes from a Control Plane.

use alloy_primitives::U256;

use super::contracts::ISingulaProtocol;
use super::{Block, Chain, ChainError, Rpc, required, to_u64};
use crate::journal::JournalParams;

/// The directory parameter naming the block the subscriber registry was
/// deployed at; zero, or absent, reads from the start of the chain.
pub(super) const SUBSCRIBER_REGISTRY_FROM: &str = "subscriberRegistryFromBlock";

impl<R: Rpc> Chain<R> {
    /// What every receipt on this chain is signed under: the chain and
    /// the settlement contract the directory names.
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
        Ok(JournalParams::new(self.deployment.chain_id, settlement))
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
