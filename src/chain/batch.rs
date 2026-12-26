//! Many reads in one request.
//!
//! Each question a contract answers is an `eth_call`, and asking them one
//! after another costs a round trip apiece — on a phone, a fifth of a second.
//! `Multicall3`, which stands at one address on nearly every chain, runs any
//! number of them in one `eth_call`, all against one block. On a chain
//! without it — a development one — they are asked one by one instead.

use std::marker::PhantomData;

use alloy_sol_types::SolCall;

use super::contracts::IMulticall3;
use super::rpc::RpcError;
use super::{Block, Chain, ChainError, Rpc, to_alloy};
use crate::id::Address;

/// `Multicall3`, the same on every chain that has it.
pub(super) const MULTICALL3: Address = Address([
    0xca, 0x11, 0xbd, 0xe0, 0x59, 0x77, 0xb3, 0x63, 0x11, 0x67, 0x02, 0x88, 0x62, 0xbe, 0x2a, 0x17,
    0x39, 0x76, 0xca, 0x11,
]);

/// The most calls in one request, so that none runs into a node's limits on
/// one `eth_call`.
const AT_ONCE: usize = 100;

/// Calls to make together.
#[derive(Default)]
pub(super) struct Batch(Vec<(Address, Vec<u8>)>);

/// A call in a [`Batch`], to take its answer by.
pub(super) struct Asked<C> {
    index: usize,
    method: &'static str,
    call: PhantomData<fn() -> C>,
}

/// What a [`Batch`]'s calls returned; `Err` holds a revert's data.
pub(super) struct Answers(Vec<Result<Vec<u8>, Vec<u8>>>);

impl Batch {
    /// Adds `call` on `to`, named `method` in errors.
    pub(super) fn ask<C: SolCall>(
        &mut self,
        to: Address,
        call: &C,
        method: &'static str,
    ) -> Asked<C> {
        self.0.push((to, call.abi_encode()));
        Asked {
            index: self.0.len() - 1,
            method,
            call: PhantomData,
        }
    }
}

impl Answers {
    /// The answer to `asked`.
    ///
    /// # Errors
    ///
    /// Returns [`RpcError::Reverted`] if the call reverted — it alone: the
    /// others stand — and [`ChainError::Decode`] if the answer does not
    /// decode.
    pub(super) fn take<C: SolCall>(&self, asked: &Asked<C>) -> Result<C::Return, ChainError> {
        match self.0.get(asked.index) {
            Some(Ok(out)) => {
                C::abi_decode_returns(out).map_err(|_| ChainError::Decode(asked.method))
            }
            Some(Err(revert)) => Err(RpcError::Reverted(revert.clone()).into()),
            None => Err(ChainError::Decode(asked.method)),
        }
    }
}

impl<R: Rpc> Chain<R> {
    /// Makes `batch`'s calls, all against one state of the chain, its latest,
    /// up to [`AT_ONCE`] of them.
    pub(super) async fn read_all(&self, batch: Batch) -> Result<Answers, ChainError> {
        let mut answers = Vec::with_capacity(batch.0.len());
        for calls in batch.0.chunks(AT_ONCE) {
            match self.together(calls).await? {
                Some(together) => answers.extend(together),
                None => answers.extend(self.one_by_one(calls).await?),
            }
        }
        Ok(Answers(answers))
    }

    /// `calls` in one request; `None` if the chain does not answer it.
    async fn together(
        &self,
        calls: &[(Address, Vec<u8>)],
    ) -> Result<Option<Vec<Result<Vec<u8>, Vec<u8>>>>, ChainError> {
        let request = IMulticall3::aggregate3Call {
            calls: calls
                .iter()
                .map(|(to, data)| IMulticall3::Call3 {
                    target: to_alloy(*to),
                    allowFailure: true,
                    callData: data.clone().into(),
                })
                .collect(),
        };
        let out = match self
            .rpc
            .call(MULTICALL3, &request.abi_encode(), Block::Latest)
            .await
        {
            Ok(out) => out,
            // It never reverts by itself: there is another contract there, or
            // the calls were too much for the node at once.
            Err(RpcError::Reverted(_)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        // No contract there answers with nothing.
        let Ok(results) = IMulticall3::aggregate3Call::abi_decode_returns(&out) else {
            return Ok(None);
        };
        if results.len() != calls.len() {
            return Err(ChainError::Decode("aggregate3"));
        }
        Ok(Some(
            results
                .into_iter()
                .map(|r| {
                    let data = r.returnData.to_vec();
                    if r.success { Ok(data) } else { Err(data) }
                })
                .collect(),
        ))
    }

    /// `calls` one after another, against one block.
    async fn one_by_one(
        &self,
        calls: &[(Address, Vec<u8>)],
    ) -> Result<Vec<Result<Vec<u8>, Vec<u8>>>, ChainError> {
        let block = Block::Number(self.rpc.block_number().await?);
        let mut answers = Vec::with_capacity(calls.len());
        for (to, data) in calls {
            answers.push(match self.rpc.call(*to, data, block).await {
                Ok(out) => Ok(out),
                Err(RpcError::Reverted(revert)) => Err(revert),
                Err(e) => return Err(e.into()),
            });
        }
        Ok(answers)
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;

    use super::super::Network;
    use super::super::contracts::ISubscriptionNFT;
    use super::super::testing::MockRpc;
    use super::*;

    const AT: Address = Address([7; 20]);

    /// Asks a chain, with `Multicall3` or without, `n` questions of which the
    /// second reverts; how many requests that took.
    async fn asked(n: u64, multicall: bool) -> usize {
        let mut rpc = MockRpc::sepolia();
        rpc.multicall = multicall;
        let question = |i: u64| ISubscriptionNFT::expiresAtCall {
            tokenId: U256::from(i),
        };
        for i in 0..n {
            rpc.answer(AT, &question(i), &U256::from(i * 10));
        }
        rpc.revert(AT, &question(1), vec![0xab]);
        let chain = Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
            .await
            .expect("connects");
        let before = chain.rpc.requests();

        let mut batch = Batch::default();
        let asked: Vec<_> = (0..n)
            .map(|i| batch.ask(AT, &question(i), "expiresAt"))
            .collect();
        let answers = chain.read_all(batch).await.expect("reads");
        for (i, q) in (0..n).zip(&asked) {
            match answers.take(q) {
                Ok(at) if i != 1 => assert_eq!(at, U256::from(i * 10)),
                Err(ChainError::Rpc(RpcError::Reverted(data))) if i == 1 => {
                    assert_eq!(data, [0xab]);
                }
                other => unreachable!("question {i}: {other:?}"),
            }
        }
        chain.rpc.requests() - before
    }

    #[tokio::test]
    async fn many_questions_take_one_request() {
        assert_eq!(asked(30, true).await, 1);
        assert_eq!(asked(150, true).await, 2, "a hundred at once");
    }

    #[tokio::test]
    async fn a_chain_without_the_contract_is_asked_one_by_one() {
        assert_eq!(asked(3, false).await, 1 + 1 + 3);
    }
}
