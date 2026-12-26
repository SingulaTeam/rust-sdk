//! An in-memory chain for tests.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_sol_types::SolCall;

use super::batch::MULTICALL3;
use super::contracts::IMulticall3;
use super::rpc::{Block, Header, Log, LogFilter, Rpc, RpcError};
use crate::id::{Address, UnixTime};

/// The settlement contract the mock directory names.
pub(crate) const JOURNAL_SETTLEMENT: Address = Address([0x5e; 20]);

/// A directory name as `bytes32`.
pub(crate) fn name(name: &str) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[..name.len()].copy_from_slice(name.as_bytes());
    key
}

/// Answers calls from a table, and records which blocks were asked for.
pub(crate) struct MockRpc {
    pub(crate) chain_id: u64,
    pub(crate) block: u64,
    answers: HashMap<(Address, Vec<u8>), Vec<u8>>,
    /// Calls that revert, with the revert data; any other unknown call
    /// reverts with none.
    reverts: HashMap<(Address, Vec<u8>), Vec<u8>>,
    pub(crate) blocks_seen: Mutex<Vec<Block>>,
    /// The finalized block; `block` (the tip) unless set.
    pub(crate) finalized: Option<u64>,
    /// Every log on the chain, in log order.
    pub(crate) logs: Vec<(Address, Log)>,
    /// The widest span `logs` answers; wider is refused as nodes do.
    pub(crate) max_span: u64,
    /// How many log queries were made.
    pub(crate) log_queries: Mutex<u32>,
    /// Block timestamps set by a test; others are 1000 plus the number.
    pub(crate) times: HashMap<u64, i64>,
    /// Whether `Multicall3` stands on it.
    pub(crate) multicall: bool,
    /// How many requests were made.
    requests: AtomicUsize,
}

impl MockRpc {
    pub(crate) fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            block: 1_000,
            answers: HashMap::new(),
            reverts: HashMap::new(),
            blocks_seen: Mutex::new(Vec::new()),
            finalized: None,
            logs: Vec::new(),
            max_span: u64::MAX,
            log_queries: Mutex::new(0),
            times: HashMap::new(),
            multicall: true,
            requests: AtomicUsize::new(0),
        }
    }

    /// How many requests were made of it so far.
    pub(crate) fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }

    fn requested(&self) {
        self.requests.fetch_add(1, Ordering::Relaxed);
    }

    /// Answer `call` on `to` with `ret`, encoded as the function returns it.
    pub(crate) fn answer<C: SolCall>(&mut self, to: Address, call: &C, ret: &C::Return) {
        self.answers
            .insert((to, call.abi_encode()), C::abi_encode_returns(ret));
    }

    /// Make `call` on `to` revert with `data`.
    pub(crate) fn revert<C: SolCall>(&mut self, to: Address, call: &C, data: Vec<u8>) {
        self.reverts.insert((to, call.abi_encode()), data);
    }

    /// Answer `call` on `to` with raw bytes.
    pub(crate) fn answer_raw<C: SolCall>(&mut self, to: Address, call: &C, raw: Vec<u8>) {
        self.answers.insert((to, call.abi_encode()), raw);
    }
}

impl MockRpc {
    /// A chain whose directory answers as Arbitrum Sepolia's did.
    pub(crate) fn sepolia() -> Self {
        let mut rpc = Self::new(super::Network::ARBITRUM_SEPOLIA.chain_id);
        let snapshot =
            alloy_primitives::hex::decode(include_str!("snapshot-arbitrum-sepolia.hex").trim())
                .unwrap_or_default();
        rpc.answer_raw(
            super::Network::ARBITRUM_SEPOLIA.directory,
            &super::contracts::ISingulaProtocol::snapshotCall {},
            snapshot,
        );
        rpc.answer(
            super::Network::ARBITRUM_SEPOLIA.directory,
            &super::contracts::ISingulaProtocol::contractForCall {
                name: name("JournalSettlement").into(),
            },
            &alloy_primitives::Address::from(JOURNAL_SETTLEMENT.0),
        );
        rpc
    }
}

impl Rpc for MockRpc {
    fn chain_id(&self) -> impl Future<Output = Result<u64, RpcError>> + Send {
        std::future::ready(Ok(self.chain_id))
    }

    fn block_number(&self) -> impl Future<Output = Result<u64, RpcError>> + Send {
        self.requested();
        std::future::ready(Ok(self.block))
    }

    fn call(
        &self,
        to: Address,
        data: &[u8],
        block: Block,
    ) -> impl Future<Output = Result<Vec<u8>, RpcError>> + Send {
        self.requested();
        std::future::ready(if to == MULTICALL3 && self.multicall {
            self.respond_to_all(data, block)
        } else {
            self.respond(to, data, block)
        })
    }

    fn header(&self, block: Block) -> impl Future<Output = Result<Header, RpcError>> + Send {
        let number = match block {
            Block::Number(n) => n,
            Block::Finalized => self.finalized.unwrap_or(self.block),
            _ => self.block,
        };
        let mut header = Self::header_of(number);
        if let Some(t) = self.times.get(&number) {
            header.timestamp = UnixTime(*t);
        }
        std::future::ready(Ok(header))
    }

    fn logs(&self, filter: &LogFilter) -> impl Future<Output = Result<Vec<Log>, RpcError>> + Send {
        self.requested();
        if let Ok(mut n) = self.log_queries.lock() {
            *n += 1;
        }
        // As Arbitrum's public node: a hundredth of the span for a query
        // with more than one value per topic.
        let max_span = if filter.events.len() > 1 {
            self.max_span / 100
        } else {
            self.max_span
        };
        if filter.to.saturating_sub(filter.from) >= max_span {
            return std::future::ready(Err(RpcError::Node {
                code: -32_005,
                message: "query exceeds max block range".to_owned(),
            }));
        }
        let found = self
            .logs
            .iter()
            .filter(|(at, l)| {
                *at == filter.address
                    && (filter.from..=filter.to).contains(&l.block)
                    && filter.matches(&l.topics)
            })
            .map(|(_, l)| l.clone())
            .collect();
        std::future::ready(Ok(found))
    }
}

impl MockRpc {
    /// Block `n`: hashed as its number, one second per block from 1000.
    pub(crate) fn header_of(n: u64) -> Header {
        let mut hash = [0; 32];
        hash[24..].copy_from_slice(&n.to_be_bytes());
        Header::new(
            n,
            hash,
            UnixTime(1_000 + i64::try_from(n).unwrap_or(i64::MAX)),
        )
    }

    /// Emits `topics`/`data` from `address` in block `block`.
    pub(crate) fn emit(
        &mut self,
        address: Address,
        block: u64,
        topics: Vec<[u8; 32]>,
        data: Vec<u8>,
    ) {
        let index = self.logs.iter().filter(|(_, l)| l.block == block).count() as u64;
        let hash = Self::header_of(block).hash;
        self.logs
            .push((address, Log::new(block, hash, index, topics, data)));
    }
}

impl MockRpc {
    /// What `Multicall3` answers.
    fn respond_to_all(&self, data: &[u8], block: Block) -> Result<Vec<u8>, RpcError> {
        let request = IMulticall3::aggregate3Call::abi_decode(data)
            .map_err(|_| RpcError::Malformed("aggregate3"))?;
        let results: Vec<_> = request
            .calls
            .iter()
            .map(
                |c| match self.respond(Address(c.target.into_array()), &c.callData, block) {
                    Ok(out) => Ok((true, out)),
                    Err(RpcError::Reverted(data)) => Ok((false, data)),
                    Err(e) => Err(e),
                },
            )
            .map(|r| {
                r.map(|(success, data)| IMulticall3::Result {
                    success,
                    returnData: data.into(),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(IMulticall3::aggregate3Call::abi_encode_returns(&results))
    }

    /// What `call` answers: the canned reply, after noting the block asked at.
    fn respond(&self, to: Address, data: &[u8], block: Block) -> Result<Vec<u8>, RpcError> {
        self.blocks_seen
            .lock()
            .map_err(|_| RpcError::Malformed("poisoned"))?
            .push(block);
        let key = (to, data.to_vec());
        if let Some(revert) = self.reverts.get(&key) {
            return Err(RpcError::Reverted(revert.clone()));
        }
        self.answers
            .get(&key)
            .cloned()
            .ok_or_else(|| RpcError::Reverted(Vec::new()))
    }
}
