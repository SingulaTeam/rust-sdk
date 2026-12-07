//! A slot's day: its right, built once a day, and the chain history it is
//! built on.
//!
//! Each of a subscription's slots buys one session at a time. A slot with a
//! commitment in the subscriber registry is anonymous: its day's right is a
//! proof against a tree this client builds itself from the chain — never
//! takes from a Control Plane. A slot without one is its Orbit owner's: its
//! right is a delegation the wallet signs once for a device key. Either is
//! kept for the day, so reconnecting costs no new proof or signature.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rand_core::{OsRng, RngCore as _};

use super::ClientError;
use super::connect::Singula;
use super::records::{KeptDelegation, Records};
use super::store::Store;
use super::wallet::{TypedData, Wallet, sign_typed_data_checked};
use crate::chain::{ChainHistory, Rpc};
use crate::id::{Address, Epoch, UnixTime};
use crate::journal::{Event, Right, RightKey, WalletRight};
use crate::zk::{Claim, Identity};

/// One of the slots a session can take.
#[derive(Debug, Clone)]
pub(super) enum Slot {
    /// A slot with a commitment: its rights are proved anonymously.
    Anon {
        /// Its number in the wallet's identities.
        slot: u8,
        /// Its identity.
        identity: Arc<Identity>,
    },
    /// A slot without one: its rights are delegated by the Orbit's owner.
    Wallet {
        /// The Orbit.
        token: u64,
        /// The slot of the Orbit.
        slot: u32,
        /// When the Orbit's term ends, as the history stands.
        expires_at: UnixTime,
    },
}

/// What names a slot, for holding it and remembering it busy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum SlotKey {
    Anon(u8),
    Wallet { token: u64, slot: u32 },
}

impl Slot {
    pub(super) fn key(&self) -> SlotKey {
        match self {
            Self::Anon { slot, .. } => SlotKey::Anon(*slot),
            Self::Wallet { token, slot, .. } => SlotKey::Wallet {
                token: *token,
                slot: *slot,
            },
        }
    }
}

/// What the journal keeps between calls.
#[derive(Default)]
pub(super) struct JournalState {
    history: ChainHistory,
    /// Rights built, by slot and day.
    rights: HashMap<(SlotKey, Epoch), DayRight>,
    /// Wallet slots' device keys and delegations, by Orbit and slot.
    delegations: HashMap<(u64, u32), (Arc<RightKey>, WalletRight)>,
    /// Slots another device was found on, and the day it was.
    busy: HashMap<SlotKey, Epoch>,
    /// Slots carrying one of this client's sessions, or about to: a slot
    /// holds one session at a time. A plain mutex, so a [`SlotLease`] can
    /// give its slot back when dropped.
    held: Arc<Mutex<HashSet<SlotKey>>>,
}

/// A slot taken for one session. Dropping it gives the slot back — when
/// the session ends, fails to open, or the call opening it is cancelled.
#[derive(Debug)]
pub(super) struct SlotLease {
    slot: SlotKey,
    held: Arc<Mutex<HashSet<SlotKey>>>,
}

impl SlotLease {
    pub(super) fn slot(&self) -> SlotKey {
        self.slot
    }
}

impl Drop for SlotLease {
    fn drop(&mut self) {
        self.held
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.slot);
    }
}

/// A slot's right for one day, with its key.
#[derive(Debug, Clone)]
pub(super) struct DayRight {
    pub(super) right: Right,
    pub(super) key: Arc<RightKey>,
}

impl<R: Rpc + 'static, S: Store + 'static> Singula<R, S> {
    /// The window `[start, end)` of `window`.
    fn bounds(&self, window: Epoch) -> Result<(UnixTime, UnixTime), ClientError> {
        let clock = self.inner.chain.deployment().clock;
        clock
            .epoch_start(window)
            .zip(clock.epoch_start(Epoch(window.0.saturating_add(1))))
            .ok_or(ClientError::Mismatch("the day is past the end of time"))
    }

    /// The day's right of `slot`: the one built before, or a new one.
    ///
    /// An anonymous slot is proved against the tree the history gives it;
    /// a wallet slot shows the delegation [`wallet_key`](Self::wallet_key)
    /// made for it.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NotRegistered`] if an anonymous slot is in
    /// none of the day's trees — not registered, or its Orbit ends during
    /// the day — [`ClientError::NoWalletSlot`] if a wallet slot no longer
    /// takes wallet rights or its delegation does not reach the day, and any
    /// error reading the chain or proving.
    pub(super) async fn day_right(
        &self,
        slot: &Slot,
        window: Epoch,
    ) -> Result<DayRight, ClientError> {
        let mut journal = self.inner.journal.lock().await;
        if let Some(day) = journal.rights.get(&(slot.key(), window)) {
            return Ok(day.clone());
        }
        journal.history.refresh(&self.inner.chain).await?;
        let (start, end) = self.bounds(window)?;
        let day = match slot {
            Slot::Anon { identity, .. } => {
                let tree = journal
                    .history
                    .history()
                    .window_tree(start, end, identity.commitment())
                    .map_err(|_| ClientError::Malformed("the day's tree cannot be built"))?
                    .ok_or(ClientError::NotRegistered)?;
                let params = self.inner.chain.journal_params()?;
                let key = Arc::new(
                    identity
                        .right_key(params, window)
                        .map_err(|_| ClientError::Malformed("no right key for the day"))?,
                );
                let claim = Claim::Right {
                    window,
                    key: key.public_key(),
                };
                let this = self.clone();
                let prover_identity = Arc::clone(identity);
                let group = tree.group;
                let proof = tokio::task::spawn_blocking(move || {
                    this.inner.prover.prove(&prover_identity, &group, claim)
                })
                .await
                .map_err(|_| ClientError::Malformed("the prover stopped"))??;
                DayRight {
                    right: proof.to_right(tree.position).into(),
                    key,
                }
            }
            Slot::Wallet { token, slot: n, .. } => {
                let (key, delegation) = journal
                    .delegations
                    .get(&(*token, *n))
                    .cloned()
                    .ok_or(ClientError::NoWalletSlot)?;
                let owner = wallet_owner(&journal, *token)?;
                let still = journal
                    .history
                    .history()
                    .wallet_slots(owner, start, end)
                    .iter()
                    .any(|s| s.token == *token && s.slot == *n);
                if !still || window > delegation.not_after {
                    return Err(ClientError::NoWalletSlot);
                }
                DayRight {
                    right: delegation.for_window(window).into(),
                    key,
                }
            }
        };
        let key = slot.key();
        journal.rights.retain(|(_, w), _| *w >= window);
        journal.rights.insert((key, window), day.clone());
        Ok(day)
    }

    /// The slots of `wallet`'s Orbits that take wallet rights on `window`,
    /// read from the chain's history.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NoWalletSlot`] if there are none, and any
    /// error reading the chain.
    pub(super) async fn wallet_slots<W: Wallet>(
        &self,
        wallet: &W,
        window: Epoch,
    ) -> Result<Vec<Slot>, ClientError> {
        let mut journal = self.inner.journal.lock().await;
        journal.history.refresh(&self.inner.chain).await?;
        let (start, end) = self.bounds(window)?;
        let slots: Vec<_> = journal
            .history
            .history()
            .wallet_slots(wallet.address(), start, end)
            .into_iter()
            .map(|s| Slot::Wallet {
                token: s.token,
                slot: s.slot,
                expires_at: s.expires_at,
            })
            .collect();
        if slots.is_empty() {
            return Err(ClientError::NoWalletSlot);
        }
        Ok(slots)
    }

    /// Makes sure wallet slot `slot` has a device key delegated to on
    /// `window`: the one kept, or — when none is kept, or its delegation
    /// ends before `window` — one the wallet signs a delegation for now, up
    /// to the end of the Orbit's term. Anonymous slots need nothing.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Wallet`] if the wallet does not sign, and any
    /// error of the store.
    pub(super) async fn wallet_key<W: Wallet>(
        &self,
        wallet: &W,
        slot: &Slot,
        window: Epoch,
    ) -> Result<(), ClientError> {
        let Slot::Wallet {
            token,
            slot: n,
            expires_at,
        } = *slot
        else {
            return Ok(());
        };
        if self
            .inner
            .journal
            .lock()
            .await
            .delegations
            .get(&(token, n))
            .is_some_and(|(_, d)| d.not_after >= window)
        {
            return Ok(());
        }
        let params = self.inner.chain.journal_params()?;
        let chain_id = params.chain_id;
        let records = Records(&self.inner.store);
        let kept = records
            .wallet_key(chain_id, wallet.address(), token, n)
            .await?;
        let kept = match kept {
            Some(k) if k.not_after >= window => k,
            old => {
                // A delegation reaches the window the Orbit's term ends in;
                // no later window is paid for the Orbit anyway.
                let not_after = self
                    .inner
                    .chain
                    .deployment()
                    .clock
                    .epoch_at(expires_at)
                    .unwrap_or(window)
                    .max(window);
                let key = old.map_or_else(RightKey::generate, |k| k.key);
                let data = TypedData::wallet_key(params, token, n, &key.public_key(), not_after);
                let signature = sign_typed_data_checked(wallet, &data).await?.0;
                let fresh = KeptDelegation {
                    key,
                    not_after,
                    signature,
                };
                records
                    .keep_wallet_key(chain_id, wallet.address(), token, n, &fresh)
                    .await?;
                fresh
            }
        };
        let delegation = WalletRight::new(
            window,
            token,
            n,
            kept.key.public_key(),
            kept.not_after,
            kept.signature,
        );
        self.inner
            .journal
            .lock()
            .await
            .delegations
            .insert((token, n), (Arc::new(kept.key), delegation));
        Ok(())
    }

    /// Notes that another device holds `slot` on `window`, so the next
    /// connection takes another.
    pub(super) async fn slot_busy(&self, slot: SlotKey, window: Epoch) {
        self.inner.journal.lock().await.busy.insert(slot, window);
    }

    /// Takes one of `slots` for a new session on `window`: one that carries
    /// none of this client's sessions and is not in `tried`, preferring
    /// those no other device was found on today, at random among equals so
    /// devices starting at once rarely pick the same. The slot stays taken
    /// while the returned [`SlotLease`] lives.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NoFreeSlot`] if every slot carries one of this
    /// client's sessions, and `exhausted` if every free one has been tried.
    pub(super) async fn take_slot(
        &self,
        slots: &[Slot],
        window: Epoch,
        tried: &HashSet<SlotKey>,
        exhausted: fn() -> ClientError,
    ) -> Result<(SlotLease, Slot), ClientError> {
        let journal = self.inner.journal.lock().await;
        let mut held = journal.held.lock().unwrap_or_else(PoisonError::into_inner);
        let mut free: Vec<_> = slots
            .iter()
            .filter(|s| !held.contains(&s.key()))
            .cloned()
            .collect();
        if free.is_empty() {
            return Err(ClientError::NoFreeSlot);
        }
        free.retain(|s| !tried.contains(&s.key()));
        // Fisher–Yates, then a stable sort that keeps the shuffle within groups.
        for i in (1..free.len()).rev() {
            let j = usize::try_from(OsRng.next_u64() % (i as u64 + 1)).unwrap_or(0);
            free.swap(i, j);
        }
        free.sort_by_key(|s| journal.busy.get(&s.key()) == Some(&window));
        let slot = free.into_iter().next().ok_or_else(exhausted)?;
        held.insert(slot.key());
        let lease = SlotLease {
            slot: slot.key(),
            held: Arc::clone(&journal.held),
        };
        Ok((lease, slot))
    }

    /// The window a ping made at `now` belongs to: the window `now` falls
    /// in, `margin` ago.
    pub(super) fn window_at(&self, now: UnixTime, margin: Duration) -> Option<Epoch> {
        let back = i64::try_from(margin.as_secs()).unwrap_or(0);
        self.inner
            .chain
            .deployment()
            .clock
            .epoch_at(UnixTime(now.0.saturating_sub(back)))
    }
}

/// The owner of Orbit `token`, as the history records its activation.
fn wallet_owner(journal: &JournalState, token: u64) -> Result<Address, ClientError> {
    journal
        .history
        .history()
        .events()
        .iter()
        .find_map(|e| match e {
            Event::Activated {
                token: t, owner, ..
            } if *t == token => Some(*owner),
            _ => None,
        })
        .ok_or(ClientError::NoWalletSlot)
}
