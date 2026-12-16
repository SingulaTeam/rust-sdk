//! The slots a session can take, and which of them are taken.
//!
//! Each of a subscription's slots carries one session at a time. A slot
//! with an identity in the subscriber tree is anonymous; one without is its
//! Orbit owner's, and shows a grant the wallet signed. This client never
//! opens two sessions on one slot, and tries last the slots another device
//! was found on today.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rand_core::{OsRng, RngCore as _};

use super::ClientError;
use super::connect::Singula;
use super::store::Store;
use crate::chain::Rpc;
use crate::id::{Address, Epoch, UnixTime};
use crate::zk::Identity;

/// One of the slots a session can take.
#[derive(Debug, Clone)]
pub(super) enum Slot {
    /// A slot with an identity: its rights are proved anonymously.
    Anon {
        /// Its number in the wallet's identities.
        slot: u8,
        /// Its identity.
        identity: Arc<Identity>,
        /// The wallet whose Orbits registered it, where its terms are read
        /// from.
        owner: Address,
    },
    /// A slot without one: its rights are granted by the Orbit's owner.
    Wallet {
        /// The Orbit.
        token: u64,
        /// The slot of the Orbit.
        slot: u32,
        /// When the Orbit's term ends.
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

/// Which slots are taken, kept between calls.
#[derive(Default)]
pub(super) struct Slots {
    /// Slots another device was found on, and the window it was.
    busy: Mutex<HashMap<SlotKey, Epoch>>,
    /// Slots carrying one of this client's sessions, or about to: a slot
    /// holds one session at a time. Shared, so a [`SlotLease`] can give its
    /// slot back when dropped.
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

impl<R: Rpc + 'static, S: Store + 'static> Singula<R, S> {
    /// The window `[start, end)` of `window`.
    pub(super) fn bounds(&self, window: Epoch) -> Result<(UnixTime, UnixTime), ClientError> {
        let clock = self.inner.chain.deployment().clock;
        clock
            .epoch_start(window)
            .zip(clock.epoch_start(Epoch(window.0.saturating_add(1))))
            .ok_or(ClientError::Mismatch("the day is past the end of time"))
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

    /// Notes that another device holds `slot` on `window`, so the next
    /// connection takes another.
    pub(super) fn slot_busy(&self, slot: SlotKey, window: Epoch) {
        self.inner
            .slots
            .busy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(slot, window);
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
    pub(super) fn take_slot(
        &self,
        slots: &[Slot],
        window: Epoch,
        tried: &HashSet<SlotKey>,
        exhausted: fn() -> ClientError,
    ) -> Result<(SlotLease, Slot), ClientError> {
        let state = &self.inner.slots;
        let mut held = state.held.lock().unwrap_or_else(PoisonError::into_inner);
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
        {
            let busy = state.busy.lock().unwrap_or_else(PoisonError::into_inner);
            free.sort_by_key(|s| busy.get(&s.key()) == Some(&window));
        }
        let slot = free.into_iter().next().ok_or_else(exhausted)?;
        held.insert(slot.key());
        let lease = SlotLease {
            slot: slot.key(),
            held: Arc::clone(&state.held),
        };
        Ok((lease, slot))
    }
}
