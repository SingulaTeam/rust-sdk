//! The slots a session can take, and which of them are taken.
//!
//! Each of a subscription's slots carries one session at a time. This client
//! never opens two sessions on one slot, and tries last the slots another
//! device was found on today.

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

/// One of the slots a session can take: one with an identity in the
/// subscriber tree, which its rights are proved with.
#[derive(Debug, Clone)]
pub(super) struct Slot {
    /// Its number in the wallet's identities.
    pub(super) number: u8,
    /// Its identity.
    pub(super) identity: Arc<Identity>,
    /// The wallet whose Orbits registered it, where its terms are read from.
    pub(super) owner: Address,
}

/// What names a slot, for holding it, remembering it busy and keeping its
/// rights: its wallet and its number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct SlotKey {
    owner: Address,
    number: u8,
}

impl Slot {
    pub(super) fn key(&self) -> SlotKey {
        SlotKey {
            owner: self.owner,
            number: self.number,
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
    /// client's sessions, and [`ClientError::NotRegistered`] if every free
    /// one has been tried.
    pub(super) fn take_slot(
        &self,
        slots: &[Slot],
        window: Epoch,
        tried: &HashSet<SlotKey>,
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
        let slot = free.into_iter().next().ok_or(ClientError::NotRegistered)?;
        held.insert(slot.key());
        let lease = SlotLease {
            slot: slot.key(),
            held: Arc::clone(&state.held),
        };
        Ok((lease, slot))
    }
}
