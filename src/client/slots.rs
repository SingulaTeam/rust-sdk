//! The slots a session can take, and which of them are taken.
//!
//! Each of a subscription's slots carries one session at a time. This client
//! never opens two sessions on one slot, waits for a slot whose session it is
//! ending, and tries last the slots another device was found on today.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rand_core::{OsRng, RngCore as _};
use tokio::sync::Notify;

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
    /// Slots whose right is made, and the last window it is made for.
    ready: Mutex<HashMap<SlotKey, Epoch>>,
    /// Slots carrying one of this client's sessions, or about to: a slot
    /// holds one session at a time. Shared, so a [`SlotLease`] can give its
    /// slot back when dropped.
    held: Arc<Held>,
}

/// The slots held, each with whether its session is ending.
#[derive(Debug, Default)]
struct Held {
    slots: Mutex<HashMap<SlotKey, Closing>>,
    /// Told whenever a slot is given back.
    freed: Notify,
}

/// Whether the session that holds a slot is ending, so that the slot is about
/// to be free. Shared by the session's connection, its background task and
/// its [`SlotLease`].
#[derive(Debug, Clone, Default)]
pub(super) struct Closing(Arc<AtomicBool>);

impl Closing {
    /// The session is ending.
    pub(super) fn begin(&self) {
        self.0.store(true, Ordering::Release);
    }

    fn begun(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

/// A slot taken for one session. Dropping it gives the slot back — when
/// the session ends, fails to open, or the call opening it is cancelled.
#[derive(Debug)]
pub(super) struct SlotLease {
    slot: SlotKey,
    closing: Closing,
    /// Whether it still holds the slot: given back, another may.
    held_still: bool,
    held: Arc<Held>,
}

impl SlotLease {
    pub(super) fn slot(&self) -> SlotKey {
        self.slot
    }

    pub(super) fn closing(&self) -> &Closing {
        &self.closing
    }

    /// Gives the slot back before the lease is dropped.
    pub(super) fn give_back(&mut self) {
        if std::mem::take(&mut self.held_still) {
            self.held
                .slots
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&self.slot);
            self.held.freed.notify_waiters();
        }
    }
}

impl Drop for SlotLease {
    fn drop(&mut self) {
        self.give_back();
    }
}

#[cfg(test)]
impl Slots {
    /// Forgets which slots are ready, as a new process would have.
    pub(super) fn forget_ready(&self) {
        self.ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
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

    /// Notes that the right of `slot` for `window` is made.
    pub(super) fn slot_ready(&self, slot: SlotKey, window: Epoch) {
        let mut ready = self
            .inner
            .slots
            .ready
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let last = ready.entry(slot).or_insert(window);
        *last = (*last).max(window);
    }

    /// The slots a session started on `window` would take next, in order, so
    /// that `sessions` of them, those under way included, can be made ready.
    pub(super) fn next_slots(&self, slots: &[Slot], window: Epoch, sessions: usize) -> Vec<Slot> {
        let held = self
            .inner
            .slots
            .held
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (taken, free): (Vec<_>, Vec<_>) = slots
            .iter()
            .cloned()
            .partition(|s| held.contains_key(&s.key()));
        let mut free = self.in_order(free, window);
        free.truncate(sessions.saturating_sub(taken.len()));
        free
    }

    /// `free` in the order they are taken for a session on `window`: those no
    /// other device was found on today first, among them those whose right is
    /// made, and at random among equals.
    fn in_order(&self, mut free: Vec<Slot>, window: Epoch) -> Vec<Slot> {
        // Fisher–Yates, then a stable sort that keeps the shuffle within groups.
        for i in (1..free.len()).rev() {
            let j = usize::try_from(OsRng.next_u64() % (i as u64 + 1)).unwrap_or(0);
            free.swap(i, j);
        }
        let state = &self.inner.slots;
        let busy = state.busy.lock().unwrap_or_else(PoisonError::into_inner);
        let ready = state.ready.lock().unwrap_or_else(PoisonError::into_inner);
        free.sort_by_key(|s| {
            (
                busy.get(&s.key()) == Some(&window),
                ready.get(&s.key()).is_none_or(|last| *last < window),
            )
        });
        free
    }

    /// Takes one of `slots` for a new session on `window`: one that carries
    /// none of this client's sessions and is not in `tried`, preferring
    /// those no other device was found on today, then those whose right is
    /// made, at random among equals so devices starting at once rarely pick
    /// the same. When only slots whose
    /// sessions are ending are left, it waits for one. The slot stays taken
    /// while the returned [`SlotLease`] lives.
    ///
    /// Returns `None` if every slot has been tried or carries a session that
    /// goes on.
    pub(super) async fn take_slot(
        &self,
        slots: &[Slot],
        window: Epoch,
        tried: &HashSet<SlotKey>,
    ) -> Option<(SlotLease, Slot)> {
        loop {
            // Made before looking, so a slot freed right after is not missed.
            let freed = self.inner.slots.held.freed.notified();
            match self.free_slot(slots, window, tried) {
                Free::Taken(lease, slot) => return Some((lease, *slot)),
                Free::Soon => freed.await,
                Free::None => return None,
            }
        }
    }

    fn free_slot(&self, slots: &[Slot], window: Epoch, tried: &HashSet<SlotKey>) -> Free {
        let state = &self.inner.slots;
        let mut held = state
            .held
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let (taken, free): (Vec<_>, Vec<_>) = slots
            .iter()
            .filter(|s| !tried.contains(&s.key()))
            .cloned()
            .partition(|s| held.contains_key(&s.key()));
        let Some(slot) = self.in_order(free, window).into_iter().next() else {
            let soon = taken
                .iter()
                .any(|s| held.get(&s.key()).is_some_and(Closing::begun));
            return if soon { Free::Soon } else { Free::None };
        };
        let closing = Closing::default();
        held.insert(slot.key(), closing.clone());
        let lease = SlotLease {
            slot: slot.key(),
            closing,
            held_still: true,
            held: Arc::clone(&state.held),
        };
        Free::Taken(lease, Box::new(slot))
    }
}

/// What looking for a free slot came to.
enum Free {
    /// This one, now taken.
    Taken(SlotLease, Box<Slot>),
    /// None now; a session that holds one is ending.
    Soon,
    /// None.
    None,
}
