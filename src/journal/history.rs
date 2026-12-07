//! The chain's history that rights are built on and checked against.
//!
//! A [`History`] lists every change on chain the settlement depends on, in
//! the order the chain made them: Orbits activated and given slots,
//! commitments registered, the service clock paused and resumed, Control
//! Planes' signers set. A position `h` in it is its first `h` events. An
//! anonymous right names the position its tree was built at, and every
//! Control Plane rebuilds that same tree from its own copy of the history.
//!
//! Expiry only moves later as the history goes on — a pause pushes terms
//! out, Orbits cannot be transferred, nothing is removed but what expired —
//! so a leaf alive at position `h` is alive at every later one. A right
//! built on an old position therefore stays good after the chain moves on,
//! and a client that missed the latest events only ever claims less than it
//! could.

use std::collections::{HashMap, HashSet};

use crate::id::{Address, StarId, UnixTime};

/// One change on chain that rights depend on, stamped with its block's
/// time.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Event {
    /// Orbit `token` was activated by `owner` with `slots` slots; its term
    /// ends when service time reaches `service_end`.
    Activated {
        /// The block's time.
        time: UnixTime,
        /// The Orbit.
        token: u64,
        /// Who activated it, and holds it for good: Orbits are soulbound.
        owner: Address,
        /// Its slots at activation.
        slots: u32,
        /// Where its term ends, in service time: its service start plus the
        /// subscription's duration.
        service_end: UnixTime,
    },
    /// Orbit `token` now has `slots` slots.
    Slots {
        /// The block's time.
        time: UnixTime,
        /// The Orbit.
        token: u64,
        /// Its slots from now on.
        slots: u32,
    },
    /// A commitment took leaf `leaf` of the subscriber registry, for the
    /// next slot of Orbit `token` that had none.
    Registered {
        /// The block's time.
        time: UnixTime,
        /// The Orbit.
        token: u64,
        /// The leaf, counted from 0.
        leaf: u64,
        /// The commitment, 32 bytes big-endian.
        commitment: [u8; 32],
    },
    /// The service clock paused until `ends_at`; [`UnixTime`]`(i64::MAX)`
    /// for a pause with no set end.
    Paused {
        /// The block's time.
        time: UnixTime,
        /// When the pause runs out by itself.
        ends_at: UnixTime,
    },
    /// The service clock's pause ended.
    Unpaused {
        /// The block's time.
        time: UnixTime,
    },
    /// Star `star`'s signer is `signer`, and it holds the Control Plane role
    /// or not.
    Signer {
        /// The block's time.
        time: UnixTime,
        /// The Star.
        star: StarId,
        /// Its signer after the change.
        signer: Address,
        /// Whether it holds the Control Plane role after the change.
        control_plane: bool,
    },
}

impl Event {
    /// The time of the block that made it.
    #[must_use]
    pub const fn time(&self) -> UnixTime {
        match self {
            Self::Activated { time, .. }
            | Self::Slots { time, .. }
            | Self::Registered { time, .. }
            | Self::Paused { time, .. }
            | Self::Unpaused { time }
            | Self::Signer { time, .. } => *time,
        }
    }
}

/// Why an event does not fit the history read so far. The history is read
/// from finalized blocks, so this means it was read wrong — from too late a
/// block, or with a log missed — and a right built on it would be one no
/// Control Plane accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum HistoryError {
    /// The event is older than the one before it.
    #[error("an event goes back in time")]
    BackInTime,
    /// The Orbit was activated before.
    #[error("Orbit {0} is activated twice")]
    ActivatedTwice(u64),
    /// The event changes an Orbit never activated.
    #[error("an event for Orbit {0} before its activation")]
    NotActivated(u64),
    /// The leaf is not the next one.
    #[error("leaf {got} registered where leaf {want} was next")]
    LeafOutOfOrder {
        /// The leaf the event names.
        got: u64,
        /// The leaf that was next.
        want: u64,
    },
    /// The commitment is zero or not below the BN254 scalar field's modulus.
    #[error("leaf {0} is not a non-zero field element")]
    BadCommitment(u64),
}

/// The BN254 scalar field's modulus, big-endian.
const FIELD_MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// The chain's history: every [`Event`] since the protocol's registries
/// were deployed, in chain order.
#[derive(Debug, Clone, Default)]
pub struct History {
    events: Vec<Event>,
    activated: HashSet<u64>,
    leaves: u64,
}

/// A window's subscriber tree at one history position: its leaves, those
/// whose Orbit ends before the window does zeroed in place, and from when it
/// is paid.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TreeMembers {
    /// The leaves, 32 bytes big-endian each, in leaf order.
    pub members: Vec<[u8; 32]>,
    /// The window's start or the position's time, whichever is later.
    pub valid_from: UnixTime,
}

/// A slot that takes wallet rights in a window: its Orbit is the wallet's
/// and lasts the window, and the slot has no commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct WalletSlot {
    /// The Orbit.
    pub token: u64,
    /// The slot, from 0.
    pub slot: u32,
    /// When the Orbit's term ends, as the history stands.
    pub expires_at: UnixTime,
}

impl History {
    /// An empty history.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The history of `events`, checked one by one.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] for the first event that does not fit.
    pub fn from_events(events: impl IntoIterator<Item = Event>) -> Result<Self, HistoryError> {
        let mut h = Self::new();
        for e in events {
            h.push(e)?;
        }
        Ok(h)
    }

    /// Appends `event`, the next change on chain.
    ///
    /// # Errors
    ///
    /// Returns [`HistoryError`] if it does not fit the events before it;
    /// the history is left as it was.
    pub fn push(&mut self, event: Event) -> Result<(), HistoryError> {
        if self.events.last().is_some_and(|l| event.time() < l.time()) {
            return Err(HistoryError::BackInTime);
        }
        match &event {
            Event::Activated { token, .. } => {
                if self.activated.contains(token) {
                    return Err(HistoryError::ActivatedTwice(*token));
                }
                self.activated.insert(*token);
            }
            Event::Slots { token, .. } => self.check_activated(*token)?,
            Event::Registered {
                token,
                leaf,
                commitment,
                ..
            } => {
                self.check_activated(*token)?;
                if *leaf != self.leaves {
                    return Err(HistoryError::LeafOutOfOrder {
                        got: *leaf,
                        want: self.leaves,
                    });
                }
                if *commitment == [0; 32] || *commitment >= FIELD_MODULUS {
                    return Err(HistoryError::BadCommitment(*leaf));
                }
                self.leaves += 1;
            }
            Event::Paused { .. } | Event::Unpaused { .. } | Event::Signer { .. } => {}
        }
        self.events.push(event);
        Ok(())
    }

    fn check_activated(&self, token: u64) -> Result<(), HistoryError> {
        if self.activated.contains(&token) {
            Ok(())
        } else {
            Err(HistoryError::NotActivated(token))
        }
    }

    /// The events, in chain order.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// How many events there are: the latest position.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.events.len() as u64
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// The tree of the window `[start, end)` at position `h`: every
    /// commitment of the first `h` events, in leaf order, with those whose
    /// Orbit ends before `end` — as the history stood at `h` — zeroed in
    /// place. `None` where there is no such tree: `h` is 0 or past the
    /// history, its event is not before `end`, or no leaf is registered yet.
    #[must_use]
    pub fn tree(&self, start: UnixTime, end: UnixTime, h: u64) -> Option<TreeMembers> {
        let n = usize::try_from(h)
            .ok()
            .filter(|n| (1..=self.events.len()).contains(n))?;
        let at = self.events[n - 1].time();
        if at >= end {
            return None;
        }
        let view = View::replay(&self.events[..n], at);
        if view.leaves.is_empty() {
            return None;
        }
        let members = view
            .leaves
            .iter()
            .map(|l| {
                if view.expires_at(l.token) >= end {
                    l.commitment
                } else {
                    [0; 32]
                }
            })
            .collect();
        Some(TreeMembers {
            members,
            valid_from: start.max(at),
        })
    }

    /// The position a right of the window `[start, end)` for the commitment
    /// `member` is best built at: the last position before `start` if
    /// `member` is alive in its tree, so the right is paid for the whole
    /// window; otherwise the first position after it where it is, which is
    /// paid from that position's time. `None` if no tree of the window has
    /// it — not registered before `end`, or its Orbit ends inside the
    /// window.
    #[must_use]
    pub fn position_for(&self, start: UnixTime, end: UnixTime, member: &[u8; 32]) -> Option<u64> {
        let before = self.events.partition_point(|e| e.time() < start);
        let mut view = View::replay(&self.events[..before], start);
        // A tree needs at least one event; position 0 has none.
        if before > 0 {
            view.at = self.events[before - 1].time().0;
            if view.has_alive(member, end) {
                return Some(before as u64);
            }
        }
        for (i, e) in self.events.iter().enumerate().skip(before) {
            if e.time() >= end {
                break;
            }
            view.apply(e);
            view.at = e.time().0;
            if view.has_alive(member, end) {
                return Some(i as u64 + 1);
            }
        }
        None
    }

    /// The slots of `owner`'s Orbits that take wallet rights in the window
    /// `[start, end)`, as the history stands when the window ends: the
    /// Orbit lasts the window, and the slot existed and had no commitment
    /// at some point of it.
    #[must_use]
    pub fn wallet_slots(&self, owner: Address, start: UnixTime, end: UnixTime) -> Vec<WalletSlot> {
        let n = self.events.partition_point(|e| e.time() < end);
        let view = View::replay(&self.events[..n], end);
        let mut out = Vec::new();
        let mut tokens: Vec<_> = view
            .orbits
            .iter()
            .filter(|(_, o)| o.owner == owner)
            .map(|(t, _)| *t)
            .collect();
        tokens.sort_unstable();
        for token in tokens {
            let expires_at = view.expires_at(token);
            if expires_at < end {
                continue;
            }
            let o = &view.orbits[&token];
            for (slot, (&from, &registered)) in o.slot_from.iter().zip(&o.registered).enumerate() {
                let from = start.max(o.activated).max(from);
                // A slot with a commitment is anonymous from then on.
                let until = registered.map_or(end, |r| end.min(r));
                if from < until {
                    out.push(WalletSlot {
                        token,
                        slot: u32::try_from(slot).unwrap_or(u32::MAX),
                        expires_at,
                    });
                }
            }
        }
        out
    }
}

/// One `ServiceClock` pause, as the contract keeps it.
#[derive(Debug, Clone, Copy)]
struct Pause {
    start: i64,
    ends_at: i64,
    /// `None` while it runs.
    end: Option<i64>,
    /// Seconds earlier pauses took out.
    before: i64,
}

#[derive(Debug, Clone)]
struct Orbit {
    owner: Address,
    activated: UnixTime,
    service_end: i64,
    /// When each slot came to exist.
    slot_from: Vec<UnixTime>,
    /// When each slot's commitment was registered, if it was.
    registered: Vec<Option<UnixTime>>,
}

impl Orbit {
    fn grow(&mut self, slots: u32, at: UnixTime) {
        while self.slot_from.len() < slots as usize {
            self.slot_from.push(at);
            self.registered.push(None);
        }
    }
}

#[derive(Debug, Clone)]
struct Leaf {
    token: u64,
    commitment: [u8; 32],
}

/// The chain as known at one point of its history: every event of a
/// prefix, and the moment it stands at.
#[derive(Debug, Clone, Default)]
struct View {
    at: i64,
    orbits: HashMap<u64, Orbit>,
    pauses: Vec<Pause>,
    leaves: Vec<Leaf>,
}

impl View {
    fn replay(events: &[Event], at: UnixTime) -> Self {
        let mut v = Self {
            at: at.0,
            ..Self::default()
        };
        for e in events {
            v.apply(e);
        }
        v
    }

    fn apply(&mut self, e: &Event) {
        match e {
            Event::Activated {
                time,
                token,
                owner,
                slots,
                service_end,
            } => {
                let mut o = Orbit {
                    owner: *owner,
                    activated: *time,
                    service_end: service_end.0,
                    slot_from: Vec::new(),
                    registered: Vec::new(),
                };
                o.grow(*slots, *time);
                self.orbits.insert(*token, o);
            }
            Event::Slots { time, token, slots } => {
                if let Some(o) = self.orbits.get_mut(token) {
                    o.grow(*slots, *time);
                }
            }
            Event::Registered {
                time,
                token,
                commitment,
                ..
            } => {
                if let Some(o) = self.orbits.get_mut(token) {
                    if let Some(free) = o.registered.iter_mut().find(|r| r.is_none()) {
                        *free = Some(*time);
                    }
                }
                self.leaves.push(Leaf {
                    token: *token,
                    commitment: *commitment,
                });
            }
            Event::Paused { time, ends_at } => {
                self.close_pause(time.0);
                let before = self
                    .pauses
                    .last()
                    .map_or(0, |p| p.before + p.end.unwrap_or(p.start) - p.start);
                self.pauses.push(Pause {
                    start: time.0,
                    ends_at: ends_at.0,
                    end: None,
                    before,
                });
            }
            Event::Unpaused { time } => self.close_pause(time.0),
            Event::Signer { .. } => {}
        }
    }

    /// Ends a running pause at `t`, or earlier if it ran out by itself.
    fn close_pause(&mut self, t: i64) {
        if let Some(p) = self.pauses.last_mut().filter(|p| p.end.is_none()) {
            p.end = Some(t.min(p.ends_at));
        }
    }

    /// `ServiceClock.calendarAt` as of `self.at`: when service time reaches
    /// `s`, a running pause taken to end now.
    fn calendar_at(&self, s: i64) -> i64 {
        for p in self.pauses.iter().rev() {
            if s <= p.start - p.before {
                continue;
            }
            let end = p.end.unwrap_or_else(|| self.at.min(p.ends_at));
            return s.saturating_add(p.before).saturating_add(end - p.start);
        }
        s
    }

    fn expires_at(&self, token: u64) -> UnixTime {
        UnixTime(
            self.orbits
                .get(&token)
                .map_or(i64::MIN, |o| self.calendar_at(o.service_end)),
        )
    }

    /// Whether a leaf holding `member` is alive until `end`.
    fn has_alive(&self, member: &[u8; 32], end: UnixTime) -> bool {
        self.leaves
            .iter()
            .any(|l| l.commitment == *member && self.expires_at(l.token) >= end)
    }
}

#[cfg(feature = "zk")]
pub use tree::WindowTree;

#[cfg(feature = "zk")]
mod tree {
    use super::History;
    use crate::id::UnixTime;
    use crate::zk::{FieldElement, Group, GroupError};

    /// The tree a right is proved against, as every Control Plane rebuilds
    /// it from the history.
    #[derive(Debug, Clone)]
    #[non_exhaustive]
    pub struct WindowTree {
        /// The history position it was built at: what the right names.
        pub position: u64,
        /// The tree, ready to prove membership of.
        pub group: Group,
        /// When every member of it had paid.
        pub valid_from: UnixTime,
    }

    impl History {
        /// The tree of the window `[start, end)` a right for `member` is
        /// best proved against: at [`position_for`](Self::position_for).
        /// `None` if no tree of the window has it.
        ///
        /// # Errors
        ///
        /// Returns [`GroupError`] if the tree cannot be built: more leaves
        /// than the circuit holds.
        pub fn window_tree(
            &self,
            start: UnixTime,
            end: UnixTime,
            member: FieldElement,
        ) -> Result<Option<WindowTree>, GroupError> {
            let Some(position) = self.position_for(start, end, &member.to_be_bytes()) else {
                return Ok(None);
            };
            let Some(tree) = self.tree(start, end, position) else {
                return Ok(None);
            };
            // Every commitment was checked to be a field element when its
            // event was pushed, and zero is one, so this always reads.
            let Ok(members) = tree
                .members
                .iter()
                .map(FieldElement::from_be_bytes)
                .collect::<Result<Vec<_>, _>>()
            else {
                return Ok(None);
            };
            Ok(Some(WindowTree {
                position,
                group: Group::new(&members)?,
                valid_from: tree.valid_from,
            }))
        }
    }
}
