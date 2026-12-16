//! A session on a right, kept alive by pings in the background.
//!
//! A session pings every third of the network's block gap, the first right
//! after opening: the session begins with its first ping. A ping names the
//! tags of all the session's five-minute blocks in the window so far, and
//! goes to the session's Control Plane alone, which acknowledges each block
//! it saw whole: most pings complete none and are answered with no
//! acknowledgement, which is no failure. The right's tag key travels with
//! the first ping of each right.
//!
//! A Control Plane that stops acknowledging ends the connection a block gap
//! before the node would close the session for want of receipts, and the
//! application reconnects through another.
//!
//! Past midnight the session carries on under the new window's right, which
//! travels with its first ping. The old window's last ping goes first, just
//! after midnight, so its last block is paid.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::connect::Singula;
use super::connection::{Connection, EVENT_BUFFER, EndReason, Event, Parts, Timing};
use super::journal::PingRequest;
use super::rights::Day;
use super::session::Session;
use super::slots::{Slot, SlotLease};
use super::store::Store;
use super::{ClientError, ControlPlaneClient, TunnelSettings};
use crate::chain::{ACK_LAG_DEFAULT, BLOCK_GAP_DEFAULT, Rpc};
use crate::id::{Epoch, UnixTime};
use crate::journal::{BLOCK_SECONDS, BLOCKS, CloseReason, Ping, SessionStatus};

/// A session opened on a right, and what keeping it needs.
pub(super) struct OnRight {
    pub(super) session: Session,
    pub(super) tunnel: TunnelSettings,
    pub(super) admitting: ControlPlaneClient,
    pub(super) slot: Slot,
    /// The slot it is on, held while it lives.
    pub(super) lease: SlotLease,
    pub(super) window: Epoch,
    pub(super) day: Day,
}

/// What the background task holds.
struct Pinger<R, S> {
    singula: Singula<R, S>,
    session: Session,
    /// The Control Plane that opened the session: the only one that
    /// acknowledges its pings.
    admitting: ControlPlaneClient,
    slot: Slot,
    /// The slot it is on: given back when the task ends.
    lease: SlotLease,
    window: Epoch,
    day: Day,
    /// The session's first block in the window, once it has pinged in it.
    first_block: Option<u16>,
    /// Whether the window's last ping, just after midnight, has gone.
    last_sent: bool,
    /// When a ping was last acknowledged, or the session opened, by the
    /// time source: a sleeping machine's pause counts.
    acknowledged_at: UnixTime,
    /// Whether the window's right still has to travel with a ping.
    right_to_send: bool,
    /// Whether the right's tag key still has to.
    tag_key_to_send: bool,
    /// Pings in a row the session's Control Plane did not take.
    failed: u32,
    timing: Timing,
    /// The network's acknowledgement lag and block gap, as last read.
    ack_lag: Duration,
    block_gap: Duration,
    events: mpsc::Sender<Event>,
}

/// Starts keeping `opened` and returns its connection.
pub(super) fn start<R: Rpc + 'static, S: Store + 'static>(
    singula: Singula<R, S>,
    opened: OnRight,
    timing: Timing,
) -> Connection {
    let (events, receiver) = mpsc::channel(EVENT_BUFFER);
    let (stop, stopped) = oneshot::channel();
    let OnRight {
        session,
        tunnel,
        admitting,
        slot,
        lease,
        window,
        day,
    } = opened;
    let parts = Parts::of(&session);
    let acknowledged_at = singula.now();
    let pinger = Pinger {
        singula,
        session,
        admitting,
        slot,
        lease,
        window,
        day,
        first_block: None,
        last_sent: false,
        acknowledged_at,
        // The session's opening carried the right; nothing carried the tag
        // key yet.
        right_to_send: false,
        tag_key_to_send: true,
        failed: 0,
        timing,
        ack_lag: ACK_LAG_DEFAULT,
        block_gap: BLOCK_GAP_DEFAULT,
        events,
    };
    let task = tokio::spawn(pinger.run(stopped));
    Connection::new(parts, tunnel, receiver, stop, task)
}

impl<R: Rpc + 'static, S: Store + 'static> Pinger<R, S> {
    async fn run(mut self, mut stopped: oneshot::Receiver<()>) {
        self.read_params().await;
        // Each round is timed from the end of the last, so a sleeping laptop
        // wakes to one ping, not a burst of them.
        let mut next = Instant::now();
        let reason = loop {
            tokio::select! {
                _ = &mut stopped => break EndReason::Closed,
                () = tokio::time::sleep_until(next) => {
                    if let Some(reason) = self.tick().await {
                        break reason;
                    }
                    next = Instant::now() + self.wait();
                }
            }
        };
        self.finish(reason);
    }

    /// Reads the network's acknowledgement lag and block gap; the defaults
    /// stand in for what cannot be read.
    async fn read_params(&mut self) {
        let chain = self.singula.chain();
        self.ack_lag = chain.ack_lag().await.unwrap_or(ACK_LAG_DEFAULT);
        self.block_gap = chain.block_gap().await.unwrap_or(BLOCK_GAP_DEFAULT);
    }

    /// How long to wait before the next round. Already short after a
    /// failure too: a retry would not come much sooner.
    fn wait(&self) -> Duration {
        (self.block_gap / 3).min(self.timing.ping_every)
    }

    /// How long the session may go unacknowledged before the node would
    /// close it.
    fn patience(&self) -> Duration {
        self.ack_lag.saturating_sub(self.block_gap)
    }

    /// One round: carry the session into a new window if one began, ping,
    /// and learn whether the network has closed it.
    async fn tick(&mut self) -> Option<EndReason> {
        if let Err(error) = self.roll_over().await {
            // The old right still carries the session while it can; the
            // next round tries again.
            self.emit(Event::PingFailed {
                error,
                in_a_row: self.failed + 1,
            });
        }
        let pinged = self.ping().await;
        let ok = self.took(pinged);
        let waited = self.singula.now().0.saturating_sub(self.acknowledged_at.0);
        if u64::try_from(waited).unwrap_or(0) >= self.patience().as_secs() {
            return Some(EndReason::Unacknowledged {
                control_plane: self.admitting.star(),
            });
        }
        // A session that pings fine is alive: asking every few seconds
        // would double the calls.
        if ok {
            return None;
        }
        match self.admitting.session_status(self.session.id()).await {
            Ok(SessionStatus::Closed(reason)) => Some(EndReason::ClosedByNetwork(reason)),
            _ => None,
        }
    }

    /// Takes in what a ping came to; whether it went through.
    fn took(&mut self, pinged: Result<Option<Event>, ClientError>) -> bool {
        match pinged {
            Ok(event) => {
                self.failed = 0;
                if let Some(event) = event {
                    self.acknowledged_at = self.singula.now();
                    self.emit(event);
                }
                true
            }
            Err(error) => {
                self.failed += 1;
                self.emit(Event::PingFailed {
                    error,
                    in_a_row: self.failed,
                });
                false
            }
        }
    }

    /// Takes the new window's right once the window has begun, after the
    /// old window's last ping.
    async fn roll_over(&mut self) -> Result<(), ClientError> {
        let Some(today) = self.singula.window_at(self.singula.now(), Duration::ZERO) else {
            return Ok(());
        };
        if today <= self.window {
            return Ok(());
        }
        if !self.last_sent {
            let pinged = self.ping().await;
            self.took(pinged);
            self.last_sent = true;
        }
        let settlement = self.singula.settlement(today).await?;
        self.day = self.singula.day(&settlement, &self.slot, today).await?;
        self.window = today;
        self.first_block = None;
        self.last_sent = false;
        self.right_to_send = true;
        self.tag_key_to_send = true;
        // The network may have moved its block gap.
        self.read_params().await;
        Ok(())
    }

    /// Pings the session's Control Plane with the tags of the session's
    /// blocks so far, and returns the event of the blocks it acknowledged,
    /// if the ping completed any. Past the window's end only its last ping
    /// goes, while the Control Plane still takes it.
    async fn ping(&mut self) -> Result<Option<Event>, ClientError> {
        let chain = self.singula.chain();
        let params = chain.journal_params()?;
        let now = self.singula.now();
        let start = chain
            .deployment()
            .clock
            .epoch_start(self.window)
            .ok_or(ClientError::Mismatch("the window has no start"))?;
        // Before the window, the machine's clock went back: nothing to ping.
        let Ok(into) = u64::try_from(now.0 - start.0) else {
            return Ok(None);
        };
        let window_seconds = BLOCK_SECONDS * u64::from(BLOCKS);
        if into >= window_seconds
            && (self.last_sent || into > window_seconds + self.block_gap.as_secs())
        {
            return Ok(None);
        }
        let block = u16::try_from(into / BLOCK_SECONDS)
            .unwrap_or(u16::MAX)
            .min(BLOCKS - 1);
        let first = *self.first_block.get_or_insert(block);
        let day = &self.day;
        let tags = day
            .tag_key
            .tags(first..=block)
            .ok_or(ClientError::Mismatch("a block past the window's end"))?;
        let ping = Ping::new(
            self.window,
            day.right.id(params),
            self.session.node(),
            self.admitting.star(),
            tags,
            day.tag_key.time_hash(now),
        );
        let mut request = PingRequest::new(
            day.key.sign_ping(params, ping),
            now,
            self.session.id().clone(),
        );
        if self.tag_key_to_send {
            request = request.with_tag_key(day.tag_key.clone());
        }
        if self.right_to_send {
            request = request.with_right(day.right.clone());
        }
        let ack = self.admitting.ping(chain, params, &request).await?;
        self.tag_key_to_send = false;
        self.right_to_send = false;
        Ok(ack.map(|ack| Event::Acknowledged {
            blocks: ack.acked.len(),
            ack,
        }))
    }

    fn finish(self, reason: EndReason) {
        // Closing just stops the pings: blocks are paid whole, and the
        // network closes the session once its pings stop. A session whose
        // blocks went unacknowledged most likely met another device's
        // session on the slot, which stops its acknowledgements: the next
        // connection tries the other slots first.
        if matches!(
            reason,
            EndReason::Unacknowledged { .. }
                | EndReason::ClosedByNetwork(CloseReason::NodeNotGrowing)
        ) {
            self.singula.slot_busy(self.lease.slot(), self.window);
        }
        // The slot is free before the application hears of the end: one that
        // reconnects at once must find it free.
        drop(self.lease);
        let _ = self.events.try_send(Event::Ended(reason));
    }

    /// Sends `event` unless the application has stopped reading: a full
    /// buffer drops the event rather than stalling the session.
    fn emit(&self, event: Event) {
        let _ = self.events.try_send(event);
    }
}
