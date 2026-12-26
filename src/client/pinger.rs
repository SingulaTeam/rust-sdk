//! A session on a right, kept alive by pings in the background.
//!
//! A session pings every [`PING_EVERY`], the first right after opening: the
//! session begins with its first ping, and the network closes it a minute
//! after its last. A ping names the tags of all the session's five-minute
//! blocks in the window so far, and goes to the session's Control Plane
//! alone, which acknowledges each block once it is over: most pings complete
//! none and are answered with no acknowledgement, which is no failure. The
//! right's tag key travels with the first ping of each right.
//!
//! A Control Plane that stops acknowledging ends the connection a minute
//! before the node would close the session for want of receipts, and the
//! application reconnects through another.
//!
//! An application may pause the pings, while the tunnel they travel through
//! is down: nothing is sent then, and a ping under way is dropped. The
//! network's minute runs on meanwhile.
//!
//! However a connection ends, unless the network closed the session itself,
//! the Control Plane is told, so the slot is free for the next session at
//! once rather than a minute later.
//!
//! Past midnight the session carries on under the new window's right, which
//! travels with its first ping. The old window's last ping goes first, just
//! after midnight, so its last block is paid; and the session keeps pinging
//! on the old right for as long as it may while the new one is proved, which
//! takes a slow phone a while.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};

use super::connect::Singula;
use super::connection::{
    Connection, EVENT_BUFFER, EndReason, Event, PING_EVERY, Parts, TELL_WITHIN, Timing,
};
use super::journal::PingRequest;
use super::rights::Day;
use super::session::Session;
use super::slots::{Slot, SlotLease};
use super::store::Store;
use super::{ClientError, ControlPlaneClient, TunnelSettings};
use crate::chain::Rpc;
use crate::id::{Epoch, UnixTime};
use crate::journal::{BLOCK_SECONDS, BLOCKS, CloseReason, Ping, RightKey, SessionStatus};

/// How long the session may go unacknowledged: a five-minute block, and a
/// minute for its acknowledgement. The node closes it a minute later.
const PATIENCE: Duration = Duration::from_secs(6 * 60);

/// How long one ping may take, and how soon the next follows one that failed:
/// a call that hangs must not cost the session the minute of silence it is
/// closed after.
const PING_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_AFTER: Duration = Duration::from_secs(5);

/// How long after its window's end a ping is still taken, in seconds.
const LAST_PING: u64 = 60;

/// How long the application has, once it hears that the client gave up on the
/// session, to say how long its Control Plane is told, or that it is not.
const HEAD_START: Duration = Duration::from_millis(250);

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

/// What a round's ping came to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pinged {
    /// The Control Plane took it.
    Taken,
    /// The Control Plane answered that it does not take it.
    Refused,
    /// It did not get through, or its answer does not check out.
    Failed,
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
    /// The key the Control Plane knows the session by: of the right it opened
    /// on, then of the right of the last ping taken. It signs the end.
    known_by: Arc<RightKey>,
    /// The session's first block in the window, once it has pinged in it.
    first_block: Option<u16>,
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
    /// Whether the application has paused the pings.
    paused: watch::Receiver<bool>,
    events: mpsc::Sender<Event>,
}

/// Starts keeping `opened`, its pings `paused` until the application resumes
/// them, and returns its connection.
pub(super) fn start<R: Rpc + 'static, S: Store + 'static>(
    singula: Singula<R, S>,
    opened: OnRight,
    timing: Timing,
    paused: bool,
) -> Connection {
    let (events, receiver) = mpsc::channel(EVENT_BUFFER);
    let (pause, paused) = watch::channel(paused);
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
    let closing = lease.closing().clone();
    let acknowledged_at = singula.now();
    let timeout = admitting.timeout.min(PING_TIMEOUT);
    let pinger = Pinger {
        singula,
        session,
        admitting: admitting.with_timeout(timeout),
        slot,
        lease,
        window,
        known_by: Arc::clone(&day.key),
        day,
        first_block: None,
        acknowledged_at,
        // The session's opening carried the right; nothing carried the tag
        // key yet.
        right_to_send: false,
        tag_key_to_send: true,
        failed: 0,
        timing,
        paused,
        events,
    };
    let task = tokio::spawn(pinger.run(stopped));
    Connection::new(parts, tunnel, receiver, stop, pause, task, closing)
}

impl<R: Rpc + 'static, S: Store + 'static> Pinger<R, S> {
    /// Keeps the session until it ends or `stopped` says to stop, and for how
    /// long at most to tell the Control Plane.
    async fn run(mut self, mut stopped: oneshot::Receiver<Duration>) {
        // A stop does not wait for a ping under way.
        tokio::select! {
            limit = &mut stopped => {
                let limit = limit.unwrap_or(TELL_WITHIN);
                self.finish(EndReason::Closed, async move { limit }).await;
            }
            reason = self.keep() => {
                // The application may still say to tell no one.
                let limit = async move { stopped.await.unwrap_or(TELL_WITHIN) };
                self.finish(reason, limit).await;
            }
        }
    }

    /// Keeps the session until something other than the application ends it,
    /// sending nothing while the pings are paused.
    async fn keep(&mut self) -> EndReason {
        loop {
            until(self.paused.clone(), false).await;
            tokio::select! {
                // A pause drops the ping under way: sent again later, it
                // could go another way than the application meant.
                biased;
                () = until(self.paused.clone(), true) => self.failed = 0,
                reason = self.rounds() => return reason,
            }
        }
    }

    /// Pings round after round, until something ends the session.
    async fn rounds(&mut self) -> EndReason {
        loop {
            if let Some(reason) = self.tick().await {
                return reason;
            }
            // Timed from the end of the round, so a sleeping laptop wakes to
            // one ping, not a burst of them.
            tokio::time::sleep(self.wait()).await;
        }
    }

    /// How long to wait before the next round.
    fn wait(&self) -> Duration {
        let every = PING_EVERY.min(self.timing.ping_every);
        if self.failed > 0 {
            every.min(RETRY_AFTER)
        } else {
            every
        }
    }

    /// One round: ping, carry the session into a new window if one began,
    /// and learn whether the network has closed it.
    async fn tick(&mut self) -> Option<EndReason> {
        // As of the round's start: a machine that slept through its ping
        // gets another before it gives up.
        let now = self.singula.now();
        // In a new window, this is the old one's last ping.
        let mut pinged = self.ping().await;
        if let Some(today) = self.new_window() {
            match self.roll_over(today).await {
                Ok(()) => pinged = self.ping().await,
                // The next round tries again, while the session lasts.
                Err(error) => {
                    self.ping_failed(error);
                    pinged = Pinged::Refused;
                }
            }
        }
        // A session whose pings are taken is alive, and one whose Control
        // Plane does not answer cannot be asked about.
        if pinged == Pinged::Refused {
            match self.admitting.session_status(self.session.id()).await {
                Ok(SessionStatus::Closed(reason)) => {
                    return Some(EndReason::ClosedByNetwork(reason));
                }
                Ok(SessionStatus::Unknown) => return Some(self.unacknowledged()),
                _ => {}
            }
        }
        let waited = now.0.saturating_sub(self.acknowledged_at.0);
        (u64::try_from(waited).unwrap_or(0) >= PATIENCE.as_secs()).then(|| self.unacknowledged())
    }

    fn unacknowledged(&self) -> EndReason {
        EndReason::Unacknowledged {
            control_plane: self.admitting.star(),
        }
    }

    /// The window now, if it is past the session's.
    fn new_window(&self) -> Option<Epoch> {
        self.singula
            .window_at(self.singula.now(), Duration::ZERO)
            .filter(|today| *today > self.window)
    }

    /// Takes the right of `today`, the window that has begun, pinging on the
    /// old one while it is made.
    async fn roll_over(&mut self, today: Epoch) -> Result<(), ClientError> {
        let (singula, slot) = (self.singula.clone(), self.slot.clone());
        let mut making = std::pin::pin!(async move {
            let settlement = singula.settlement(today).await?;
            singula.day(&settlement, &slot, today).await
        });
        self.day = loop {
            tokio::select! {
                day = &mut making => break day?,
                () = tokio::time::sleep(self.wait()) => {
                    self.ping().await;
                }
            }
        };
        self.window = today;
        self.first_block = None;
        self.right_to_send = true;
        self.tag_key_to_send = true;
        Ok(())
    }

    /// Pings, and tells the application what came of it.
    async fn ping(&mut self) -> Pinged {
        match self.send_ping().await {
            Ok(event) => {
                self.failed = 0;
                if let Some(event) = event {
                    self.acknowledged_at = self.singula.now();
                    self.emit(event);
                }
                Pinged::Taken
            }
            Err(error) => {
                let refused = matches!(error, ClientError::Refused { .. });
                self.ping_failed(error);
                if refused {
                    Pinged::Refused
                } else {
                    Pinged::Failed
                }
            }
        }
    }

    fn ping_failed(&mut self, error: ClientError) {
        self.failed += 1;
        self.emit(Event::PingFailed {
            error,
            in_a_row: self.failed,
        });
    }

    /// Pings the session's Control Plane with the tags of the session's
    /// blocks so far, and returns the event of the blocks it acknowledged,
    /// if the ping completed any. Past the window's end pings go only while
    /// the Control Plane still takes them.
    async fn send_ping(&mut self) -> Result<Option<Event>, ClientError> {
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
        if into > BLOCK_SECONDS * u64::from(BLOCKS) + LAST_PING {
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
            day.right.id(),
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
        self.known_by = Arc::clone(&self.day.key);
        Ok(ack.map(|ack| Event::Acknowledged {
            blocks: ack.acked.len(),
            ack,
        }))
    }

    /// Gives the slot back once the Control Plane knows the session is over.
    /// `limit` comes when the application lets go of the connection.
    async fn finish(&mut self, reason: EndReason, limit: impl Future<Output = Duration>) {
        // Another device is on the slot, or its right may still be held by a
        // Control Plane that fails: the next connection tries the other slots
        // first.
        if matches!(
            reason,
            EndReason::Unacknowledged { .. }
                | EndReason::ClosedByNetwork(CloseReason::RightInUse | CloseReason::NodeNotGrowing)
        ) {
            self.singula.slot_busy(self.lease.slot(), self.window);
        }
        if let EndReason::ClosedByNetwork(_) = reason {
            // The slot is free before the application hears of the end: one
            // that reconnects at once must find it free.
            self.lease.give_back();
            self.emit(Event::Ended(reason));
            return;
        }
        // The application need not wait for the Control Plane to hear of the
        // end; a new session that needs this slot does.
        self.lease.closing().begin();
        let given_up = reason != EndReason::Closed;
        self.emit(Event::Ended(reason));
        let Ok(params) = self.singula.chain().journal_params() else {
            return;
        };
        let telling = async {
            if given_up {
                // The application hears of the end only now, and may have no
                // one told.
                tokio::time::sleep(HEAD_START).await;
            }
            self.admitting
                .end_or_leave(params, &self.known_by, self.session.id())
                .await;
        };
        let out_of_time = async {
            let limit = limit.await;
            // Even a sleep of no time lets the other side run once.
            if !limit.is_zero() {
                tokio::time::sleep(limit).await;
            }
        };
        tokio::select! {
            // A zero limit is up before anything is sent.
            biased;
            () = out_of_time => {}
            () = telling => {}
        }
    }

    /// Sends `event` unless the application has stopped reading: a full
    /// buffer drops the event rather than stalling the session.
    fn emit(&self, event: Event) {
        let _ = self.events.try_send(event);
    }
}

/// Waits until the pings are paused, or not, as `want` says. With the
/// connection gone it waits for good: the task is about to be stopped.
async fn until(mut paused: watch::Receiver<bool>, want: bool) {
    if paused.wait_for(|paused| *paused == want).await.is_err() {
        std::future::pending::<()>().await;
    }
}
