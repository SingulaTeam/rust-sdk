//! A session on a right, kept alive by pings in the background.
//!
//! Every [`Timing::ping_every`] the session's seconds so far are signed with
//! the day's right key and sent to the Control Plane that opened it — the
//! first one interval after opening, once the application's tunnel has long
//! been up, since the seconds before it count all the same. That Control
//! Plane answers with an acknowledgement its registered signer made: its
//! promise to publish the ping in time. A ping it does not acknowledge goes
//! to the other Control Planes, which publish it unacknowledged, so the
//! node is still paid when it lands in time.
//!
//! A Control Plane that stops acknowledging ends the connection after two
//! thirds of the network's acknowledgement lag, before the node would close
//! the session for want of receipts; the application reconnects through
//! another.
//!
//! Past midnight the session carries on under the new day's right, which
//! travels with its first ping; its seconds count from zero again.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::time::Instant;

use super::connect::Singula;
use super::connection::{Connection, EVENT_BUFFER, EndReason, Event, Parts, Timing, TrafficMeter};
use super::rights::{DayRight, Slot, SlotLease};
use super::session::Session;
use super::store::Store;
use super::{ClientError, ControlPlaneClient, TunnelSettings};
use crate::chain::{ACK_LAG_DEFAULT, Rpc};
use crate::id::{Epoch, UnixTime};
use crate::journal::{Ack, CloseReason, Ping, SessionStatus, SignedPing};

/// How long after midnight, by this machine's clock, the new day's right
/// takes over. The Control Planes' clocks may lag this one; a ping under a
/// day that has not begun for them is refused. One minute is the journal's
/// tolerance for clocks.
const NEW_DAY_AFTER: Duration = Duration::from_secs(60);

/// A session opened on a right, and what keeping it needs.
pub(super) struct OnRight {
    pub(super) session: Session,
    pub(super) tunnel: TunnelSettings,
    pub(super) admitting: ControlPlaneClient,
    pub(super) slot: Slot,
    /// The slot it is on, held while it lives.
    pub(super) lease: SlotLease,
    pub(super) window: Epoch,
    pub(super) day: DayRight,
}

/// What the background task holds.
struct Pinger<R, S, M> {
    singula: Singula<R, S>,
    session: Session,
    /// The Control Plane that opened the session: the only one that
    /// acknowledges its pings.
    admitting: ControlPlaneClient,
    slot: Slot,
    /// The slot it is on: given back when the task ends.
    lease: SlotLease,
    window: Epoch,
    day: DayRight,
    /// When the day's seconds began: the session's opening, or midnight.
    counting_from: Instant,
    /// When a ping was last acknowledged, or the session opened, by the
    /// time source: a sleeping machine's pause counts.
    acknowledged_at: UnixTime,
    /// Whether the day's right still has to travel with a ping.
    right_to_send: bool,
    meter: M,
    events: mpsc::Sender<Event>,
}

/// Starts keeping `opened` and returns its connection.
pub(super) fn start<R: Rpc + 'static, S: Store + 'static, M: TrafficMeter>(
    singula: Singula<R, S>,
    opened: OnRight,
    meter: M,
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
        counting_from: Instant::now(),
        acknowledged_at,
        right_to_send: false,
        meter,
        events,
    };
    let task = tokio::spawn(pinger.run(stopped, timing));
    Connection::new(parts, tunnel, receiver, stop, task)
}

impl<R: Rpc + 'static, S: Store + 'static, M: TrafficMeter> Pinger<R, S, M> {
    async fn run(mut self, mut stopped: oneshot::Receiver<()>, timing: Timing) {
        let lag = self
            .singula
            .chain()
            .ack_lag()
            .await
            .unwrap_or(ACK_LAG_DEFAULT);
        let patience = lag * 2 / 3;
        // Each round is timed from the end of the last, so a sleeping laptop
        // wakes to one ping, not a burst of them.
        let mut next = Instant::now() + timing.ping_every;
        let mut failed = 0;
        let reason = loop {
            tokio::select! {
                _ = &mut stopped => break EndReason::Closed,
                () = tokio::time::sleep_until(next) => {
                    if let Some(reason) = self.tick(&mut failed, patience).await {
                        break reason;
                    }
                    let wait = if failed == 0 { timing.ping_every } else { timing.ping_retry };
                    next = Instant::now() + wait;
                }
            }
        };
        self.finish(reason).await;
    }

    /// One round: carry the session into a new day if one began, ping, and
    /// learn whether the network has closed it.
    async fn tick(&mut self, failed: &mut u32, patience: Duration) -> Option<EndReason> {
        if let Err(error) = self.roll_over().await {
            // The old right still carries the session until the day ends;
            // the next round tries again.
            self.emit(Event::PingFailed {
                error,
                in_a_row: *failed,
            });
        }
        let total = self.counting_from.elapsed().as_secs();
        match self.ping(total).await {
            Ok(ack) => {
                *failed = 0;
                self.acknowledged_at = self.singula.now();
                self.emit(Event::Acknowledged { total, ack });
            }
            Err(error) => {
                *failed += 1;
                self.emit(Event::PingFailed {
                    error,
                    in_a_row: *failed,
                });
                let waited = self.singula.now().0.saturating_sub(self.acknowledged_at.0);
                if u64::try_from(waited).unwrap_or(0) >= patience.as_secs() {
                    return Some(EndReason::Unacknowledged {
                        control_plane: self.admitting.star(),
                    });
                }
            }
        }
        match self.admitting.session_status(self.session.id()).await {
            Ok(SessionStatus::Closed(reason)) => Some(EndReason::ClosedByNetwork(reason)),
            _ => None,
        }
    }

    /// Takes the new day's right once the day has begun everywhere.
    async fn roll_over(&mut self) -> Result<(), ClientError> {
        let now = self.singula.now();
        let Some(today) = self.singula.window_at(now, NEW_DAY_AFTER) else {
            return Ok(());
        };
        if today <= self.window {
            return Ok(());
        }
        let day = self.singula.day_right(&self.slot, today).await?;
        let start = self
            .singula
            .chain()
            .deployment()
            .clock
            .epoch_start(today)
            .ok_or(ClientError::Mismatch("the day has no start"))?;
        // Counted from midnight less the clock tolerance, so the first ping's
        // seconds never reach back before the day began for the Control
        // Planes.
        let into_day = u64::try_from(now.0 - start.0)
            .unwrap_or(0)
            .saturating_sub(NEW_DAY_AFTER.as_secs());
        self.counting_from = Instant::now()
            .checked_sub(Duration::from_secs(into_day))
            .unwrap_or_else(Instant::now);
        self.window = today;
        self.day = day;
        self.right_to_send = true;
        Ok(())
    }

    /// The ping of `total` seconds, signed by the day's key.
    fn signed(&self, total: u64) -> Result<SignedPing, ClientError> {
        let params = self.singula.chain().journal_params()?;
        let ping = Ping::new(
            self.window,
            self.day.right.id(params),
            self.session.id().clone(),
            self.session.node(),
            self.admitting.star(),
            total,
        );
        Ok(self.day.key.sign_ping(params, ping))
    }

    /// Sends a ping of `total` seconds to the session's Control Plane and
    /// returns its checked acknowledgement. When it gives none, the ping
    /// goes to the other Control Planes to publish.
    async fn ping(&mut self, total: u64) -> Result<Ack, ClientError> {
        let signed = self.signed(total)?;
        let error = match self.send(&self.admitting.clone(), &signed).await {
            Ok(Some(ack)) => return Ok(ack),
            Ok(None) => ClientError::Untrusted("the session's Control Plane passed its ping on"),
            Err(e) => e,
        };
        for cp in self.others().await {
            if matches!(self.send(&cp, &signed).await, Ok(None)) {
                break;
            }
        }
        Err(error)
    }

    /// Sends `signed` to `cp`, with the day's right while it still has to
    /// travel.
    async fn send(
        &mut self,
        cp: &ControlPlaneClient,
        signed: &SignedPing,
    ) -> Result<Option<Ack>, ClientError> {
        let chain = self.singula.chain();
        let params = chain.journal_params()?;
        let right = self.right_to_send.then_some(&self.day.right);
        let answer = cp
            .ping(chain, params, signed, self.meter.traffic(), right)
            .await?;
        self.right_to_send = false;
        Ok(answer)
    }

    /// Every other Control Plane the chain lists, in random order.
    async fn others(&self) -> Vec<ControlPlaneClient> {
        let mut others = self.singula.control_planes().await.unwrap_or_default();
        others.retain(|cp| cp.star() != self.admitting.star());
        others
    }

    async fn finish(mut self, reason: EndReason) {
        if reason == EndReason::Closed {
            // The seconds since the last ping, so the node is paid for them;
            // then the session's end. Both best effort: the session ends on
            // its own once pings stop.
            let total = self.counting_from.elapsed().as_secs();
            let _ = self.ping(total).await;
            let traffic = self.meter.traffic();
            let _ = self.admitting.end_session(self.session, traffic).await;
        }
        if reason == EndReason::ClosedByNetwork(CloseReason::Overlap) {
            self.singula.slot_busy(self.lease.slot(), self.window).await;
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
