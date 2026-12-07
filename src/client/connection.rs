//! A session kept alive by pings in the background.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::session::{Session, Traffic};
use super::{ClientError, TunnelSettings};
use crate::id::{SessionId, StarId};
use crate::journal::{Ack, CloseReason};

/// How many events wait for the application before the oldest are dropped.
pub(super) const EVENT_BUFFER: usize = 32;

/// How often a connection pings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timing {
    /// Between pings, and before the first. Pings are what the node is paid
    /// for: the seconds after the last one are not counted. Control Planes
    /// close a session no ping reached in ten minutes.
    pub ping_every: Duration,
    /// Before trying again after a ping its Control Plane did not
    /// acknowledge: a passing network error should not cost a whole
    /// interval.
    pub ping_retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            ping_every: Duration::from_secs(5 * 60),
            ping_retry: Duration::from_secs(30),
        }
    }
}

/// The traffic a session has carried, as the tunnel engine counts it.
///
/// The SDK carries no traffic, so it cannot count any: the application
/// reads the engine's counters for this session's tunnel.
pub trait TrafficMeter: Send + Sync + 'static {
    /// Bytes sent and received since the tunnel came up. Cumulative: never
    /// smaller than an earlier reading.
    fn traffic(&self) -> Traffic;
}

impl<F: Fn() -> Traffic + Send + Sync + 'static> TrafficMeter for F {
    fn traffic(&self) -> Traffic {
        self()
    }
}

/// Something that happened to a connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// The session's Control Plane acknowledged a ping: its signer, as
    /// registered on chain, took on publishing it in time.
    Acknowledged {
        /// The seconds it counted.
        total: u64,
        /// The acknowledgement, checked.
        ack: Ack,
    },
    /// The session's Control Plane did not acknowledge a ping. The ping
    /// went to the other Control Planes too, which publish it unacknowledged;
    /// the next one tries again.
    PingFailed {
        /// What went wrong at the session's Control Plane.
        error: ClientError,
        /// Failures in a row so far.
        in_a_row: u32,
    },
    /// The session is over. Nothing more happens on this connection; open a
    /// new one to carry on.
    Ended(EndReason),
}

/// Why a connection ended.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// The application closed it.
    Closed,
    /// The network closed it, for this reason. Show it, and reconnect: a
    /// new session, on another of the subscription's slots when the reason
    /// is [`CloseReason::Overlap`].
    ClosedByNetwork(CloseReason),
    /// Its Control Plane stopped acknowledging its pings, and the node would
    /// soon have closed it for want of receipts. Reconnect through another
    /// Control Plane: [`ConnectOptions::avoid`](super::ConnectOptions::avoid)
    /// this one.
    Unacknowledged {
        /// The Control Plane that stopped.
        control_plane: StarId,
    },
}

/// An open session, kept alive in the background.
///
/// Dropping it stops the background task, as [`close`](Self::close) does,
/// without waiting for it.
#[derive(Debug)]
pub struct Connection {
    id: SessionId,
    node: StarId,
    control_plane: StarId,
    tunnel: TunnelSettings,
    events: mpsc::Receiver<Event>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl Connection {
    /// A connection over a background `task` that sends `events` and stops
    /// when `stop` fires.
    pub(super) fn new(
        parts: Parts,
        tunnel: TunnelSettings,
        events: mpsc::Receiver<Event>,
        stop: oneshot::Sender<()>,
        task: JoinHandle<()>,
    ) -> Self {
        Self {
            id: parts.id,
            node: parts.node,
            control_plane: parts.control_plane,
            tunnel,
            events,
            stop: Some(stop),
            task: Some(task),
        }
    }

    /// The session's id.
    #[must_use]
    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// The node serving it.
    #[must_use]
    pub fn node(&self) -> StarId {
        self.node
    }

    /// The Control Plane that admitted it.
    #[must_use]
    pub fn control_plane(&self) -> StarId {
        self.control_plane
    }

    /// The tunnel settings, for the engine.
    #[must_use]
    pub fn tunnel(&self) -> &TunnelSettings {
        &self.tunnel
    }

    /// The next event, or `None` once the connection has ended and every
    /// event has been read.
    pub async fn next_event(&mut self) -> Option<Event> {
        self.events.recv().await
    }

    /// Ends the session at its Control Plane, after a last ping so its
    /// final seconds count.
    pub async fn close(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

/// What a [`Connection`] says about its session, taken before the session
/// moves into its background task.
pub(super) struct Parts {
    id: SessionId,
    node: StarId,
    control_plane: StarId,
}

impl Parts {
    pub(super) fn of(session: &Session) -> Self {
        Self {
            id: session.id().clone(),
            node: session.node(),
            control_plane: session.admitted_by(),
        }
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}
