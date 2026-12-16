//! A session kept alive by pings in the background.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::session::Session;
use super::{ClientError, TunnelSettings};
use crate::id::{SessionId, StarId};
use crate::journal::{Ack, CloseReason};

/// How many events wait for the application before the oldest are dropped.
pub(super) const EVENT_BUFFER: usize = 32;

/// How often a connection pings.
///
/// A connection pings every third of the network's block gap, as the
/// network sets it, or every [`ping_every`](Self::ping_every) if that is
/// sooner. Every five-minute block the session pinged over whole is paid,
/// whether traffic flowed or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Timing {
    /// The most between pings.
    pub ping_every: Duration,
}

impl Timing {
    /// Pings at most `ping_every` apart.
    #[must_use]
    pub fn new(ping_every: Duration) -> Self {
        Self { ping_every }
    }
}

impl Default for Timing {
    /// At the network's pace.
    fn default() -> Self {
        Self {
            ping_every: Duration::from_secs(5 * 60),
        }
    }
}

/// Something that happened to a connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// The session's Control Plane acknowledged blocks of the window: its
    /// signer, as registered on chain, vouches that the session was kept
    /// over them whole.
    Acknowledged {
        /// The window's blocks it has acknowledged for the session so far.
        blocks: u32,
        /// The acknowledgement, checked.
        ack: Ack,
    },
    /// The session's Control Plane did not take a ping; the next one tries
    /// again.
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
    /// new session, which tries the subscription's other slots first when
    /// the reason is [`CloseReason::NodeNotGrowing`].
    ClosedByNetwork(CloseReason),
    /// Its Control Plane stopped acknowledging its pings, and the node would
    /// soon have closed it for want of receipts: another device's session
    /// on the same slot does this, as does a Control Plane that fails.
    /// Reconnect: the new session tries the subscription's other slots
    /// first; if it ends the same way, reconnect through another Control
    /// Plane — [`ConnectOptions::avoid`](super::ConnectOptions::avoid) this
    /// one.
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

    /// Stops pinging and waits for the background task to end. The network
    /// closes the session once its pings stop; the blocks pinged over whole
    /// are paid.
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
