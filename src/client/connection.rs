//! A session kept alive by pings in the background.

use std::time::Duration;

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use super::session::Session;
use super::slots::Closing;
use super::{ClientError, TunnelSettings};
use crate::id::{SessionId, StarId};
use crate::journal::{Ack, CloseReason};

/// How many events wait for the application before the oldest are dropped.
pub(super) const EVENT_BUFFER: usize = 32;

/// How often a session pings. The network closes a session a minute after its
/// last ping, so two in a row may be lost at this pace.
pub const PING_EVERY: Duration = Duration::from_secs(20);

/// How long a closed connection tries to tell its Control Plane.
pub(super) const TELL_WITHIN: Duration = Duration::from_secs(15);

/// How often a connection pings.
///
/// A connection pings every [`PING_EVERY`], or every
/// [`ping_every`](Self::ping_every) if that is sooner. Every five-minute
/// block with a ping in it is paid, whether traffic flowed or not.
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
            ping_every: PING_EVERY,
        }
    }
}

/// Something that happened to a connection.
#[derive(Debug)]
#[non_exhaustive]
pub enum Event {
    /// The session's Control Plane acknowledged blocks of the window: its
    /// signer, as registered on chain, vouches that the session was live in
    /// them.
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
    /// the reason is [`CloseReason::RightInUse`] or
    /// [`CloseReason::NodeNotGrowing`].
    ClosedByNetwork(CloseReason),
    /// Its Control Plane stopped acknowledging its pings, or knows of the
    /// session no more, and the node would soon have closed it for want of
    /// receipts. Reconnect through another Control Plane —
    /// [`ConnectOptions::avoid`](super::ConnectOptions::avoid) this one; the
    /// new session tries the subscription's other slots first.
    Unacknowledged {
        /// The Control Plane that stopped.
        control_plane: StarId,
    },
}

/// An open session, kept alive in the background.
///
/// Dropping it ends the session, as [`close`](Self::close) does, without
/// waiting for its Control Plane to hear of it: the background task sees to
/// that while the runtime lives.
#[derive(Debug)]
pub struct Connection {
    id: SessionId,
    node: StarId,
    control_plane: StarId,
    tunnel: TunnelSettings,
    events: mpsc::Receiver<Event>,
    /// Stops the background task, which then tells the Control Plane for at
    /// most as long as sent.
    stop: Option<oneshot::Sender<Duration>>,
    /// Whether the pings are paused.
    pause: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
    /// Tells a new session that waits for a slot this one's is about to be
    /// free.
    closing: Closing,
}

impl Connection {
    /// A connection over a background `task` that sends `events` and stops
    /// when `stop` fires; it pings while `pause` says no.
    pub(super) fn new(
        parts: Parts,
        tunnel: TunnelSettings,
        events: mpsc::Receiver<Event>,
        stop: oneshot::Sender<Duration>,
        pause: watch::Sender<bool>,
        task: JoinHandle<()>,
        closing: Closing,
    ) -> Self {
        Self {
            id: parts.id,
            node: parts.node,
            control_plane: parts.control_plane,
            tunnel,
            events,
            stop: Some(stop),
            pause,
            task: Some(task),
            closing,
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

    /// Stops the pings until [`resume_pings`](Self::resume_pings), and drops
    /// the one under way.
    ///
    /// Pings travel as the application's other traffic does. One that sends
    /// everything through the session's tunnel pauses them whenever that
    /// tunnel is down, before the network takes another way, so that no ping
    /// leaves this device directly. The network closes a session a minute
    /// after its last ping, so a longer pause ends it.
    pub fn pause_pings(&self) {
        self.pause.send_replace(true);
    }

    /// Pings again, at once: after [`pause_pings`](Self::pause_pings), or
    /// for the first time on a connection opened with
    /// [`ConnectOptions::pings_paused`](super::ConnectOptions::pings_paused).
    pub fn resume_pings(&self) {
        self.pause.send_replace(false);
    }

    /// Ends the session: its Control Plane is told, its node stops serving
    /// it, and its slot is free for another session, here or on another
    /// device.
    ///
    /// The session is over for this client as soon as this is called; the
    /// future waits for the Control Plane to hear of it, some seconds at most
    /// if it does not answer. A session whose Control Plane could not be told
    /// is closed for its silence, a minute after its last ping. A
    /// [`connect`](super::Singula::connect) called meanwhile waits for the
    /// slot if it needs it.
    pub fn close(self) -> impl Future<Output = ()> + Send + 'static {
        self.close_within(TELL_WITHIN)
    }

    /// [`close`](Self::close), giving up on telling the Control Plane after
    /// `limit`; with a zero `limit`, without telling it at all.
    ///
    /// A session that ended as [`EndReason::Unacknowledged`] is ended at its
    /// Control Plane by itself, a quarter of a second after the event. Close
    /// it as soon as the event comes for `limit` to hold from the start.
    ///
    /// For a session opened through a tunnel that is about to go, or has
    /// gone: a message after that would reach its Control Plane from this
    /// device's own address. An application that chains nodes so that the
    /// later ones' Control Planes never see that address ends their sessions
    /// while the chain is up, last hop first, and with no message once it is
    /// down.
    pub fn close_within(mut self, limit: Duration) -> impl Future<Output = ()> + Send + 'static {
        self.stop(limit);
        let task = self.task.take();
        async move {
            if let Some(task) = task {
                let _ = task.await;
            }
        }
    }

    fn stop(&mut self, limit: Duration) {
        if let Some(stop) = self.stop.take() {
            self.closing.begin();
            let _ = stop.send(limit);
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
        self.stop(TELL_WITHIN);
    }
}
