//! Whether a session is still open, and why it closed.

use std::fmt;

/// Why the network closed a session on a right.
///
/// A Control Plane closes one its client ended, one whose pings stopped, and
/// one whose right has an earlier session; a node closes one its Control
/// Plane told it to, one it got no new acknowledged receipt for, one
/// whose credentials it saw used from more places than the network allows,
/// or one that kept over the network's sustained rate for too long. Every
/// Control Plane learns the reason, so a client whose tunnel dropped can ask
/// any of them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum CloseReason {
    /// No ping came for a minute.
    NoPings,
    /// The client ended it.
    ClientEnded,
    /// The right has an earlier session, opened by another device: a right
    /// carries one at a time.
    RightInUse,
    /// The day's right ended and no new one came.
    RightEnded,
    /// The node got no new acknowledged receipt for the session for too
    /// long.
    NodeNotGrowing,
    /// The node saw the session's credentials used from more places than
    /// the network allows.
    SharedCredentials,
    /// The session kept over the network's sustained rate for longer than
    /// it allows. A session opened at once on another node meets the same
    /// limit.
    TrafficLimit,
    /// The session reached the end of its lifetime on the node.
    Expired,
    /// The node ended it for another reason, or was told to.
    Terminated,
    /// A reason this version of the SDK does not know, as the Control Plane
    /// named it.
    Other(String),
}

impl CloseReason {
    /// The reason a Control Plane names on the wire.
    #[must_use]
    pub fn from_wire(name: &str) -> Self {
        match name {
            "no_pings" => Self::NoPings,
            "client_ended" => Self::ClientEnded,
            "right_in_use" => Self::RightInUse,
            "right_ended" => Self::RightEnded,
            "node_not_growing" => Self::NodeNotGrowing,
            "shared_credentials" => Self::SharedCredentials,
            "traffic_limit" => Self::TrafficLimit,
            "expired" => Self::Expired,
            "terminated" => Self::Terminated,
            other => Self::Other(other.to_owned()),
        }
    }

    /// The name a Control Plane uses for it on the wire.
    #[must_use]
    pub fn as_wire(&self) -> &str {
        match self {
            Self::NoPings => "no_pings",
            Self::ClientEnded => "client_ended",
            Self::RightInUse => "right_in_use",
            Self::RightEnded => "right_ended",
            Self::NodeNotGrowing => "node_not_growing",
            Self::SharedCredentials => "shared_credentials",
            Self::TrafficLimit => "traffic_limit",
            Self::Expired => "expired",
            Self::Terminated => "terminated",
            Self::Other(name) => name,
        }
    }
}

impl fmt::Display for CloseReason {
    /// A plain description, for logs; applications show their own text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoPings => "no ping came for too long",
            Self::ClientEnded => "the client ended the session",
            Self::RightInUse => "the right has an earlier session on another device",
            Self::RightEnded => "the day's right ended",
            Self::NodeNotGrowing => "the node got no acknowledged receipt for too long",
            Self::SharedCredentials => "the session's credentials were used from too many places",
            Self::TrafficLimit => "the session kept over the network's traffic limit for too long",
            Self::Expired => "the session reached the end of its lifetime",
            Self::Terminated => "the node ended the session",
            Self::Other(name) => name,
        })
    }
}

/// What one Control Plane knows of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionStatus {
    /// Open.
    Open,
    /// Closed, and why.
    Closed(CloseReason),
    /// This Control Plane never held it: ask another.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_reason_round_trips() {
        for name in [
            "no_pings",
            "client_ended",
            "right_in_use",
            "right_ended",
            "node_not_growing",
            "shared_credentials",
            "traffic_limit",
            "expired",
            "terminated",
        ] {
            let reason = CloseReason::from_wire(name);
            assert!(!matches!(reason, CloseReason::Other(_)), "{name} is known");
            assert_eq!(reason.as_wire(), name);
        }
        assert_eq!(
            CloseReason::from_wire("new_reason"),
            CloseReason::Other("new_reason".to_owned())
        );
    }
}
