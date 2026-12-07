//! A session on a right, kept by pings.

use super::call::{Conversation, Step, exchange, request_id};
use super::proto::client::client_message::Message as Outbound;
use super::proto::client::control_plane_message::Message as Inbound;
use super::proto::client::{self as wire, LedgerSessionState};
use super::session::Traffic;
use super::{ClientError, ControlPlaneClient};
use crate::chain::{Chain, Role, Rpc};
use crate::id::{SessionId, UnixTime};
use crate::journal::{Ack, CloseReason, JournalParams, Right, SessionStatus, SignedPing};

impl ControlPlaneClient {
    /// Sends `ping`, with the traffic the session has carried — which the
    /// Control Plane uses to tell an idle session from a stalled one, and
    /// which reaches nobody else — and returns its acknowledgement.
    ///
    /// Only the Control Plane the ping names, the one its session was opened
    /// at, acknowledges it; any other takes it and passes it on to the
    /// journal unacknowledged, and this returns `None`. On time a ping is
    /// paid without an acknowledgement, so a client whose Control Plane does
    /// not answer still sends its pings to the others.
    ///
    /// `new_right` carries a new day's right into the running session, with
    /// the first ping made under it: the tunnel stays up across midnight.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Refused`] if the Control Plane does not take
    /// the ping; [`ClientError::Untrusted`] if it answers for another ping,
    /// or with an acknowledgement its signer on `chain` did not make; and
    /// any error of the call or the chain read.
    pub async fn ping<R: Rpc>(
        &self,
        chain: &Chain<R>,
        params: JournalParams,
        ping: &SignedPing,
        traffic: Traffic,
        new_right: Option<&Right>,
    ) -> Result<Option<Ack>, ClientError> {
        let id = request_id();
        let message = Outbound::LedgerPing(wire::LedgerPing {
            request_id: id.to_string(),
            ping: ping.encode(),
            bytes_up: traffic.up,
            bytes_down: traffic.down,
            right: new_right.map(Right::encode).unwrap_or_default(),
        });
        let answer = exchange(
            self,
            Conversation {
                auth: None,
                request: Some(&id),
                messages: vec![message],
            },
            |m| match m {
                Inbound::LedgerAck(a) if a.request_id == id.as_str() => Step::Done(Ok(a)),
                _ => Step::Skip,
            },
        )
        .await?;
        // A refusal carries nothing to check: it promises nothing.
        if !answer.error.is_empty() || (answer.ack.is_empty() && ping.ping.cp == self.star) {
            return Err(ClientError::Refused {
                code: 0,
                message: if answer.error.is_empty() {
                    "the ping was not acknowledged".to_owned()
                } else {
                    answer.error
                },
            });
        }
        if answer.ping_hash != ping.ping.hash(params) {
            return Err(ClientError::Untrusted("the answer is for another ping"));
        }
        if answer.ack.is_empty() {
            // Another session's Control Plane: it passes the ping on.
            return Ok(None);
        }
        let ack =
            Ack::decode(&answer.ack).ok_or(ClientError::Malformed("an acknowledgement record"))?;
        if !ack.acknowledges(&ping.ping) || ack.cp != self.star {
            return Err(ClientError::Untrusted(
                "the acknowledgement is for another ping",
            ));
        }
        check_signer(chain, params, &ack).await?;
        Ok(Some(ack))
    }

    /// What this Control Plane knows of session `id`: open, or closed and
    /// why. Asked when a tunnel drops, so the application can say why and
    /// reconnect the right way.
    ///
    /// # Errors
    ///
    /// Returns any error of the call.
    pub async fn session_status(&self, id: &SessionId) -> Result<SessionStatus, ClientError> {
        let request = request_id();
        let message = Outbound::LedgerSessionStatus(wire::LedgerSessionStatusRequest {
            request_id: request.to_string(),
            session_uuid: id.to_string(),
        });
        let answer = exchange(
            self,
            Conversation {
                auth: None,
                request: Some(&request),
                messages: vec![message],
            },
            |m| match m {
                Inbound::LedgerSessionStatus(s) if s.request_id == request.as_str() => {
                    Step::Done(Ok(s))
                }
                _ => Step::Skip,
            },
        )
        .await?;
        Ok(match LedgerSessionState::try_from(answer.state) {
            Ok(LedgerSessionState::Open) => SessionStatus::Open {
                total: answer.total,
                last: (answer.last != 0).then_some(UnixTime(answer.last)),
            },
            Ok(LedgerSessionState::Closed) => {
                SessionStatus::Closed(CloseReason::from_wire(&answer.reason))
            }
            _ => SessionStatus::Unknown,
        })
    }
}

/// Checks `ack` was signed by its Control Plane's signer as `StarRegistry`
/// records it now, and that the Star holds the Control Plane role.
///
/// The settlement accepts any signer the Control Plane had during the
/// window. The current one is what a client can read at once; a Control
/// Plane that changed its key mid-session fails here and the client moves
/// on, which costs it nothing it is owed.
async fn check_signer<R: Rpc>(
    chain: &Chain<R>,
    params: JournalParams,
    ack: &Ack,
) -> Result<(), ClientError> {
    let star = chain.star(ack.cp).await?.ok_or(ClientError::Untrusted(
        "the acknowledging Star is not registered",
    ))?;
    if star.role != Role::ControlPlane {
        return Err(ClientError::Untrusted(
            "the acknowledging Star is not a Control Plane",
        ));
    }
    if ack.signer(params) != Some(star.signer) {
        return Err(ClientError::Untrusted(
            "the acknowledgement is not signed by its Control Plane",
        ));
    }
    Ok(())
}
