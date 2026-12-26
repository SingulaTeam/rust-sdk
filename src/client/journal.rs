//! A session on a right, kept by pings.
//!
//! A ping carries the tags of the session's five-minute blocks so far, and
//! goes only to the session's own Control Plane ([`ping`]). A client that is
//! done with a session says so there ([`end_session`]).
//!
//! [`ping`]: ControlPlaneClient::ping
//! [`end_session`]: ControlPlaneClient::end_session

use std::time::Duration;

use super::call::{Conversation, Step, exchange, request_id};
use super::proto::client::client_message::Message as Outbound;
use super::proto::client::control_plane_message::Message as Inbound;
use super::proto::client::{self as wire, LedgerSessionState};
use super::{ClientError, ControlPlaneClient};
use crate::chain::{Chain, Role, Rpc};
use crate::id::{Address, SessionId, StarId, UnixTime};
use crate::journal::{
    Ack, CloseReason, JournalParams, Right, RightKey, SessionStatus, SignedPing, TagKey,
};

/// How often the end of a session is sent before giving up on its Control
/// Plane, which finds the session gone by itself a minute later.
const END_TRIES: u32 = 3;

/// How long one try may take, and the pause before the next: a tunnel that
/// has just gone takes the connection through it along, and the next try
/// opens another.
const END_TIMEOUT: Duration = Duration::from_secs(5);
const END_PAUSE: Duration = Duration::from_millis(500);

/// A ping, with what travels beside it to the session's Control Plane and
/// never reaches the chain.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PingRequest {
    /// The ping, signed by the right's key.
    pub ping: SignedPing,
    /// When it was made: what its time hash hides on chain. The Control
    /// Plane checks it against its own clock and against the hash.
    pub time: UnixTime,
    /// The session it keeps, which ties the Control Plane's receipts to the
    /// session on its node.
    pub session: SessionId,
    /// The right's tag key: with the first ping of each right at this
    /// Control Plane, which computes the tags itself from it.
    pub tag_key: Option<TagKey>,
    /// A new window's right, with the first ping made under it: the
    /// session carries on across midnight.
    pub right: Option<Right>,
}

impl PingRequest {
    /// `ping`, made at `time`, of `session`.
    #[must_use]
    pub fn new(ping: SignedPing, time: UnixTime, session: SessionId) -> Self {
        Self {
            ping,
            time,
            session,
            tag_key: None,
            right: None,
        }
    }

    /// With the right's tag key.
    #[must_use]
    pub fn with_tag_key(mut self, tag_key: TagKey) -> Self {
        self.tag_key = Some(tag_key);
        self
    }

    /// With the right it is made under.
    #[must_use]
    pub fn with_right(mut self, right: Right) -> Self {
        self.right = Some(right);
        self
    }
}

impl ControlPlaneClient {
    /// Sends `ping` of a session to its Control Plane — the only one that
    /// takes it — and returns the acknowledgement of the blocks it
    /// completed: those that are over and had a ping of the session in them.
    /// `None` when it completed none, which is most pings.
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
        ping: &PingRequest,
    ) -> Result<Option<Ack>, ClientError> {
        let id = request_id();
        let message = Outbound::LedgerPing(wire::LedgerPing {
            request_id: id.to_string(),
            ping: ping.ping.encode(),
            right: ping.right.as_ref().map(Right::encode).unwrap_or_default(),
            session_uuid: ping.session.to_string(),
            time: ping.time.0,
            tag_key: ping
                .tag_key
                .as_ref()
                .map(|k| k.as_bytes().to_vec())
                .unwrap_or_default(),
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
        if !answer.error.is_empty() {
            return Err(ClientError::Refused {
                code: 0,
                message: answer.error,
            });
        }
        let signed = &ping.ping.ping;
        if answer.ping_hash != signed.digest(params) {
            return Err(ClientError::Untrusted("the answer is for another ping"));
        }
        if answer.ack.is_empty() {
            return Ok(None);
        }
        let ack =
            Ack::decode(&answer.ack).ok_or(ClientError::Malformed("an acknowledgement record"))?;
        if !ack.acknowledges(signed) || ack.cp != self.star {
            return Err(ClientError::Untrusted(
                "the acknowledgement is for another ping",
            ));
        }
        check_signer(chain, ack.cp, ack.signer(params)).await?;
        Ok(Some(ack))
    }

    /// Ends session `id` at its Control Plane, signed by `key`, the key of
    /// the right it pings under: its node stops serving it, and its right is
    /// free for another session at every Control Plane. Ending a session that
    /// is over already does nothing.
    ///
    /// Without this a session ends a minute after its last ping, and holds
    /// its right until then.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Refused`] if the Control Plane does not take
    /// the signature, and any error of the call.
    pub async fn end_session(
        &self,
        params: JournalParams,
        key: &RightKey,
        id: &SessionId,
    ) -> Result<(), ClientError> {
        let request = request_id();
        let message = Outbound::LedgerSessionEnd(wire::LedgerSessionEnd {
            request_id: request.to_string(),
            session_uuid: id.to_string(),
            signature: key.sign_end(params, id, self.star).to_vec(),
        });
        let answer = exchange(
            self,
            Conversation {
                auth: None,
                request: Some(&request),
                messages: vec![message],
            },
            |m| match m {
                Inbound::LedgerSessionEndResult(r) if r.request_id == request.as_str() => {
                    Step::Done(Ok(r))
                }
                _ => Step::Skip,
            },
        )
        .await?;
        if answer.error.is_empty() {
            Ok(())
        } else {
            Err(ClientError::Refused {
                code: 0,
                message: answer.error,
            })
        }
    }

    /// [`end_session`](Self::end_session), tried again while the Control
    /// Plane does not answer, for a few seconds. A session it could not end
    /// is closed for its silence.
    pub(super) async fn end_or_leave(&self, params: JournalParams, key: &RightKey, id: &SessionId) {
        let cp = self.clone().with_timeout(self.timeout.min(END_TIMEOUT));
        for left in (0..END_TRIES).rev() {
            match cp.end_session(params, key, id).await {
                Err(ClientError::Transport { .. } | ClientError::Timeout | ClientError::Closed)
                    if left > 0 =>
                {
                    tokio::time::sleep(END_PAUSE).await;
                }
                _ => return,
            }
        }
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
            Ok(LedgerSessionState::Open) => SessionStatus::Open,
            Ok(LedgerSessionState::Closed) => {
                SessionStatus::Closed(CloseReason::from_wire(&answer.reason))
            }
            _ => SessionStatus::Unknown,
        })
    }
}

/// Checks an acknowledgement `signer` made is Control Plane `cp`'s: its
/// signer as `StarRegistry` records it now, a Star that holds the Control
/// Plane role.
///
/// The settlement accepts any signer the Control Plane had during the
/// window. The current one is what a client can read at once; a Control
/// Plane that changed its key mid-session fails here and the client moves
/// on, which costs it nothing it is owed.
async fn check_signer<R: Rpc>(
    chain: &Chain<R>,
    cp: StarId,
    signer: Option<Address>,
) -> Result<(), ClientError> {
    let star = chain.star(cp).await?.ok_or(ClientError::Untrusted(
        "the acknowledging Star is not registered",
    ))?;
    if star.role != Role::ControlPlane {
        return Err(ClientError::Untrusted(
            "the acknowledging Star is not a Control Plane",
        ));
    }
    if signer != Some(star.signer) {
        return Err(ClientError::Untrusted(
            "the acknowledgement is not signed by its Control Plane",
        ));
    }
    Ok(())
}
