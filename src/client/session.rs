//! Opening and ending sessions on a right.

use std::sync::Arc;

use super::call::{Conversation, Step, Turn, dialogue, exchange, request_id};
use super::proto::client::client_message::Message as Outbound;
use super::proto::client::control_plane_message::Message as Inbound;
use super::proto::client::{self as wire, SessionEnd};
use super::{ClientError, ControlPlaneClient, Country};
use crate::chain::{Chain, Role, Rpc};
use crate::digest::Ending;
use crate::id::{RequestId, SessionId, StarId, UnixTime};
use crate::journal::{JournalParams, Right, RightKey};
use crate::session::{Credentials, SealedCredentials, SessionKeypair};
use crate::signing::CheckpointKey;

/// How long a signed end may take to be answered.
const END_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// What to ask for when opening a session.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use singula::client::SessionRequest;
/// # use singula::journal::{JournalParams, Right, RightKey};
/// # use singula::{Address, StarId};
/// # fn f(right: Right, key: Arc<RightKey>) -> Result<(), Box<dyn std::error::Error>> {
/// let request = SessionRequest::on_right(right, key, JournalParams::new(421_614, Address([1; 20]), Address([2; 20])))
///     .node(StarId(12))
///     .country("DE".parse()?);
/// # let _ = request;
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone)]
#[must_use]
pub struct SessionRequest {
    right: Box<Right>,
    key: Arc<RightKey>,
    params: JournalParams,
    node: Option<StarId>,
    country: Option<Country>,
    cover: Option<String>,
    exit_leg: bool,
}

impl SessionRequest {
    /// A session on the day's `right` of one of the subscriber's slots,
    /// whose `key` signs the Control Plane's challenge.
    ///
    /// On an anonymous right the Control Plane learns that some paid slot
    /// connected today, and nothing else. A wallet right names its Orbit.
    /// Either way the session is then kept by pings
    /// ([`ControlPlaneClient::ping`]).
    pub fn on_right(right: Right, key: Arc<RightKey>, params: JournalParams) -> Self {
        Self {
            right: Box::new(right),
            key,
            params,
            node: None,
            country: None,
            cover: None,
            exit_leg: false,
        }
    }

    /// Serve this exact node, or refuse; it is never quietly substituted.
    /// Without it the Control Plane chooses.
    pub fn node(mut self, node: StarId) -> Self {
        self.node = Some(node);
        self
    }

    /// Prefer a node in this country when the Control Plane chooses.
    pub fn country(mut self, country: Country) -> Self {
        self.country = Some(country);
        self
    }

    /// Ask the node for this cover preset (`"default"`, `"RU"`, `"CN"`,
    /// `"IR"`, …) instead of its default.
    pub fn cover(mut self, preset: impl Into<String>) -> Self {
        self.cover = Some(preset.into());
        self
    }

    /// Mark this as the exit leg of a chain: the client reaches the node
    /// through another proxy, which the node cannot see for itself and which
    /// changes how it must set the session up.
    pub fn exit_leg(mut self) -> Self {
        self.exit_leg = true;
        self
    }
}

/// How a node reaches the internet, as the node reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Egress {
    /// From its own address.
    Direct,
    /// Through Cloudflare WARP.
    Warp,
    /// Through something its operator configured.
    Custom,
    /// It did not say.
    Unknown,
}

/// Traffic a session has carried since it opened.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Traffic {
    /// Bytes the client sent.
    pub up: u64,
    /// Bytes the client received.
    pub down: u64,
}

/// An open session.
///
/// Holds the session's own key, which signs its end over any stream; it is
/// wiped on drop.
#[derive(Debug)]
pub struct Session {
    id: SessionId,
    node: StarId,
    admitted_by: StarId,
    egress: Egress,
    credentials: Credentials,
    key: CheckpointKey,
}

impl Session {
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

    /// The Control Plane that admitted it: the one its pings name, and
    /// the only one that acknowledges them.
    #[must_use]
    pub fn admitted_by(&self) -> StarId {
        self.admitted_by
    }

    /// How its node reaches the internet.
    #[must_use]
    pub fn egress(&self) -> Egress {
        self.egress
    }

    /// The node's tunnel settings, still encoded; see
    /// [`TunnelSettings`](super::TunnelSettings).
    #[must_use]
    pub fn credentials(&self) -> &Credentials {
        &self.credentials
    }
}

/// Why a session did not open.
#[derive(Debug)]
pub(super) struct NotOpened {
    pub(super) error: ClientError,
    /// Whether the Control Plane admitted it before the client refused the
    /// answer.
    pub(super) admitted: bool,
    /// The node the refused answer names, when it names one.
    pub(super) node: Option<StarId>,
}

impl NotOpened {
    fn refused(error: ClientError) -> Self {
        Self {
            error,
            admitted: false,
            node: None,
        }
    }
}

impl ControlPlaneClient {
    /// Opens a session.
    ///
    /// The node's answer is checked against the signer key `StarRegistry`
    /// records for it, read from `chain`, before anything in it is used: a
    /// Control Plane relaying the answer cannot substitute one of its own.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Mismatch`] if the proof is not for this Control
    /// Plane, [`ClientError::Untrusted`] if the answer names another node
    /// than the one asked for or a Star that is not a node, an
    /// [`OpenError`](crate::OpenError) if the node's signature or encryption
    /// does not check out, and any error of the call or the chain read.
    pub async fn open_session<R: Rpc>(
        &self,
        chain: &Chain<R>,
        request: SessionRequest,
    ) -> Result<Session, ClientError> {
        self.open(chain, request).await.map_err(|n| n.error)
    }

    /// [`open_session`](Self::open_session), saying on failure whether the
    /// Control Plane had admitted the session before it failed.
    pub(super) async fn open<R: Rpc>(
        &self,
        chain: &Chain<R>,
        request: SessionRequest,
    ) -> Result<Session, NotOpened> {
        let keypair = SessionKeypair::generate();
        let key = CheckpointKey::generate();
        let id = request_id();
        let session_request = |ledger: Option<wire::LedgerAccess>| wire::SessionRequest {
            request_id: id.to_string(),
            preferred_country: request.country.map(|c| c.to_string()).unwrap_or_default(),
            session_public_key: keypair.public_key().to_vec(),
            region_hint: request.cover.clone().unwrap_or_default(),
            checkpoint_public_key: key.public_key().to_vec(),
            chained: request.exit_leg,
            node_star_id: request.node.map_or(0, |n| n.0),
            ledger,
        };
        let answer = self
            .ask(&request, &session_request, &keypair, &id)
            .await
            .map_err(NotOpened::refused)?;

        // From here on the Control Plane has admitted the session.
        let (session, node, credentials) =
            match verify(chain, &keypair, request.node, &answer).await {
                Ok(opened) => opened,
                Err(error) => {
                    // Ended at once rather than left to time out on the node.
                    if let Ok(id) = answer.session_uuid.parse::<SessionId>() {
                        let _ = self.end_signed(&id, &key, Traffic::default()).await;
                    }
                    return Err(NotOpened {
                        error,
                        admitted: true,
                        node: answer.node_id.parse().ok().map(StarId),
                    });
                }
            };

        Ok(Session {
            id: session,
            node,
            admitted_by: self.star,
            egress: match wire::EgressMode::try_from(answer.egress_mode) {
                Ok(wire::EgressMode::Direct) => Egress::Direct,
                Ok(wire::EgressMode::Warp) => Egress::Warp,
                Ok(wire::EgressMode::Custom) => Egress::Custom,
                _ => Egress::Unknown,
            },
            credentials,
            key,
        })
    }

    /// Sends the session request and waits for the node's sealed answer:
    /// in two turns on one stream, the challenge and then the request it is
    /// signed into.
    async fn ask(
        &self,
        request: &SessionRequest,
        session_request: &(dyn Fn(Option<wire::LedgerAccess>) -> wire::SessionRequest + Sync),
        keypair: &SessionKeypair,
        id: &RequestId,
    ) -> Result<wire::SessionCredentials, ClientError> {
        let credentials = |m: &Inbound| match m {
            Inbound::SessionCredentials(c) if c.request_id == id.as_str() => Some(c.clone()),
            _ => None,
        };
        let opening = Outbound::LedgerChallenge(wire::LedgerChallengeRequest {
            request_id: id.to_string(),
        });
        dialogue(
            self,
            Conversation {
                auth: None,
                request: Some(id),
                messages: vec![opening],
            },
            |m| {
                if let Some(c) = credentials(&m) {
                    return Turn::Done(Ok(c));
                }
                let Inbound::LedgerChallenge(c) = m else {
                    return Turn::Skip;
                };
                if c.request_id != id.as_str() {
                    return Turn::Skip;
                }
                match self.sign_challenge(&request.right, &request.key, request.params, &c, keypair)
                {
                    Ok(ledger) => Turn::Send(Box::new(Outbound::SessionRequest(session_request(
                        Some(ledger),
                    )))),
                    Err(e) => Turn::Done(Err(e)),
                }
            },
        )
        .await
    }

    /// The `LedgerAccess` for `challenge`: the right, and its key's signature
    /// over the challenge, this Control Plane and the session key.
    fn sign_challenge(
        &self,
        right: &Right,
        key: &RightKey,
        params: JournalParams,
        challenge: &wire::LedgerChallenge,
        keypair: &SessionKeypair,
    ) -> Result<wire::LedgerAccess, ClientError> {
        if challenge.cp_star_id != self.star.0 {
            // The signature names the Control Plane; one answering as
            // another would get a signature good only there.
            return Err(ClientError::Untrusted(
                "the challenge names another Control Plane",
            ));
        }
        let bytes = <[u8; 32]>::try_from(challenge.challenge.as_slice())
            .map_err(|_| ClientError::Malformed("a challenge is 32 bytes"))?;
        let signature = key.sign_open(params, &bytes, self.star, &keypair.public_key());
        Ok(wire::LedgerAccess {
            right: right.encode(),
            challenge: bytes.to_vec(),
            signature: signature.to_vec(),
        })
    }
}

impl ControlPlaneClient {
    /// Ends a session now, signed by the session's own key, rather than
    /// leaving it to time out.
    ///
    /// A session on a right has no wallet to vouch for its end; its key is
    /// what ties a call to it, over any stream.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Mismatch`] if the session was admitted by
    /// another Control Plane, [`ClientError::Refused`] if this one does not
    /// end it, and any error of the call.
    pub async fn end_session(&self, session: Session, traffic: Traffic) -> Result<(), ClientError> {
        if session.admitted_by != self.star {
            return Err(ClientError::Mismatch(
                "this session was admitted by another Control Plane",
            ));
        }
        self.end_signed(&session.id, &session.key, traffic).await
    }

    /// Ends session `id` with an end signed by `key`.
    pub(super) async fn end_signed(
        &self,
        id: &SessionId,
        key: &CheckpointKey,
        traffic: Traffic,
    ) -> Result<(), ClientError> {
        let too_large = || ClientError::Mismatch("more traffic than the wire format can carry");
        let timestamp = UnixTime::now();
        let digest = Ending {
            session: id,
            up: traffic.up,
            down: traffic.down,
            timestamp,
        }
        .digest();
        let end = Outbound::SessionEnd(SessionEnd {
            session_uuid: id.to_string(),
            final_bytes_uploaded: i64::try_from(traffic.up).map_err(|_| too_large())?,
            final_bytes_downloaded: i64::try_from(traffic.down).map_err(|_| too_large())?,
            timestamp: timestamp.0,
            signature: key.sign(&digest).to_bytes().to_vec(),
        });
        // A Control Plane from before signed ends does not answer one; it is
        // not worth the whole call timeout to find out.
        let cp = self.clone().with_timeout(END_TIMEOUT);
        exchange(
            &cp,
            Conversation {
                auth: None,
                request: None,
                messages: vec![end],
            },
            |m| match m {
                Inbound::SessionEndResult(r) if r.session_uuid == id.as_str() => {
                    Step::Done(if r.success {
                        Ok(())
                    } else {
                        Err(ClientError::Refused {
                            code: 0,
                            message: r.error_message,
                        })
                    })
                }
                _ => Step::Skip,
            },
        )
        .await
    }
}

/// Checks a node's answer against the chain and opens it: the session, the
/// node, and the node's credentials.
async fn verify<R: Rpc>(
    chain: &Chain<R>,
    keypair: &SessionKeypair,
    asked_for: Option<StarId>,
    answer: &wire::SessionCredentials,
) -> Result<(SessionId, StarId, Credentials), ClientError> {
    let session: SessionId = answer
        .session_uuid
        .parse()
        .map_err(|_| ClientError::Malformed("session id"))?;
    let node = StarId(
        answer
            .node_id
            .parse()
            .map_err(|_| ClientError::Malformed("node id"))?,
    );
    if asked_for.is_some_and(|asked| asked != node) {
        return Err(ClientError::Untrusted(
            "the answer is from another node than the one asked for",
        ));
    }
    let star = chain.star(node).await?.ok_or(ClientError::Untrusted(
        "the answer names no registered Star",
    ))?;
    if star.role != Role::Node {
        return Err(ClientError::Untrusted(
            "the answer names a Star that is not a node",
        ));
    }
    let credentials = keypair.open(
        &SealedCredentials {
            session: &session,
            session_public_key: &answer.session_public_key,
            signer_signature: &answer.node_signer_signature,
            nonce: &answer.nonce,
            ciphertext: &answer.encrypted_credentials,
        },
        &star.signer,
    )?;
    Ok((session, node, credentials))
}
