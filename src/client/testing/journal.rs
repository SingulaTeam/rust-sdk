//! The shared journal as the test Control Plane keeps it: challenges, rights,
//! pings, and the acknowledgements it signs for its own sessions.

use std::collections::HashMap;

use ed25519_dalek::{Signature, VerifyingKey};
use k256::ecdsa::SigningKey;

use super::{CHAIN_ID, CP};
use crate::chain::Network;
use crate::chain::testing::JOURNAL_SETTLEMENT;
use crate::eth;
use crate::id::{Address, Epoch, SessionId, StarId};
use crate::journal::{
    Ack, JournalParams, KeyScheme, Ping, RightId, RightPublicKey, open_digest, wallet_id,
    wallet_key_digest,
};

/// How the Control Plane answers pings for its own sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::client) enum Acks {
    /// With an acknowledgement its signer made.
    Signed,
    /// With none, and says why.
    Refused,
    /// With one signed by a key that is not its signer.
    Forged,
    /// With one for another ping than the one sent.
    OtherPing,
}

/// What the test federation keeps of the journal.
#[derive(Clone)]
pub(in crate::client) struct MockJournal {
    pub(in crate::client) params: JournalParams,
    /// The Control Plane this one is.
    pub(in crate::client) me: StarId,
    /// The federation's signers.
    signers: HashMap<StarId, SigningKey>,
    /// Orbit owners, whose signatures delegate wallet rights.
    pub(in crate::client) owners: HashMap<u64, Address>,
    /// The right keys it knows, by right id.
    pub(in crate::client) rights: HashMap<[u8; 32], RightPublicKey>,
    /// Every ping it acknowledged or tried to, in order.
    pub(in crate::client) pings: Vec<Ping>,
    /// Pings for another Control Plane's sessions it passed on.
    pub(in crate::client) passed: Vec<Ping>,
    /// Sessions and what a status request answers for them: state 1 open,
    /// 2 closed, with the reason.
    pub(in crate::client) statuses: HashMap<String, (i32, String)>,
    pub(in crate::client) acks: Acks,
    /// Whether it admits new sessions.
    pub(in crate::client) admitting: bool,
    /// The Control Plane its challenges name; this one unless a test lies.
    pub(in crate::client) challenge_names: Option<StarId>,
    /// Sessions opened on a right.
    pub(in crate::client) opened_on_right: usize,
}

impl MockJournal {
    pub(in crate::client) fn new() -> Self {
        Self {
            params: JournalParams::new(
                CHAIN_ID,
                JOURNAL_SETTLEMENT,
                Network::ARBITRUM_SEPOLIA.directory,
            ),
            me: CP,
            signers: [CP.0, 9, 10]
                .into_iter()
                .map(|id| (StarId(id), eth::random_key()))
                .collect(),
            owners: HashMap::new(),
            rights: HashMap::new(),
            pings: Vec::new(),
            passed: Vec::new(),
            statuses: HashMap::new(),
            acks: Acks::Signed,
            admitting: true,
            challenge_names: None,
            opened_on_right: 0,
        }
    }

    /// The same federation, as Control Plane `star` keeps it.
    pub(in crate::client) fn as_member(&self, star: StarId) -> Self {
        let mut other = Self {
            me: star,
            ..Self::new()
        };
        other.signers.clone_from(&self.signers);
        other.owners.clone_from(&self.owners);
        other
    }

    /// Its Control Planes and their signers, as `StarRegistry` lists them.
    pub(in crate::client) fn members(&self) -> Vec<(StarId, Address)> {
        let mut members: Vec<_> = self
            .signers
            .iter()
            .map(|(id, key)| (*id, eth::address_of(key.verifying_key())))
            .collect();
        members.sort_by_key(|(id, _)| id.0);
        members
    }

    /// The Control Plane its challenges name.
    pub(in crate::client) fn challenge_names(&self) -> StarId {
        self.challenge_names.unwrap_or(self.me)
    }

    /// Checks a session open on a right: its challenge, and its key's
    /// signature over the challenge, this Control Plane and the session key.
    pub(in crate::client) fn admit(
        &mut self,
        issued: Option<[u8; 32]>,
        access: &super::wire::LedgerAccess,
        session_key: &[u8],
    ) -> Result<(), &'static str> {
        let issued = issued.ok_or("no challenge on this stream")?;
        if access.challenge != issued {
            return Err("not this stream's challenge");
        }
        let (id, key) = self.decode_right(&access.right)?;
        let digest = open_digest(self.params, &issued, self.me, session_key);
        if !signed(&key, &digest, &access.signature) {
            return Err("the open signature is not by the right's key");
        }
        self.rights.insert(id, key);
        self.opened_on_right += 1;
        Ok(())
    }

    /// Takes a ping and answers as a Control Plane does: acknowledged when
    /// the session is its own, passed on otherwise.
    pub(in crate::client) fn ping(
        &mut self,
        r: &super::wire::LedgerPing,
    ) -> super::wire::LedgerAck {
        let mut answer = super::wire::LedgerAck {
            request_id: r.request_id.clone(),
            ..Default::default()
        };
        if !r.right.is_empty() {
            match self.decode_right(&r.right) {
                Ok((id, key)) => {
                    self.rights.insert(id, key);
                }
                Err(why) => {
                    answer.error = format!("right: {why}");
                    return answer;
                }
            }
        }
        let Some((ping, rs)) = decode_ping(&r.ping) else {
            answer.error = "ping: not a client ping".into();
            return answer;
        };
        let hash = ping.hash(self.params);
        let Some(key) = self.rights.get(&ping.id.0) else {
            answer.error = "no right for this ping".into();
            return answer;
        };
        if !signed(key, &hash, &rs) {
            answer.error = "the ping's signature does not verify".into();
            return answer;
        }
        answer.ping_hash = hash.to_vec();
        if ping.cp != self.me {
            self.passed.push(ping);
            return answer;
        }
        self.pings.push(ping.clone());
        if self.acks == Acks::Refused {
            answer.error = "not acknowledged".into();
            return answer;
        }
        if self.acks == Acks::OtherPing {
            answer.ping_hash = vec![0; 32];
        }
        let mut ack = Ack {
            window: ping.window,
            id: ping.id,
            session: ping.session,
            node: ping.node,
            cp: self.me,
            total: ping.total,
            signature: [0; 65],
        };
        let key = match self.acks {
            Acks::Forged => eth::random_key(),
            _ => self.signers[&self.me].clone(),
        };
        ack.signature = eth::sign(&key, &ack.digest(self.params));
        answer.ack = ack.encode();
        answer
    }

    /// A right's id and key, from its segment record: an anonymous right,
    /// whose proof this mock takes on trust, or a wallet right, whose
    /// delegation it checks against the Orbit's owner.
    fn decode_right(&self, b: &[u8]) -> Result<([u8; 32], RightPublicKey), &'static str> {
        let word = |at: usize| <[u8; 32]>::try_from(&b[at..at + 32]).unwrap_or_default();
        let u64_at = |at: usize| u64::from_be_bytes(b[at..at + 8].try_into().unwrap_or_default());
        let ed25519 = KeyScheme::Ed25519.tag();
        match (b.first(), b.len()) {
            // kind, window, position, nullifier, scheme, key, eight points.
            (Some(6), 338) if b[49] == ed25519 => Ok((word(17), RightPublicKey::Ed25519(word(50)))),
            // kind, window, token, slot, scheme, key, notAfter, signature.
            (Some(7), 127) if b[21] == ed25519 => {
                let window = Epoch(u64_at(1));
                let token = u64_at(9);
                let slot = u32::from_be_bytes(b[17..21].try_into().unwrap_or_default());
                let key = RightPublicKey::Ed25519(word(22));
                let not_after = Epoch(u64_at(54));
                let signature: [u8; 65] = b[62..127].try_into().unwrap_or([0; 65]);
                if window > not_after {
                    return Err("the delegation has ended");
                }
                let digest = wallet_key_digest(self.params, token, slot, &key, not_after);
                let owner = self.owners.get(&token).ok_or("no such Orbit")?;
                if eth::recover(&digest, &signature) != Ok(*owner) {
                    return Err("not delegated by the Orbit's owner");
                }
                Ok((wallet_id(self.params, token, slot, window).0, key))
            }
            _ => Err("not a right"),
        }
    }
}

/// Whether `signature` is the Ed25519 key's over `digest`, the digest being
/// the message.
fn signed(key: &RightPublicKey, digest: &[u8; 32], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_bytes(&key.as_bytes().try_into().unwrap_or_default()),
        Signature::from_slice(signature),
    ) else {
        return false;
    };
    key.verify_strict(digest, &signature).is_ok()
}

/// A client ping and its signature, from its segment record.
fn decode_ping(b: &[u8]) -> Option<(Ping, Vec<u8>)> {
    // kind, window, id, session, node, cp, total, scheme, signature.
    if b.len() != 146 || b[0] != 8 || b[81] != KeyScheme::Ed25519.tag() {
        return None;
    }
    let u64_at = |at: usize| u64::from_be_bytes(b[at..at + 8].try_into().unwrap_or_default());
    let ping = Ping::new(
        Epoch(u64_at(1)),
        RightId(b[9..41].try_into().ok()?),
        SessionId::from_bytes(b[41..57].try_into().ok()?),
        StarId(u64_at(57)),
        StarId(u64_at(65)),
        u64_at(73),
    );
    Some((ping, b[82..146].to_vec()))
}
