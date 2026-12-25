//! The ledger as the test Control Plane keeps it: rights on P-256 keys,
//! tag keys, one session per right, pings on five-minute blocks, and the
//! acknowledgements it signs for its own sessions' blocks once they are over
//! — by the rules the network's Control Planes apply. It closes no session
//! for its silence: a test says so where it matters.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use k256::ecdsa::SigningKey;

use super::{CHAIN_ID, CP};
use crate::chain::testing::JOURNAL_SETTLEMENT;
use crate::eth;
use crate::id::{Address, Epoch, SessionId, StarId, UnixTime};
use crate::journal::{
    Ack, BLOCK_SECONDS, BLOCKS, JournalParams, Ping, PublicKey, RightId, SignedPing, TagKey, Tags,
    end_digest, open_digest,
};

/// How far a ping's time may be from the Control Plane's clock.
const SLACK: i64 = 30;
/// How long after its window a ping may come, to complete its last block.
const GAP: i64 = 60;

/// A right it holds.
#[derive(Clone)]
struct Held {
    key: PublicKey,
    tag_commit: [u8; 32],
}

/// What a right used on a node.
#[derive(Default)]
struct Run {
    /// The blocks a ping came in.
    pinged: BTreeSet<u16>,
    tags: Tags,
    acked: Tags,
}

/// How the Control Plane answers pings that complete blocks.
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

/// Why a session does not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::client) enum NotAdmitted {
    /// The request does not hold.
    Bad(&'static str),
    /// The right has a live session.
    InUse,
    /// Its sessions open too often.
    TooOften,
}

impl From<&'static str> for NotAdmitted {
    fn from(why: &'static str) -> Self {
        Self::Bad(why)
    }
}

/// A ping it took, as tests look at it.
#[derive(Debug, Clone)]
pub(in crate::client) struct Taken {
    pub(in crate::client) ping: Ping,
    pub(in crate::client) time: UnixTime,
    pub(in crate::client) session_uuid: String,
    pub(in crate::client) with_tag_key: bool,
    pub(in crate::client) with_right: bool,
}

/// What the test Control Plane keeps of the ledger.
pub(in crate::client) struct MockLedger {
    pub(in crate::client) params: JournalParams,
    /// The Control Plane this one is.
    pub(in crate::client) me: StarId,
    /// The federation's signers.
    signers: HashMap<StarId, SigningKey>,
    /// When each window starts.
    window_start: fn(Epoch) -> i64,
    rights: HashMap<[u8; 32], Held>,
    tag_keys: HashMap<[u8; 32], TagKey>,
    runs: HashMap<([u8; 32], StarId), Run>,
    /// The rights in use, at any Control Plane of the federation.
    live: Arc<Mutex<HashSet<[u8; 32]>>>,
    /// The rights each session here opened on or pinged under.
    sessions: HashMap<String, Vec<[u8; 32]>>,
    seen: HashSet<[u8; 32]>,
    /// Every ping it took, in order.
    pub(in crate::client) pings: Vec<Taken>,
    /// Sessions opened on a right.
    pub(in crate::client) opened: usize,
    /// Sessions and what a status request answers for them: state 1 open,
    /// 2 closed, with the reason.
    pub(in crate::client) statuses: HashMap<String, (i32, String)>,
    pub(in crate::client) acks: Acks,
    /// Whether it admits new sessions.
    pub(in crate::client) admitting: bool,
    /// Whether it leaves the end of a session unanswered.
    pub(in crate::client) deaf: bool,
    /// Whether a right may open one more session.
    pub(in crate::client) openings_allowed: bool,
    /// The Control Plane its challenges name; this one unless a test lies.
    pub(in crate::client) challenge_names: Option<StarId>,
}

impl MockLedger {
    pub(in crate::client) fn new(window_start: fn(Epoch) -> i64) -> Self {
        Self {
            params: JournalParams::new(CHAIN_ID, JOURNAL_SETTLEMENT),
            me: CP,
            signers: [CP.0, 9, 10]
                .into_iter()
                .map(|id| (StarId(id), eth::random_key()))
                .collect(),
            window_start,
            rights: HashMap::new(),
            tag_keys: HashMap::new(),
            runs: HashMap::new(),
            live: Arc::default(),
            sessions: HashMap::new(),
            seen: HashSet::new(),
            pings: Vec::new(),
            opened: 0,
            statuses: HashMap::new(),
            acks: Acks::Signed,
            admitting: true,
            deaf: false,
            openings_allowed: true,
            challenge_names: None,
        }
    }

    /// The same federation, as Control Plane `star` keeps it.
    pub(in crate::client) fn as_member(&self, star: StarId) -> Self {
        let mut other = Self {
            me: star,
            ..Self::new(self.window_start)
        };
        other.signers.clone_from(&self.signers);
        other.live = Arc::clone(&self.live);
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

    /// Checks a session open on a right — its key's signature over the
    /// challenge, this Control Plane and the session key — and holds the
    /// right for it. Returns the right's id.
    pub(in crate::client) fn admit(
        &mut self,
        issued: Option<[u8; 32]>,
        access: &super::wire::LedgerAccess,
        session_key: &[u8],
    ) -> Result<[u8; 32], NotAdmitted> {
        let issued = issued.ok_or("no challenge on this stream")?;
        if access.challenge != issued {
            return Err("not this stream's challenge".into());
        }
        let (id, held) = Self::decode_right(&access.right)?;
        let digest = open_digest(self.params, &issued, self.me, session_key);
        let signature: [u8; 64] = access
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "the open signature is not 64 bytes")?;
        if !held.key.verify(&digest, &signature) {
            return Err("the open signature is not by the right's key".into());
        }
        if self.live().contains(&id) {
            return Err(NotAdmitted::InUse);
        }
        if !self.openings_allowed {
            return Err(NotAdmitted::TooOften);
        }
        self.live().insert(id);
        self.rights.insert(id, held);
        self.opened += 1;
        Ok(id)
    }

    fn live(&self) -> std::sync::MutexGuard<'_, HashSet<[u8; 32]>> {
        self.live.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Frees every right, as a minute of silence does.
    pub(in crate::client) fn free_all(&mut self) {
        self.live().clear();
    }

    /// Has another device's session on every right `session` uses, opened
    /// before it: closes `session` for it.
    pub(in crate::client) fn give_way(&mut self, session: &SessionId) {
        self.statuses
            .insert(session.to_string(), (2, "right_in_use".into()));
    }

    /// Notes the session its node opened on right `id`.
    pub(in crate::client) fn track(&mut self, session: &SessionId, id: [u8; 32]) {
        self.sessions.insert(session.to_string(), vec![id]);
        self.statuses
            .insert(session.to_string(), (1, String::new()));
    }

    /// Ends a session its client is done with, and frees its rights; says
    /// what is wrong with the request, if anything.
    pub(in crate::client) fn end(&mut self, session: &str, signature: &[u8]) -> &'static str {
        if self.statuses.get(session).is_none_or(|s| s.0 != 1) {
            return "";
        }
        let (Ok(id), Ok(signature)) = (
            session.parse::<SessionId>(),
            <[u8; 64]>::try_from(signature),
        ) else {
            return "not a session, or not a signature";
        };
        let digest = end_digest(self.params, &id, self.me);
        let rights = self.sessions.get(session).cloned().unwrap_or_default();
        let signed = |right: &[u8; 32]| {
            self.rights
                .get(right)
                .is_some_and(|held| held.key.verify(&digest, &signature))
        };
        if !rights.iter().any(signed) {
            return "the end signature is not by the session's right's key";
        }
        for right in &rights {
            self.live().remove(right);
        }
        self.statuses
            .insert(session.to_owned(), (2, "client_ended".into()));
        ""
    }

    /// Takes a ping of a session, at `now` by its clock, and answers as a
    /// Control Plane does.
    pub(in crate::client) fn ping(
        &mut self,
        r: &super::wire::LedgerPing,
        now: UnixTime,
    ) -> super::wire::LedgerAck {
        let mut answer = super::wire::LedgerAck {
            request_id: r.request_id.clone(),
            ..Default::default()
        };
        match self.take(r, now.0, &mut answer) {
            Ok(Some(_)) if self.acks == Acks::Refused => answer.error = "not acknowledged".into(),
            Ok(ack) => answer.ack = ack.map(|a| a.encode()).unwrap_or_default(),
            Err(why) => answer.error = why.into(),
        }
        if self.acks == Acks::OtherPing {
            answer.ping_hash = vec![0; 32];
        }
        answer
    }

    fn take(
        &mut self,
        r: &super::wire::LedgerPing,
        now: i64,
        answer: &mut super::wire::LedgerAck,
    ) -> Result<Option<Ack>, &'static str> {
        if self.statuses.get(&r.session_uuid).is_none_or(|s| s.0 != 1) {
            return Err("no such session is open here");
        }
        let signed = decode_ping(&r.ping).ok_or("ping: not a ping record")?;
        if !r.right.is_empty() {
            let (id, held) = Self::decode_right(&r.right)?;
            if id != signed.ping.id.0 || held.key != signed.key {
                return Err("right: not the ping's right");
            }
            self.rights.insert(id, held);
        }
        let g = signed.ping.clone();
        answer.ping_hash = g.digest(self.params).to_vec();
        if g.cp != self.me {
            return Err("not this Control Plane's session");
        }
        let held = self.rights.get(&g.id.0).ok_or("unknown right")?;
        if held.key != signed.key || !signed.is_signed(self.params) {
            return Err("bad signature");
        }
        if r.tag_key.len() == 32 {
            let kr = TagKey::from_bytes(r.tag_key.as_slice().try_into().unwrap_or_default());
            if kr.commit() != held.tag_commit {
                return Err("bad tag key");
            }
            self.tag_keys.insert(g.id.0, kr);
        }
        let kr = self.tag_keys.get(&g.id.0).ok_or("no tag key")?.clone();
        let start = (self.window_start)(g.window);
        if r.time < start || (r.time - now).abs() > SLACK {
            return Err("clock");
        }
        if r.time > (self.window_start)(Epoch(g.window.0 + 1)) + GAP {
            return Err("closed");
        }
        if kr.time_hash(UnixTime(r.time)) != g.time_hash {
            return Err("time hash");
        }
        let block = u16::try_from((r.time - start) / block_seconds()).unwrap_or(u16::MAX);
        if block < BLOCKS && !kr.tag(block).is_some_and(|t| g.tags.contains(t)) {
            return Err("not current");
        }
        if !self.seen.insert(g.digest(self.params)) {
            return Err("repeat");
        }
        self.pings.push(Taken {
            ping: g.clone(),
            time: UnixTime(r.time),
            session_uuid: r.session_uuid.clone(),
            with_tag_key: !r.tag_key.is_empty(),
            with_right: !r.right.is_empty(),
        });
        if let Some(rights) = self.sessions.get_mut(&r.session_uuid) {
            if !rights.contains(&g.id.0) {
                rights.push(g.id.0);
            }
        }
        self.live().insert(g.id.0);
        let run = self.runs.entry((g.id.0, g.node)).or_default();
        if !run.tags.is_subset(&g.tags) {
            return Err("tags shrank");
        }
        run.tags = g.tags;
        if block < BLOCKS {
            run.pinged.insert(block);
        }
        let mut acked = run.acked;
        // The blocks that are over and had a ping in them.
        let over = run
            .pinged
            .iter()
            .filter(|&&b| start + i64::from(b + 1) * block_seconds() <= now);
        for t in over
            .filter_map(|&b| kr.tag(b))
            .filter(|&t| g.tags.contains(t))
        {
            acked = union(acked, t);
        }
        if acked == run.acked {
            return Ok(None);
        }
        run.acked = acked;
        let mut ack = Ack {
            window: g.window,
            id: g.id,
            node: g.node,
            cp: self.me,
            acked,
            time_hash: g.time_hash,
            signature: [0; 65],
        };
        let key = match self.acks {
            Acks::Forged => eth::random_key(),
            _ => self.signers[&self.me].clone(),
        };
        ack.signature = eth::sign(&key, &ack.digest(self.params));
        Ok(Some(ack))
    }

    /// A right's id and what it holds of it. This mock takes the proof on
    /// trust.
    fn decode_right(b: &[u8]) -> Result<([u8; 32], Held), &'static str> {
        // kind, window, nullifier, root, x, y, tagCommit, eight points.
        if b.first() != Some(&9) || b.len() != 425 {
            return Err("not a right");
        }
        let word = |at: usize| <[u8; 32]>::try_from(&b[at..at + 32]).unwrap_or_default();
        let held = Held {
            key: PublicKey::from_coordinates(word(73), word(105)).ok_or("key")?,
            tag_commit: word(137),
        };
        Ok((word(9), held))
    }
}

fn block_seconds() -> i64 {
    i64::try_from(BLOCK_SECONDS).unwrap_or(300)
}

/// `tags` with `tag` set.
fn union(tags: Tags, tag: u16) -> Tags {
    let mut bytes = *tags.as_bytes();
    bytes[usize::from(tag / 8)] |= 0x80 >> (tag % 8);
    Tags::from_bytes(bytes)
}

/// A direct ping's record: kind, window, id, node, cp, tags, timeHash, key
/// index, x, y, r ‖ s.
fn decode_ping(b: &[u8]) -> Option<SignedPing> {
    if b.len() != 254 || b[0] != 11 || b[125] != 0 {
        return None;
    }
    let u64_at = |at: usize| u64::from_be_bytes(b[at..at + 8].try_into().unwrap_or_default());
    let ping = Ping::new(
        Epoch(u64_at(1)),
        RightId(b[9..41].try_into().ok()?),
        StarId(u64_at(41)),
        StarId(u64_at(49)),
        Tags::from_bytes(b[57..93].try_into().ok()?),
        b[93..125].try_into().ok()?,
    );
    let key =
        PublicKey::from_coordinates(b[126..158].try_into().ok()?, b[158..190].try_into().ok()?)?;
    Some(SignedPing::new(ping, key, b[190..254].try_into().ok()?))
}
