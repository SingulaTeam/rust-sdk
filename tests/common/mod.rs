//! What the integration tests share: the settlement's vectors, read.

// Each test binary uses its own part of this.
#![allow(dead_code, clippy::expect_used, clippy::panic)]

use serde_json::Value;
use singula::journal::{Event, History};
use singula::{Address, StarId, UnixTime};

pub(crate) fn fixture() -> Value {
    serde_json::from_str(include_str!("../data/settlement-fixture.json"))
        .expect("the fixture parses")
}

pub(crate) fn records() -> Value {
    serde_json::from_str(include_str!("../data/settlement-records.json"))
        .expect("the record vectors parse")
}

pub(crate) fn history_vectors() -> Value {
    serde_json::from_str(include_str!("../data/settlement-history.json"))
        .expect("the history vectors parse")
}

pub(crate) fn raw(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string");
    hex::decode(s.trim_start_matches("0x")).expect("hex")
}

/// A right key as the fixture writes it: `u8 scheme ‖ key`.
pub(crate) fn right_key(v: &Value) -> singula::journal::RightPublicKey {
    let b = raw(v);
    assert_eq!(b.first(), Some(&1), "an Ed25519 key");
    singula::journal::RightPublicKey::Ed25519(b[1..].try_into().expect("32 bytes"))
}

pub(crate) fn bytes<const N: usize>(v: &Value) -> [u8; N] {
    let raw = raw(v);
    let mut out = [0; N];
    out[N - raw.len()..].copy_from_slice(&raw);
    out
}

pub(crate) fn address(v: &Value) -> Address {
    v.as_str().expect("an address").parse().expect("an address")
}

/// The history the Go settlement made of the vectors' logs.
pub(crate) fn vector_history(v: &Value) -> History {
    let time = |e: &Value, k: &str| UnixTime(e[k].as_i64().unwrap_or_default());
    let u = |e: &Value, k: &str| e[k].as_u64().unwrap_or_default();
    let events = v["events"].as_array().expect("events").iter().map(|e| {
        let at = time(e, "time");
        match u(e, "kind") {
            1 => Event::Activated {
                time: at,
                token: u(e, "token"),
                owner: address(&e["owner"]),
                slots: u32::try_from(u(e, "slots")).expect("slots"),
                service_end: time(e, "serviceEnd"),
            },
            2 => Event::Slots {
                time: at,
                token: u(e, "token"),
                slots: u32::try_from(u(e, "slots")).expect("slots"),
            },
            3 => Event::Registered {
                time: at,
                token: u(e, "token"),
                leaf: u(e, "leaf"),
                commitment: decimal(e["value"].as_str().expect("a value")),
            },
            4 => Event::Paused {
                time: at,
                ends_at: time(e, "endsAt"),
            },
            5 => Event::Unpaused { time: at },
            6 => Event::Signer {
                time: at,
                star: StarId(u(e, "star")),
                signer: address(&e["signer"]),
                control_plane: e["cp"].as_bool().unwrap_or_default(),
            },
            other => panic!("unknown event kind {other}"),
        }
    });
    History::from_events(events).expect("the vectors' history is well formed")
}

/// A decimal number, 32 bytes big-endian.
pub(crate) fn decimal(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for d in s.bytes() {
        let mut carry = u32::from(d - b'0');
        for b in out.iter_mut().rev() {
            let v = u32::from(*b) * 10 + carry;
            *b = (v & 0xff) as u8;
            carry = v >> 8;
        }
    }
    out
}

pub(crate) fn bounds(v: &Value, w: u64) -> (UnixTime, UnixTime) {
    let zero = v["epochZero"].as_i64().expect("epoch zero");
    let length = v["epochDuration"].as_i64().expect("epoch length");
    let w = i64::try_from(w).expect("a small window");
    (
        UnixTime(zero + w * length),
        UnixTime(zero + (w + 1) * length),
    )
}
