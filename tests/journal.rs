//! The journal's records and history against the settlement's own vectors.
//!
//! `settlement-fixture.json` holds real Semaphore proofs, a P-256 ping
//! signature, a Control Plane's acknowledgement and a wallet delegation,
//! made by an independent implementation (singula-star's
//! `scripts/gen-settlement-fixture.cjs`). `settlement-records.json` and
//! `settlement-history.json` are what singula-star's Go settlement encodes
//! and builds from them (`internal/settlement/vectors_test.go`).

// The helpers below are part of the tests: a failed expectation in them is a
// failed test, with its reason attached. Fixtures read best by their short
// names: `f` the fixture, `r` its records, `p` the parameters.
#![allow(clippy::expect_used, clippy::panic, clippy::many_single_char_names)]

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use p256::ecdsa::{Signature, VerifyingKey};
use serde_json::Value;
use singula::journal::{
    Ack, AnonRight, Event, JournalParams, Nullifier, Ping, RightId, SignedPing, WalletRight,
    open_digest, wallet_id, wallet_key_digest,
};
use singula::{Address, Epoch, SessionId, StarId, UnixTime};

mod common;
use common::{address, bounds, bytes, fixture, history_vectors, raw, records, vector_history};

fn params(f: &Value) -> JournalParams {
    JournalParams::new(
        f["params"]["chainId"].as_u64().expect("chain id"),
        Address([0; 20]),
        address(&f["params"]["protocol"]),
    )
    .with_domain(bytes(&f["params"]["domain"]))
}

fn window(f: &Value) -> Epoch {
    Epoch(f["window"].as_u64().expect("window"))
}

fn anon_right(f: &Value, position: u64) -> AnonRight {
    let a = &f["rights"]["a"];
    let mut points = [[0; 32]; 8];
    for (p, v) in points
        .iter_mut()
        .zip(a["points"].as_array().expect("points"))
    {
        *p = bytes(v);
    }
    AnonRight::new(
        window(f),
        position,
        Nullifier(bytes(&a["nullifier"])),
        (bytes(&a["keyX"]), bytes(&a["keyY"])),
        points,
    )
}

fn ping(f: &Value) -> Ping {
    let p = &f["ping"];
    Ping::new(
        window(f),
        RightId(bytes(&f["rights"]["a"]["nullifier"])),
        SessionId::from_bytes(bytes(&p["session"])),
        StarId(p["node"].as_u64().expect("node")),
        StarId(p["cp"].as_u64().expect("cp")),
        p["total"].as_u64().expect("total"),
    )
}

fn wallet_right(f: &Value) -> WalletRight {
    let w = &f["wallet"];
    WalletRight::new(
        window(f),
        w["token"].as_u64().expect("token"),
        u32::try_from(w["slot"].as_u64().expect("slot")).expect("a u32 slot"),
        (bytes(&w["keyX"]), bytes(&w["keyY"])),
        Epoch(w["notAfter"].as_u64().expect("notAfter")),
        bytes(&w["sig"]),
    )
}

#[test]
fn every_record_encodes_as_the_settlement_does() {
    let (f, r) = (fixture(), records());
    let position = r["anonPosition"].as_u64().expect("position");
    assert_eq!(anon_right(&f, position).encode(), raw(&r["anonRight"]));
    assert_eq!(wallet_right(&f).encode(), raw(&r["walletRight"]));
    let signed = SignedPing::new(ping(&f), bytes(&f["ping"]["r"]), bytes(&f["ping"]["s"]));
    assert_eq!(signed.encode(), raw(&r["ping"]));

    let ack = Ack::decode(&raw(&r["ack"])).expect("an acknowledgement record");
    assert_eq!(ack.encode(), raw(&r["ack"]));
    assert!(ack.acknowledges(&ping(&f)));
    assert!(Ack::decode(&raw(&r["ping"])).is_none(), "a ping is no ack");
}

#[test]
fn what_gets_signed_is_what_the_settlement_signs() {
    let (f, r) = (fixture(), records());
    let p = params(&f);
    let g = ping(&f);
    assert_eq!(g.preimage(p), raw(&r["pingPreimage"]));
    assert_eq!(g.hash(p).to_vec(), raw(&r["pingHash"]));
    let ack = Ack::decode(&raw(&r["ack"])).expect("an acknowledgement record");
    assert_eq!(ack.digest(p).to_vec(), raw(&r["ackDigest"]));

    let w = wallet_right(&f);
    assert_eq!(
        wallet_id(p, w.token, w.slot, w.window).0.to_vec(),
        raw(&r["walletId"])
    );
    assert_eq!(w.id(p).0.to_vec(), raw(&r["walletId"]));
    assert_eq!(
        wallet_key_digest(p, w.token, w.slot, &w.key, w.not_after).to_vec(),
        raw(&r["walletKeyDigest"])
    );

    let o = &r["open"];
    let digest = open_digest(
        p,
        &bytes(&o["challenge"]),
        StarId(o["cp"].as_u64().expect("cp")),
        &raw(&o["sessionKey"]),
    );
    assert_eq!(digest.to_vec(), raw(&o["digest"]));
}

#[test]
fn the_independent_signatures_check_out() {
    let f = fixture();
    let p = params(&f);

    // The client's ping, by right a's key.
    let a = &f["rights"]["a"];
    let mut sec1 = vec![4];
    sec1.extend(raw(&a["keyX"]));
    sec1.extend(raw(&a["keyY"]));
    let key = VerifyingKey::from_sec1_bytes(&sec1).expect("a P-256 point");
    let mut rs = raw(&f["ping"]["r"]);
    rs.extend(raw(&f["ping"]["s"]));
    let signature = Signature::from_slice(&rs).expect("r ‖ s");
    key.verify_prehash(&ping(&f).hash(p), &signature)
        .expect("the ping verifies by the right's key");

    // The CP's acknowledgement, by its signer.
    let r = records();
    let ack = Ack::decode(&raw(&r["ack"])).expect("an acknowledgement record");
    assert_eq!(ack.signer(p), Some(address(&f["cp1"]["address"])));
    let mut forged = ack.clone();
    forged.total += 1;
    assert_ne!(forged.signer(p), Some(address(&f["cp1"]["address"])));

    // The wallet's delegation, by the Orbit's owner.
    let w = wallet_right(&f);
    let digest = wallet_key_digest(p, w.token, w.slot, &w.key, w.not_after);
    let mut sig = w.signature;
    sig[64] -= 27;
    let recovered = k256::ecdsa::VerifyingKey::recover_from_prehash(
        &digest,
        &k256::ecdsa::Signature::from_slice(&sig[..64]).expect("r ‖ s"),
        k256::ecdsa::RecoveryId::from_byte(sig[64]).expect("a recovery id"),
    )
    .expect("recovers");
    let point = recovered.to_sec1_point(false);
    let hash = <sha3::Keccak256 as sha3::Digest>::digest(&point.as_bytes()[1..]);
    assert_eq!(&hash[12..], &address(&f["wallet"]["owner"]).0);
}

#[test]
fn the_open_digest_names_the_control_plane_and_the_session_key() {
    let p = params(&fixture());
    let base = open_digest(p, &[1; 32], StarId(3), &[4; 65]);
    assert_ne!(base, open_digest(p, &[1; 32], StarId(4), &[4; 65]));
    assert_ne!(base, open_digest(p, &[1; 32], StarId(3), &[5; 65]));
}

#[test]
fn trees_stand_where_the_settlements_do() {
    let v = history_vectors();
    let history = vector_history(&v);
    for t in v["trees"].as_array().expect("trees") {
        let (w, h) = (
            t["window"].as_u64().expect("w"),
            t["position"].as_u64().expect("h"),
        );
        let (start, end) = bounds(&v, w);
        let tree = history.tree(start, end, h);
        match t["validFrom"].as_i64() {
            Some(from) => {
                let tree = tree.unwrap_or_else(|| panic!("window {w} has a tree at {h}"));
                assert_eq!(tree.valid_from, UnixTime(from), "window {w} at {h}");
            }
            None => assert!(tree.is_none(), "window {w} has no tree at {h}"),
        }
    }
}

#[test]
fn a_right_is_built_at_the_best_position() {
    let v = history_vectors();
    let history = vector_history(&v);
    let commitment = |leaf: u64| {
        history
            .events()
            .iter()
            .find_map(|e| match e {
                Event::Registered {
                    leaf: l,
                    commitment,
                    ..
                } if *l == leaf => Some(*commitment),
                _ => None,
            })
            .expect("a registered leaf")
    };
    let (start, end) = bounds(&v, 10);
    // Registered before the window and lasting it: the last position before
    // the window, paid for all of it.
    assert_eq!(history.position_for(start, end, &commitment(0)), Some(11));
    // Its Orbit ends an hour into the window: in no tree of it.
    assert_eq!(history.position_for(start, end, &commitment(1)), None);
    // Joined an hour into the window: from its own registration.
    assert_eq!(history.position_for(start, end, &commitment(4)), Some(13));
    assert_eq!(
        history.tree(start, end, 13).map(|t| t.valid_from),
        Some(UnixTime(867_600))
    );
    // Not registered yet when the window ends.
    assert_eq!(history.position_for(start, end, &commitment(6)), None);

    let (start, end) = bounds(&v, 11);
    assert_eq!(history.position_for(start, end, &commitment(0)), Some(17));
    assert_eq!(history.position_for(start, end, &commitment(5)), None);
    assert_eq!(history.position_for(start, end, &commitment(6)), Some(22));
}

#[test]
fn a_wallets_slots_are_those_without_a_commitment() {
    let v = history_vectors();
    let history = vector_history(&v);
    let f = fixture();
    let owner = address(&f["wallet"]["owner"]);
    let (start, end) = bounds(&v, 10);
    let slots: Vec<_> = history
        .wallet_slots(owner, start, end)
        .iter()
        .map(|s| (s.token, s.slot))
        .collect();
    // Orbit 9: two slots at activation, a third added during the window.
    assert_eq!(slots, [(9, 0), (9, 1), (9, 2)]);
    let (start, end) = bounds(&v, 8);
    assert!(
        history.wallet_slots(owner, start, end).is_empty(),
        "not activated yet"
    );
    assert_eq!(history.wallet_slots(Address([0xa1; 20]), start, end), []);
}
