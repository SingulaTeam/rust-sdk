//! The journal's records against the settlement contract's own vectors.
//!
//! `direct-vectors.json` was computed by the settlement contracts on a local
//! chain: key hashes, tag commitments and the tag permutation, a right's
//! proof message, a wallet grant's digest and id, and pings whose digests the
//! contract computed and whose signatures it checked, each with a Control
//! Plane's acknowledgement. singula-star's `internal/direct` is checked
//! against the same file. `direct-right.json` is a real proof for the
//! vectors' device key, and `direct-records.json` the right records
//! singula-star's Go encodes from them.

// The helpers below are part of the tests: a failed expectation in them is a
// failed test, with its reason attached. `v` is the vectors, `c` a claim.
#![allow(clippy::expect_used, clippy::panic, clippy::many_single_char_names)]

use serde_json::Value;
use singula::journal::{
    Ack, AnonRight, JournalParams, Nullifier, Ping, PublicKey, Right, RightId, RightKey,
    SignedPing, TagKey, Tags, WalletRight, right_message, right_scope, wallet_id,
    wallet_key_digest,
};
use singula::{Address, Epoch, StarId, UnixTime};

mod common;
use common::{address, bytes, raw};

fn vectors() -> Value {
    serde_json::from_str(include_str!("data/direct-vectors.json")).expect("the vectors parse")
}

fn params(v: &Value) -> JournalParams {
    JournalParams::new(
        v["chainId"].as_u64().expect("chain id"),
        Address([0; 20]),
        address(&v["protocol"]),
    )
    .with_domain(bytes(&v["domain"]))
}

fn window(v: &Value) -> Epoch {
    Epoch(v["window"].as_u64().expect("window"))
}

fn device(v: &Value, name: &str) -> RightKey {
    RightKey::from_secret_bytes(&bytes(&v["keys"][name]["priv"])).expect("a P-256 scalar")
}

fn number(v: &Value) -> u64 {
    v.as_u64().expect("a number")
}

/// A decimal field element as 32 bytes big-endian.
fn decimal(v: &Value) -> [u8; 32] {
    let mut out = [0u8; 32];
    for digit in v.as_str().expect("a decimal string").bytes() {
        let mut carry = u32::from(digit - b'0');
        for byte in out.iter_mut().rev() {
            let x = u32::from(*byte) * 10 + carry;
            *byte = u8::try_from(x & 0xff).expect("a byte");
            carry = x >> 8;
        }
        assert_eq!(carry, 0, "the value fits 32 bytes");
    }
    out
}

#[test]
fn keys_hash_as_the_contract_hashes_them() {
    let v = vectors();
    for name in ["device", "device2"] {
        let key = device(&v, name).public_key();
        let k = &v["keys"][name];
        assert_eq!(key.x(), &bytes::<32>(&k["x"]), "{name}: x");
        assert_eq!(key.y(), &bytes::<32>(&k["y"]), "{name}: y");
        assert_eq!(key.hash(), bytes::<32>(&k["hash"]), "{name}: hash");
        assert_eq!(PublicKey::from_coordinates(*key.x(), *key.y()), Some(key));
    }
}

#[test]
fn tags_are_the_contracts() {
    let v = vectors();
    let t = &v["tagKey"];
    let key = TagKey::from_bytes(bytes(&t["kr"]));
    assert_eq!(key.commit(), bytes::<32>(&t["commit"]));
    assert_eq!(key.commit(), bytes::<32>(&t["contractCommit"]));
    let tags = t["tags"].as_array().expect("tags");
    assert_eq!(tags.len(), 288);
    for (block, want) in (0u16..).zip(tags) {
        let want = u16::try_from(number(want)).expect("a tag");
        assert_eq!(key.tag(block), Some(want), "block {block}");
    }
}

#[test]
fn a_rights_message_binds_its_key_and_tag_key() {
    let v = vectors();
    let r = &v["right"];
    let w = window(&v);
    assert_eq!(right_scope(w), decimal(&r["scope"]));
    let key = device(&v, "device").public_key();
    let commit = TagKey::from_bytes(bytes(&v["tagKey"]["kr"])).commit();
    assert_eq!(right_message(w, &key, &commit), decimal(&r["message"]));
}

#[test]
fn a_wallet_grant_is_the_contracts() {
    let v = vectors();
    let g = &v["wallet"];
    let p = params(&v);
    let token = number(&g["tokenId"]);
    let slot = u32::try_from(number(&g["slot"])).expect("a u32 slot");
    let key = device(&v, "device2").public_key();
    let commit = TagKey::from_bytes(bytes(&g["kr"])).commit();
    let not_after = Epoch(number(&g["notAfter"]));
    assert_eq!(
        wallet_key_digest(p, token, slot, &key, &commit, not_after),
        bytes::<32>(&g["digest"])
    );
    assert_eq!(
        wallet_id(p, token, slot, window(&v)),
        RightId(bytes(&g["id"]))
    );
}

#[test]
fn right_records_are_star_s() {
    let v = vectors();
    let r: Value = serde_json::from_str(include_str!("data/direct-right.json")).expect("parses");
    let want: Value =
        serde_json::from_str(include_str!("data/direct-records.json")).expect("parses");
    let w = Epoch(number(&r["window"]));
    let key = PublicKey::from_coordinates(bytes(&r["x"]), bytes(&r["y"])).expect("a P-256 key");
    let commit: [u8; 32] = bytes(&r["tagCommit"]);
    assert_eq!(key, device(&v, "device").public_key());
    assert_eq!(right_message(w, &key, &commit), bytes::<32>(&r["message"]));

    let mut points = [[0; 32]; 8];
    for (p, v) in points.iter_mut().zip(r["proof"].as_array().expect("proof")) {
        *p = bytes(v);
    }
    let anon: Right = AnonRight::new(
        w,
        Nullifier(bytes(&r["nullifier"])),
        bytes(&r["root"]),
        key,
        commit,
        points,
    )
    .into();
    assert_eq!(anon.encode(), raw(&want["anonRight"]));
    assert_eq!(anon.id(params(&v)), RightId(bytes(&r["nullifier"])));

    let g = &v["wallet"];
    let grant = WalletRight::new(
        Epoch(0),
        number(&g["tokenId"]),
        u32::try_from(number(&g["slot"])).expect("a u32 slot"),
        device(&v, "device2").public_key(),
        TagKey::from_bytes(bytes(&g["kr"])).commit(),
        Epoch(number(&g["notAfter"])),
        bytes(&g["sig"]),
    );
    let wallet: Right = grant.for_window(w).into();
    assert_eq!(wallet.encode(), raw(&want["walletRight"]));
    assert_eq!(wallet.id(params(&v)), RightId(bytes(&g["id"])));
    assert_eq!(wallet.tag_commit(), grant.tag_commit);
}

/// Claim `c`'s ping, built and signed as a client builds and signs it.
fn signed_ping(v: &Value, c: &Value) -> SignedPing {
    let wallet = c["id"] == v["wallet"]["id"];
    let (kr, key) = if wallet {
        (&v["wallet"]["kr"], device(v, "device2"))
    } else {
        (&v["tagKey"]["kr"], device(v, "device"))
    };
    let tag_key = TagKey::from_bytes(bytes(kr));
    let blocks = c["blocks"]
        .as_array()
        .expect("blocks")
        .iter()
        .map(|b| u16::try_from(number(b)).expect("a block"));
    let tags = tag_key.tags(blocks).expect("blocks of the window");
    let time = UnixTime(i64::try_from(number(&c["t"])).expect("a time"));
    let ping = Ping::new(
        window(v),
        RightId(bytes(&c["id"])),
        StarId(number(&c["node"])),
        StarId(number(&c["cp"])),
        tags,
        tag_key.time_hash(time),
    );
    key.sign_ping(params(v), ping)
}

#[test]
fn pings_are_the_contracts_byte_for_byte() {
    let v = vectors();
    let p = params(&v);
    let claims = v["claims"].as_array().expect("claims");
    assert!(claims.len() >= 4, "anonymous and wallet claims");
    for c in claims {
        let signed = signed_ping(&v, c);
        let ping = &signed.ping;
        assert_eq!(ping.tags, Tags::from_bytes(bytes(&c["tags"])));
        assert_eq!(ping.time_hash, bytes::<32>(&c["timeHash"]));
        assert_eq!(ping.digest(p), bytes::<32>(&c["digest"]));
        assert!(signed.is_signed(p));

        // The claim is the ping with the acknowledged tags after its own:
        // without them, it is the journal record's body. RFC 6979 makes the
        // signature the very one the vectors' signer made.
        let claim = raw(&c["bytes"]);
        assert_eq!(claim.len(), 281);
        let mut record = vec![11];
        record.extend_from_slice(&window(&v).0.to_be_bytes());
        record.extend_from_slice(&claim[..84]);
        record.extend_from_slice(&claim[120..]);
        assert_eq!(signed.encode(), record);
    }
    // The federation's opening is the first ping's body.
    let first = signed_ping(&v, &claims[0]).encode();
    assert_eq!(first[9..], raw(&v["opening"]["ping"]));
}

#[test]
fn acknowledgements_recover_the_control_planes_signer() {
    let v = vectors();
    let p = params(&v);
    let cp_signer = address(&v["keys"]["cpSigner"]);
    for c in v["claims"].as_array().expect("claims") {
        let signed = signed_ping(&v, c);
        let ping = &signed.ping;
        let mut record = vec![12];
        record.extend_from_slice(&window(&v).0.to_be_bytes());
        record.extend_from_slice(&ping.id.0);
        record.extend_from_slice(&ping.node.0.to_be_bytes());
        record.extend_from_slice(&ping.cp.0.to_be_bytes());
        record.extend_from_slice(&raw(&c["ackedMap"]));
        record.extend_from_slice(&ping.time_hash);
        record.extend_from_slice(&raw(&c["ack"]));

        let ack = Ack::decode(&record).expect("an acknowledgement record");
        assert_eq!(ack.encode(), record);
        assert_eq!(ack.digest(p), bytes::<32>(&c["ackDigest"]));
        assert_eq!(ack.signer(p), Some(cp_signer));
        assert!(ack.acknowledges(ping));

        let mut other = ping.clone();
        other.time_hash[0] ^= 1;
        assert!(!ack.acknowledges(&other), "another ping's time");
        let mut forged = ack.clone();
        forged.cp = StarId(forged.cp.0 + 1);
        assert_ne!(
            forged.signer(p),
            Some(cp_signer),
            "the signature names the CP"
        );
    }
}

#[test]
fn an_acknowledgement_of_blocks_the_ping_did_not_name_is_not_its() {
    let v = vectors();
    let c = &v["claims"][0];
    let ping = signed_ping(&v, c).ping;
    let mut more = *ping.tags.as_bytes();
    let spare = (0..36 * 8)
        .find(|t| !ping.tags.contains(*t))
        .expect("a tag the ping lacks");
    more[usize::from(spare >> 3)] |= 0x80 >> (spare & 7);
    let ack = Ack::decode(&{
        let mut record = vec![12];
        record.extend_from_slice(&ping.window.0.to_be_bytes());
        record.extend_from_slice(&ping.id.0);
        record.extend_from_slice(&ping.node.0.to_be_bytes());
        record.extend_from_slice(&ping.cp.0.to_be_bytes());
        record.extend_from_slice(&more);
        record.extend_from_slice(&ping.time_hash);
        record.extend_from_slice(&raw(&c["ack"]));
        record
    })
    .expect("an acknowledgement record");
    assert!(!ack.acknowledges(&ping));
}

#[test]
fn a_record_of_another_kind_or_length_is_no_acknowledgement() {
    let mut record = vec![12; 190];
    assert!(Ack::decode(&record).is_some());
    record[0] = 5;
    assert!(Ack::decode(&record).is_none(), "a stage-1 kind");
    assert!(Ack::decode(&[12; 189]).is_none(), "short");
    assert!(Ack::decode(&[12; 191]).is_none(), "long");
}
