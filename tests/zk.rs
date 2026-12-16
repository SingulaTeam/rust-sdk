//! Anonymous rights, checked against the JavaScript stack and the deployed
//! verifying key.
//!
//! `direct-proof.json` was made with snarkjs, Semaphore's identity library,
//! the Lean IMT and poseidon-lite, independently of this crate, and carries
//! the verifying key `SingulaRightVerifier` was deployed with. A right made
//! here passes only if both sides agree on the identity, the leaf, the tree,
//! the message, the scope, the circuit and the proving key.

// The helpers below are part of the tests: a failed expectation in them is a
// failed test, with its reason attached.
#![allow(clippy::expect_used, clippy::panic)]

use std::str::FromStr as _;

use ark_bn254::{Bn254, Fq, Fq2, Fr, G1Affine, G2Affine};
use ark_groth16::{Groth16, PreparedVerifyingKey, VerifyingKey, prepare_verifying_key};
use serde_json::Value;
use singula::Epoch;
use singula::journal::{AnonRight, PublicKey};
use singula::zk::{Claim, FieldElement, Group, Identity, ProveError, Prover, Term};

mod common;

use common::{bytes, unpack};

fn vector() -> Value {
    serde_json::from_str(include_str!("data/direct-proof.json")).expect("the vector parses")
}

fn number(v: &Value) -> u64 {
    v.as_u64().expect("a number")
}

fn element(v: &Value) -> FieldElement {
    FieldElement::from_be_bytes(&bytes(v)).expect("a field element")
}

/// The registry's members as the vector lists them: an identity and a term.
fn members(v: &Value) -> Vec<(Identity, Term)> {
    let secrets = v["secrets"].as_array().expect("secrets");
    v["members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|m| {
            let secret = secrets[usize::try_from(number(&m["identity"])).expect("an index")]
                .as_str()
                .expect("a secret");
            let term = Term {
                start: number(&m["start"]),
                end: number(&m["end"]),
            };
            (Identity::from_secret(secret).expect("a secret"), term)
        })
        .collect()
}

fn group(v: &Value) -> Group {
    let leaves: Vec<FieldElement> = v["leaves"]
        .as_array()
        .expect("leaves")
        .iter()
        .map(element)
        .collect();
    Group::new(&leaves).expect("a tree")
}

fn claim(v: &Value) -> Claim {
    let key = PublicKey::from_coordinates(bytes(&v["x"]), bytes(&v["y"])).expect("a P-256 point");
    Claim::new(
        Epoch(number(&v["window"])),
        number(&v["windowEnd"]),
        key,
        bytes(&v["tagCommit"]),
    )
}

/// The verifying key `SingulaRightVerifier` was deployed with, as snarkjs
/// exports it.
fn deployed_key(v: &Value) -> PreparedVerifyingKey<Bn254> {
    let k = &v["verifyingKey"];
    let fq = |v: &Value| Fq::from_str(v.as_str().expect("a decimal")).expect("in Fq");
    let g1 = |v: &Value| G1Affine::new(fq(&v[0]), fq(&v[1]));
    let g2 = |v: &Value| {
        G2Affine::new(
            Fq2::new(fq(&v[0][0]), fq(&v[0][1])),
            Fq2::new(fq(&v[1][0]), fq(&v[1][1])),
        )
    };
    prepare_verifying_key(&VerifyingKey {
        alpha_g1: g1(&k["vk_alpha_1"]),
        beta_g2: g2(&k["vk_beta_2"]),
        gamma_g2: g2(&k["vk_gamma_2"]),
        delta_g2: g2(&k["vk_delta_2"]),
        gamma_abc_g1: k["IC"].as_array().expect("IC").iter().map(g1).collect(),
    })
}

/// The settlement's check: the proof against the public inputs it builds
/// itself, `[root, nullifier, message, scope, windowEnd]`.
fn settles(
    key: &PreparedVerifyingKey<Bn254>,
    right: &AnonRight,
    message: &Value,
    scope: &Value,
    window_end: u64,
) -> bool {
    let field = |b: [u8; 32]| FieldElement::from_be_bytes(&b).expect("a field element");
    let inputs = [
        field(right.root),
        field(right.nullifier.0),
        element(message),
        element(scope),
        FieldElement::from_str(&window_end.to_string()).expect("a field element"),
    ]
    .map(|e| Fr::from_str(&e.to_string()).expect("in Fr"));
    unpack(&right.points)
        .is_some_and(|p| Groth16::<Bn254>::verify_proof(key, &p, &inputs).unwrap_or(false))
}

#[test]
fn leaves_and_root_are_the_registrys() {
    let v = vector();
    let members = members(&v);
    for (i, (identity, term)) in members.iter().enumerate() {
        assert_eq!(
            term.leaf(identity.commitment()),
            element(&v["leaves"][i]),
            "leaf {i}"
        );
    }
    assert_eq!(group(&v).root(), element(&v["root"]));
}

#[test]
fn a_right_made_here_passes_the_deployed_key() {
    let v = vector();
    let (identity, term) = &members(&v)[usize::try_from(number(&v["member"])).expect("an index")];
    let claim = claim(&v);
    let right = Prover::new()
        .expect("the bundled circuit loads")
        .prove(identity, *term, &group(&v), &claim)
        .expect("a live member can prove");

    assert_eq!(right.window, claim.window);
    assert_eq!(right.root, bytes(&v["root"]));
    assert_eq!(right.nullifier.0, bytes(&v["nullifier"]));
    assert_eq!(right.key, claim.key);
    assert_eq!(right.tag_commit, claim.tag_commit);

    let key = deployed_key(&v);
    assert!(settles(
        &key,
        &right,
        &v["message"],
        &v["scope"],
        claim.window_end
    ));
    // Bound to its claim: another window end, message or scope fails.
    assert!(!settles(
        &key,
        &right,
        &v["message"],
        &v["scope"],
        claim.window_end - 1
    ));
    assert!(!settles(
        &key,
        &right,
        &v["scope"],
        &v["scope"],
        claim.window_end
    ));

    // The JavaScript stack's own proof passes the same check.
    let mut theirs = right.clone();
    theirs.points = v["proof"]
        .as_array()
        .expect("a proof")
        .iter()
        .map(bytes)
        .collect::<Vec<_>>()
        .try_into()
        .expect("eight points");
    assert!(settles(
        &key,
        &theirs,
        &v["message"],
        &v["scope"],
        claim.window_end
    ));
}

#[test]
fn only_a_term_that_covers_the_window_proves() {
    let v = vector();
    let members = members(&v);
    let (prover, group, claim) = (Prover::new().expect("loads"), group(&v), claim(&v));
    let prove = |m: usize| prover.prove(&members[m].0, members[m].1, &group, &claim);

    // Lapsed, not yet started, and the renewal that starts at the window's end.
    for m in [0, 2, 5] {
        assert_eq!(prove(m).err(), Some(ProveError::OutsideTerm), "member {m}");
    }
    // A term that covers the window, but not the one in the tree.
    let (identity, term) = &members[1];
    let other = Term {
        start: term.start + 1,
        ..*term
    };
    assert_eq!(
        prover.prove(identity, other, &group, &claim).err(),
        Some(ProveError::NotAMember)
    );
    // A stranger.
    let stranger = Identity::from_secret(&format!("0x{}", "11".repeat(32))).expect("a secret");
    assert_eq!(
        prover.prove(&stranger, members[4].1, &group, &claim).err(),
        Some(ProveError::NotAMember)
    );
    assert!(prove(4).is_ok());
}

#[test]
fn one_identity_has_one_nullifier_a_window() {
    let v = vector();
    let members = members(&v);
    let (prover, group, claim) = (Prover::new().expect("loads"), group(&v), claim(&v));
    let first = prover
        .prove(&members[3].0, members[3].1, &group, &claim)
        .expect("proves");
    let again = prover
        .prove(&members[3].0, members[3].1, &group, &claim)
        .expect("proves");
    assert_eq!(first.nullifier, again.nullifier);
    assert_ne!(first.points, again.points, "fresh blinding every time");

    let other_key = Claim::new(claim.window, claim.window_end, claim.key, [7; 32]);
    let other = prover
        .prove(&members[3].0, members[3].1, &group, &other_key)
        .expect("proves");
    assert_eq!(first.nullifier, other.nullifier, "whatever it delegates to");
}

#[test]
fn the_control_planes_vector_passes_the_deployed_key() {
    // Star's right.json: the proof its tests check, under the same key.
    let star: Value = serde_json::from_str(include_str!("data/direct-right.json")).expect("parses");
    let key = PublicKey::from_coordinates(bytes(&star["x"]), bytes(&star["y"])).expect("a point");
    let points: [[u8; 32]; 8] = star["proof"]
        .as_array()
        .expect("a proof")
        .iter()
        .map(bytes)
        .collect::<Vec<_>>()
        .try_into()
        .expect("eight points");
    let right = AnonRight::new(
        Epoch(number(&star["window"])),
        singula::journal::Nullifier(bytes(&star["nullifier"])),
        bytes(&star["root"]),
        key,
        bytes(&star["tagCommit"]),
        points,
    );
    let scope = Value::String(star["pubs"][3].as_str().expect("scope").to_owned());
    assert!(settles(
        &deployed_key(&vector()),
        &right,
        &star["message"],
        &scope,
        number(&star["windowEnd"])
    ));
}
