//! What the integration tests share: reading the vectors, and proofs as the
//! contracts take them.

// Each test binary uses its own part of this.
#![allow(dead_code, clippy::expect_used, clippy::panic)]

use ark_bn254::{Bn254, Fq, Fq2, G1Affine, G2Affine};
use ark_ff::PrimeField as _;
use ark_groth16::Proof;
use serde_json::Value;
use singula::Address;

pub(crate) fn raw(v: &Value) -> Vec<u8> {
    let s = v.as_str().expect("a hex string");
    hex::decode(s.trim_start_matches("0x")).expect("hex")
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

/// The packed points back into a proof, reversing Ethereum's order of B's
/// coefficients — as the Control Plane's `Unpack` does. `None` if a point is
/// not on its curve or not in its subgroup, which the Control Plane refuses.
pub(crate) fn unpack(points: &[[u8; 32]; 8]) -> Option<Proof<Bn254>> {
    let p = points.map(|b| Fq::from_be_bytes_mod_order(&b));
    let a = G1Affine::new_unchecked(p[0], p[1]);
    let b = G2Affine::new_unchecked(Fq2::new(p[3], p[2]), Fq2::new(p[5], p[4]));
    let c = G1Affine::new_unchecked(p[6], p[7]);
    let valid = |on_curve: bool, in_subgroup: bool| on_curve && in_subgroup;
    (valid(
        a.is_on_curve(),
        a.is_in_correct_subgroup_assuming_on_curve(),
    ) && valid(
        b.is_on_curve(),
        b.is_in_correct_subgroup_assuming_on_curve(),
    ) && valid(
        c.is_on_curve(),
        c.is_in_correct_subgroup_assuming_on_curve(),
    ))
    .then_some(Proof { a, b, c })
}
