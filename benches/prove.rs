//! How long a client waits for a proof, and for the circuit to load.

// `criterion_group!` defines an undocumented function, and a failed setup is
// a failed benchmark.
#![allow(missing_docs, clippy::expect_used)]

use criterion::{Criterion, criterion_group, criterion_main};
use singula::journal::JournalParams;
use singula::zk::{Claim, FieldElement, Group, Identity, Prover, Term};
use singula::{Address, Epoch};

fn prove(c: &mut Criterion) {
    let identity = Identity::from_signature("0xbench");
    let params = JournalParams::new(421_614, Address([1; 20]), Address([2; 20]));
    let term = Term {
        start: 0,
        end: 2_000,
    };
    // The circuit hashes all 32 levels whatever the tree's size, so a small
    // tree costs as much to prove in as a full one.
    let members: Vec<FieldElement> = (1..1u64 << 16)
        .map(|i| i.to_string().parse())
        .collect::<Result<_, _>>()
        .expect("small integers are field elements");
    let leaves: Vec<FieldElement> = members[..1000]
        .iter()
        .copied()
        .chain([term.leaf(identity.commitment())])
        .collect();
    let Ok(tree) = Group::new(&leaves) else {
        return;
    };
    let Ok(prover) = Prover::new() else { return };
    let claim = Claim::new(
        Epoch(170),
        1_000,
        identity.right_key(params, Epoch(170)).public_key(),
        identity.tag_key(params, Epoch(170)).commit(),
    );

    c.bench_function("load the circuit", |b| b.iter(Prover::new));
    c.bench_function("prove a right", |b| {
        b.iter(|| prover.prove(&identity, term, &tree, &claim));
    });
    c.bench_function("build a 2^16 tree", |b| b.iter(|| Group::new(&members)));
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(20);
    targets = prove
}
criterion_main!(benches);
