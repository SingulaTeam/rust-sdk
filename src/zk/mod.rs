//! Anonymous rights: proofs that a slot is paid for, which say nothing of
//! whose slot it is.
//!
//! Each slot of a subscription holds an [`Identity`], derived from one
//! wallet signature. The subscriber registry keeps every slot's identity in
//! a tree, each leaf carrying the subscription's [`Term`] in service time:
//!
//! ```text
//! leaf = Poseidon3(commitment, start, end)
//! ```
//!
//! A right for a window is a `SingulaRight` proof that the prover knows the
//! secret behind a leaf of the tree whose term covers the window,
//! `start < windowEnd ≤ end`. It publishes the nullifier
//! `Poseidon2(scope, secret)`, one per slot a day, so two days' rights of one
//! slot cannot be linked, and binds the right's key and tag commitment
//! through its message. Leaves are never removed: a lapsed leaf stays and
//! simply stops proving, so every root the registry held stays good for the
//! windows it covers.
//!
//! ```text
//! Identity ──► Term::leaf ─────────────────┐
//! registry leaves ──► Group ──► root ──────┼─► Prover::prove(Claim) ──► AnonRight
//! window, windowEnd, RightKey, TagKey ─────┘
//! ```
//!
//! The circuit takes trees up to 2^32 leaves. Its witness graph ships inside
//! the crate; its proving key is named on chain, window by window, and the
//! crate carries the one the network launched with (see [`Prover`]).

mod baby_jubjub;
mod blake512;
mod circuit;
mod field;
mod group;
mod identity;
mod prover;
mod reduction;
mod witness;
mod zkey;

pub use circuit::{LoadError, ProveError};
pub use field::{FieldElement, FieldElementError};
pub use group::{Group, GroupError, MAX_DEPTH};
pub use identity::{Identity, IdentityError};
pub use prover::{Claim, Prover, Term};
pub use witness::GraphError;
pub use zkey::ZkeyError;
