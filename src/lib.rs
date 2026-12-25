//! A client for the Singula protocol.
//!
//! Singula routes traffic through independent nodes, called Stars, that are
//! coordinated by Control Planes and paid from an on-chain reward pool. This
//! crate is what a client needs to take part — except the tunnel: a session
//! ends with tunnel settings, and which engine carries the traffic is up to
//! the application.
//!
//! # Layers
//!
//! Each builds on the ones before it, and each is usable alone.
//!
//! | Module          | Feature  | What it is                                                        |
//! |-----------------|----------|-------------------------------------------------------------------|
//! | crate root      | —        | Identifiers, the session key exchange, the sign-in message        |
//! | `journal`       | —        | Rights, pings and acknowledgements: the records settlement takes  |
//! | `chain`         | `chain`  | Typed reads of the protocol's contracts                           |
//! | `zk`            | `zk`     | Anonymous identities, the subscriber tree, a right's proof        |
//! | `client`        | `client` | Control Plane calls, and `client::Singula` over all of it         |
//!
//! Most applications start at `client::Singula`: `connect` opens a session
//! on the day's right of one of the subscription's slots and keeps it by
//! pings until it is closed.
//!
//! # The core, by hand
//!
//! What a session is made of, should you need the wire formats directly:
//!
//! 1. Admission: the day's [`journal::Right`] of one of the subscriber's
//!    slots, an anonymous proof, and its [`journal::RightKey`]'s signature
//!    over the Control Plane's challenge.
//! 2. Ask for a session, sending the public half of a fresh
//!    [`SessionKeypair`].
//! 3. Open the node's [`SealedCredentials`] with [`SessionKeypair::open`],
//!    checking them against the signer [`Address`] the node registered on
//!    chain.
//! 4. While the session runs, sign a [`journal::Ping`] of the tags of its
//!    five-minute blocks so far every 20 seconds, the first at once, and
//!    check each [`journal::Ack`] against the Control Plane's signer on
//!    chain.
//! 5. Done, sign the session's end ([`journal::RightKey::sign_end`]). A
//!    session that is not ended closes a minute after its last ping, and
//!    holds its right until then.
//!
//! A wallet signs in with a [`SignInMessage`] to buy and activate Orbits.

#[cfg(feature = "chain")]
pub mod chain;
#[cfg(feature = "client")]
pub mod client;
mod eth;
#[cfg(any(feature = "chain", feature = "zk"))]
mod hex;
mod id;
pub mod journal;
mod session;
mod sign_in;
#[cfg(feature = "zk")]
pub mod zk;

pub use id::{
    Address, AddressError, Epoch, RequestId, RequestIdError, SessionId, SessionIdError, StarId,
    UnixTime,
};
pub use session::{Credentials, Field, OpenError, SealedCredentials, SessionKeypair};
pub use sign_in::{SignInError, SignInMessage};
