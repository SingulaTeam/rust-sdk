//! Reads from the live test network.
//!
//! Ignored by default: it needs a network connection and an RPC endpoint.
//! Run it with
//!
//! ```text
//! SINGULA_RPC_URL=https://… cargo test --features http,zk --test chain_live -- --ignored
//! ```

// A failed expectation here is a failed test, with its reason attached.
#![allow(clippy::expect_used)]

use singula::chain::{Chain, HttpRpc, Network, Role};

async fn connect() -> Chain<HttpRpc> {
    let url = std::env::var("SINGULA_RPC_URL")
        .expect("SINGULA_RPC_URL names an Arbitrum Sepolia RPC endpoint");
    let rpc = HttpRpc::new(&url).expect("a valid RPC URL");
    Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
        .await
        .expect("the directory is readable")
}

#[tokio::test]
#[ignore = "needs the network and SINGULA_RPC_URL"]
async fn every_listed_control_plane_is_a_control_plane() {
    let chain = connect().await;
    let cps = chain
        .control_planes()
        .await
        .expect("the endpoint registry is readable");
    assert!(!cps.is_empty(), "the test network runs Control Planes");
    for cp in cps {
        let star = chain
            .star(cp.star)
            .await
            .expect("readable")
            .expect("a listed Star exists");
        assert_eq!(star.role, Role::ControlPlane, "{cp:?}");
        assert_eq!(
            chain.star_by_signer(star.signer).await.expect("readable"),
            Some(cp.star)
        );
    }
}

#[tokio::test]
#[ignore = "needs the network and SINGULA_RPC_URL"]
async fn the_subscriber_set_builds_a_group() {
    let chain = connect().await;
    let version = chain.circuit_version().await.expect("readable");
    assert!(version.starts_with("semaphore/4."), "{version}");
    let commitments = chain.subscriber_commitments().await.expect("readable");
    let group = chain
        .subscriber_group()
        .await
        .expect("the set is a valid group");
    assert_eq!(group.len(), commitments.len());
}

#[tokio::test]
#[ignore = "needs the network and SINGULA_RPC_URL"]
async fn the_history_ends_in_the_chains_state() {
    use singula::journal::Event;

    let chain = connect().await;
    let mut history = singula::chain::ChainHistory::new();
    history
        .refresh(&chain)
        .await
        .expect("the history's events are readable");
    let events = history.history().events();

    // One Registered per commitment slot.
    let leaves = events
        .iter()
        .filter(|e| matches!(e, Event::Registered { .. }))
        .count();
    let on_chain = chain.subscriber_commitments().await.expect("readable");
    assert_eq!(leaves, on_chain.len(), "one leaf per commitment slot");

    // Every listed Control Plane, with the signer its last event names.
    for cp in chain.control_planes().await.expect("readable") {
        let signer = chain
            .star(cp.star)
            .await
            .expect("readable")
            .expect("exists")
            .signer;
        let last = events.iter().rev().find_map(|e| match e {
            Event::Signer {
                star,
                signer,
                control_plane,
                ..
            } if *star == cp.star => Some((*signer, *control_plane)),
            _ => None,
        });
        assert_eq!(
            last,
            Some((signer, true)),
            "listed Control Plane {}",
            cp.star
        );
    }
}
