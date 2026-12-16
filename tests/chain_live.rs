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
async fn settlement_reads_hold_together() {
    use singula::zk::Prover;

    let chain = connect().await;
    let direct = chain
        .direct_settlement()
        .await
        .expect("readable")
        .expect("the network settles directly");
    let tree = chain
        .subscriber_leaves(&direct, 0)
        .await
        .expect("the tree is readable");
    let group = tree.group().expect("the leaves make the registry's root");
    assert_eq!(group.len(), tree.leaves.len());

    let window = chain
        .deployment()
        .clock
        .current_epoch()
        .expect("after epoch 0");
    if direct.settles(window) {
        assert!(
            chain
                .window_end(&direct, window)
                .await
                .expect("readable")
                .is_some(),
            "the current window has begun"
        );
    }
    // The network launched with the key the crate carries.
    assert_eq!(
        chain
            .proving_key_hash(&direct, direct.from)
            .await
            .expect("readable"),
        Prover::BUNDLED_KEY_HASH
    );
}
