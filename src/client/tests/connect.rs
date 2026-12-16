//! The whole client, [`Singula::connect`], against the Control Plane in
//! `testing`.

use std::time::Duration;

use alloy_primitives::{FixedBytes, U256};
use alloy_sol_types::SolEvent as _;

use super::super::store::MemoryStore;
use super::super::testing::{
    self, CP, ManualTime, MockCp, NODE, NODE_ADDRESS, addr, alloy, window, window_start,
};
use super::super::wallet::{LocalWallet, Wallet as _};
use super::super::{
    Access, ClientError, ConnectOptions, Connection, EndReason, Event, Singula, Timing,
};
use super::{member, setup_rpc};
use crate::chain::contracts::{
    IDirectSettlement, IJournalSettlement, IRightVerifiers, IServiceClock, ISingulaRightVerifier,
    ISubscriberRegistryV2, ISubscriptionNFT,
};
use crate::chain::testing::{JOURNAL_SETTLEMENT, MockRpc};
use crate::chain::{Chain, Network};
use crate::id::{Address, Epoch, StarId, UnixTime};
use crate::journal::{BLOCK_SECONDS, CloseReason};
use crate::zk::{FieldElement, Group, Prover, Term};

const DIRECT: Address = Address([0xd1; 20]);
const SUBSCRIBERS: Address = Address([0xd2; 20]);
const SERVICE_CLOCK: Address = Address([0xd3; 20]);
const VERIFIERS: Address = Address([0xd4; 20]);
const VERIFIER: Address = Address([0xd5; 20]);

/// The test wallet's Orbit.
const ORBIT: u64 = 7;
/// Its slots: the first ones have identities, the rest take grants.
const ORBIT_SLOTS: u8 = 3;
/// Its term, in service time, which runs as calendar time here.
const TERM: Term = Term {
    start: 1_000,
    end: 4_000_000_000,
};

/// A client over the mock chain and Control Plane, the test wallet holding
/// [`ORBIT`] with the test identity's first `anon` slots registered, and the
/// time at `at`.
async fn singula(
    wallet: &LocalWallet,
    anon: u8,
    at: i64,
) -> (MockCp, Singula<MockRpc, MemoryStore>, ManualTime) {
    let (cp_state, cp, mut rpc) = setup_rpc(wallet.address()).await;
    answer_settlement(&mut rpc, wallet.address(), anon);
    cp_state
        .state()
        .ledger
        .owners
        .insert(ORBIT, wallet.address());
    let chain = Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
        .await
        .expect("connects");
    let store = MemoryStore::new();
    let identity = member();
    super::super::records::Records(&store)
        .keep_identity(wallet.address(), &identity)
        .await
        .expect("keeps");
    let time = ManualTime::at(UnixTime(at));
    cp_state.state().clock = Some(time.clone());
    let singula = Singula::new(chain, store)
        .with_control_plane(cp)
        .with_time(time.clone());
    (cp_state, singula, time)
}

/// What settlement reads from the chain: a network that settles every
/// window the tests reach.
fn answer_settlement(rpc: &mut MockRpc, wallet: Address, anon: u8) {
    rpc.answer(
        JOURNAL_SETTLEMENT,
        &IJournalSettlement::directCall {},
        &alloy(DIRECT),
    );
    rpc.answer(
        JOURNAL_SETTLEMENT,
        &IJournalSettlement::switchWindowCall {},
        &(window() - 1),
    );
    rpc.answer(
        DIRECT,
        &IDirectSettlement::subscribersCall {},
        &alloy(SUBSCRIBERS),
    );
    rpc.answer(
        DIRECT,
        &IDirectSettlement::clockCall {},
        &alloy(SERVICE_CLOCK),
    );
    rpc.answer(
        DIRECT,
        &IDirectSettlement::verifiersCall {},
        &alloy(VERIFIERS),
    );
    for w in window() - 1..=window() + 2 {
        let start = U256::from(window_start(Epoch(w)));
        rpc.answer(
            SERVICE_CLOCK,
            &IServiceClock::serviceTimeAtCall { t: start },
            &start,
        );
        rpc.answer(
            VERIFIERS,
            &IRightVerifiers::verifierAtCall { w },
            &alloy(VERIFIER),
        );
    }
    rpc.answer(
        VERIFIER,
        &ISingulaRightVerifier::provingKeyHashCall {},
        &FixedBytes(Prover::BUNDLED_KEY_HASH),
    );

    answer_the_orbit(rpc, wallet);
    answer_the_tree(rpc, anon);
}

/// The wallet's Orbit, activated long ago for a term that outlasts the
/// tests.
fn answer_the_orbit(rpc: &mut MockRpc, wallet: Address) {
    let nft = addr(testing::NFT);
    let token = U256::from(ORBIT);
    rpc.answer(
        nft,
        &ISubscriptionNFT::balanceOfCall {
            owner: alloy(wallet),
        },
        &U256::from(1),
    );
    rpc.answer(
        nft,
        &ISubscriptionNFT::tokenOfOwnerByIndexCall {
            owner: alloy(wallet),
            index: U256::ZERO,
        },
        &token,
    );
    rpc.answer(
        nft,
        &ISubscriptionNFT::expiresAtCall { tokenId: token },
        &U256::from(TERM.end),
    );
    rpc.answer(
        nft,
        &ISubscriptionNFT::activatedAtCall { tokenId: token },
        &U256::from(TERM.start),
    );
    rpc.answer(
        nft,
        &ISubscriptionNFT::isTokenActiveCall { tokenId: token },
        &true,
    );
    rpc.answer(
        nft,
        &ISubscriptionNFT::slotsOfCall { tokenId: token },
        &ORBIT_SLOTS,
    );
}

/// The tree: three strangers' leaves, then the test identity's first `anon`
/// slots', registered by the wallet's Orbit.
fn answer_the_tree(rpc: &mut MockRpc, anon: u8) {
    let token = U256::from(ORBIT);
    let identity = member();
    let mine: Vec<FieldElement> = (0..anon)
        .map(|slot| TERM.leaf(identity.for_slot(slot).commitment()))
        .collect();
    let leaves: Vec<FieldElement> = [111u64, 222, 333]
        .into_iter()
        .map(|v| FieldElement::from_be_bytes(&U256::from(v).to_be_bytes()).expect("small"))
        .chain(mine)
        .collect();
    let tree = Group::new(&leaves).expect("a tree");
    let words: Vec<U256> = leaves
        .iter()
        .map(|l| U256::from_be_bytes(l.to_be_bytes()))
        .collect();
    let root = U256::from_be_bytes(tree.root().to_be_bytes());
    rpc.answer(SUBSCRIBERS, &ISubscriberRegistryV2::rootCall {}, &root);
    rpc.answer(
        SUBSCRIBERS,
        &ISubscriberRegistryV2::totalLeavesCall {},
        &U256::from(words.len()),
    );
    rpc.answer(
        SUBSCRIBERS,
        &ISubscriberRegistryV2::leavesSliceCall {
            start: U256::ZERO,
            count: U256::from(500),
        },
        &words,
    );
    for slot in 0..anon {
        let index = 3 + usize::from(slot);
        let registered = ISubscriberRegistryV2::Registered {
            index: U256::from(index),
            tokenId: token,
            commitment: U256::from_be_bytes(identity.for_slot(slot).commitment().to_be_bytes()),
            start: U256::from(TERM.start),
            end: U256::from(TERM.end),
            leaf: words[index],
            root,
        };
        let data = registered.encode_log_data();
        let topics = data.topics().iter().map(|t| t.0).collect();
        rpc.emit(SUBSCRIBERS, 3, topics, data.data.to_vec());
    }
}

/// Pings every tick.
fn quick() -> Timing {
    Timing::new(Duration::from_millis(100))
}

/// Reads events until `want` matches one, failing on an end; proving runs
/// in the background, slowly in a debug build.
async fn until(conn: &mut Connection, want: impl Fn(&Event) -> bool) {
    let waiting = async {
        while let Some(event) = conn.next_event().await {
            if want(&event) {
                return;
            }
            assert!(!matches!(event, Event::Ended(_)), "ended early: {event:?}");
        }
        panic!("the connection stopped sending events");
    };
    tokio::time::timeout(Duration::from_secs(60), waiting)
        .await
        .expect("in time");
}

/// Waits until the Control Plane has taken a ping `want` matches.
async fn until_pinged(cp: &MockCp, want: impl Fn(&testing::MockPing) -> bool) {
    let waiting = async {
        loop {
            if cp.state().ledger.pings.iter().any(&want) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(60), waiting)
        .await
        .expect("in time");
}

/// `w`'s start plus `seconds`.
fn at(w: u64, seconds: i64) -> i64 {
    window_start(Epoch(w)) + seconds
}

/// The block length in seconds.
fn block() -> i64 {
    i64::try_from(BLOCK_SECONDS).expect("small")
}

#[tokio::test]
async fn pings_every_block_of_the_session_and_its_blocks_are_acknowledged() {
    let wallet = LocalWallet::random();
    let start = at(window(), 3 * block() + 100);
    let (cp_state, singula, time) = singula(&wallet, 1, start).await;
    let options = ConnectOptions::new().control_plane(CP).timing(quick());
    let mut conn = singula.connect(&wallet, options).await.expect("connects");

    // The first ping goes at once, with the tag key, and opens the session.
    let id = conn.id().to_string();
    until_pinged(&cp_state, |p| p.session_uuid == id).await;
    {
        let s = cp_state.state();
        assert_eq!(s.ledger.opened, 1);
        let first = &s.ledger.pings[0];
        assert!(first.with_tag_key && !first.with_right, "{first:?}");
        assert_eq!(first.ping.tags.len(), 1, "the current block");
    }

    // Two blocks on, the one between is whole and acknowledged.
    time.set(UnixTime(at(window(), 5 * block() + 10)));
    until(
        &mut conn,
        |e| matches!(e, Event::Acknowledged { blocks: 1, ack } if ack.cp == CP),
    )
    .await;
    {
        let s = cp_state.state();
        let last = &s.ledger.pings.last().expect("pings").ping;
        assert_eq!(last.tags.len(), 3, "blocks 3 to 5");
        assert!(
            s.ledger.pings[1..].iter().all(|p| !p.with_tag_key),
            "the tag key travels once"
        );
    }
    assert_eq!(
        (conn.node(), conn.tunnel().address.as_str()),
        (NODE, NODE_ADDRESS)
    );
    conn.close().await;
}

#[tokio::test]
async fn crosses_midnight_with_the_last_block_then_the_new_right() {
    let wallet = LocalWallet::random();
    let start = at(window(), 286 * block() + 100);
    let (cp_state, singula, time) = singula(&wallet, 1, start).await;
    let options = ConnectOptions::new().control_plane(CP).timing(quick());
    let mut conn = singula.connect(&wallet, options).await.expect("connects");
    let id = conn.id().to_string();
    until_pinged(&cp_state, |p| p.session_uuid == id).await;

    // Just past midnight: the old window's last ping completes its last
    // block, then the new window's right travels with its first ping.
    time.set(UnixTime(at(window() + 1, 5)));
    until(
        &mut conn,
        |e| matches!(e, Event::Acknowledged { ack, .. } if ack.window == Epoch(window())),
    )
    .await;
    until_pinged(&cp_state, |p| p.ping.window == Epoch(window() + 1)).await;
    {
        let s = cp_state.state();
        let new = s
            .ledger
            .pings
            .iter()
            .find(|p| p.ping.window == Epoch(window() + 1))
            .expect("a ping of the new window");
        assert!(new.with_right && new.with_tag_key, "{new:?}");
        assert_eq!(new.session_uuid, id, "the same session");
        assert!(
            s.ledger
                .pings
                .iter()
                .filter(|p| p.ping.window == Epoch(window()))
                .all(|p| p.time.0 <= at(window() + 1, 60)),
            "no ping of the old window past its gap"
        );
    }
    conn.close().await;
}

#[tokio::test]
async fn a_wallets_own_slots_open_on_grants_it_signs_once() {
    let wallet = LocalWallet::random();
    let start = at(window(), 1_000);
    let (cp_state, singula, _) = singula(&wallet, 1, start).await;
    let options = || {
        ConnectOptions::new()
            .control_plane(CP)
            .access(Access::Wallet)
            .timing(quick())
    };
    let conn = singula
        .connect(&wallet, options())
        .await
        .expect("connects on a grant");
    let id = conn.id().to_string();
    until_pinged(&cp_state, |p| p.session_uuid == id).await;

    // The grant is kept for the Orbit's term, its tag key the slot's own.
    let records = super::super::records::Records(&singula.inner.store);
    let mut kept = 0;
    for slot in 1..u32::from(ORBIT_SLOTS) {
        if let Some(g) = records
            .wallet_grant(testing::CHAIN_ID, wallet.address(), ORBIT, slot)
            .await
            .expect("reads")
        {
            assert!(g.not_after.0 > window() + 365, "to the end of the term");
            kept += 1;
        }
    }
    assert_eq!(kept, 1);

    // The slots without identities carry a session each; a third has none.
    let second = singula
        .connect(&wallet, options())
        .await
        .expect("connects on the other slot");
    let third = singula.connect(&wallet, options()).await;
    assert!(matches!(third, Err(ClientError::NoFreeSlot)), "{third:?}");
    assert_eq!(cp_state.state().ledger.opened, 2);
    second.close().await;
    conn.close().await;
}

#[tokio::test]
async fn refuses_an_identity_with_no_leaf_for_the_window() {
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, 0, at(window(), 1_000)).await;
    let result = singula
        .connect(&wallet, ConnectOptions::new().control_plane(CP))
        .await;
    assert!(
        matches!(result, Err(ClientError::NotRegistered)),
        "{result:?}"
    );
}

#[tokio::test]
async fn builds_the_tree_anew_when_the_one_kept_is_not_the_registrys() {
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, 1, at(window(), 1_000)).await;
    // Larger than the registry's: kept for another chain's registry, say.
    let bogus: Vec<FieldElement> = (1u64..=9)
        .map(|v| FieldElement::from_be_bytes(&U256::from(v).to_be_bytes()).expect("small"))
        .collect();
    super::super::records::Records(&singula.inner.store)
        .keep_subscriber_tree(
            testing::CHAIN_ID,
            SUBSCRIBERS,
            &Group::new(&bogus).expect("a tree"),
        )
        .await
        .expect("keeps");
    let conn = singula
        .connect(&wallet, ConnectOptions::new().control_plane(CP))
        .await
        .expect("connects");
    let kept = super::super::records::Records(&singula.inner.store)
        .subscriber_tree(testing::CHAIN_ID, SUBSCRIBERS)
        .await
        .expect("reads")
        .expect("kept");
    assert_eq!(kept.len(), 4, "the registry's own");
    conn.close().await;
}

/// Serves `body` over plain HTTP on a local port, once per connection, and
/// returns the port and the paths asked for.
async fn serve(body: Vec<u8>) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a local port");
    let port = listener.local_addr().expect("bound").port();
    let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = std::sync::Arc::clone(&asked);
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = vec![0u8; 4096];
            let n = socket.read(&mut request).await.unwrap_or(0);
            let line = String::from_utf8_lossy(&request[..n]).to_string();
            let path = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            seen.lock().expect("unpoisoned").push(path);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&body).await;
        }
    });
    (port, asked)
}

#[tokio::test]
async fn downloads_a_proving_key_checks_it_and_keeps_it() {
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, 1, at(window(), 1_000)).await;
    let zkey = include_bytes!("../../../zk/singula-right-32.zkey").to_vec();
    let hash = Prover::BUNDLED_KEY_HASH;

    let (port, asked) = serve(zkey.clone()).await;
    let singula =
        singula.with_proving_keys(format!("http://127.0.0.1:{port}/key-{{hash}}/right.zkey"));
    let prover = singula.download_prover(&hash).await.expect("downloads");
    assert_eq!(prover.key_hash(), hash);
    assert_eq!(
        asked.lock().expect("unpoisoned").as_slice(),
        [format!("/key-{}/right.zkey", crate::hex::lower(&hash))]
    );
    let kept = super::super::records::Records(&singula.inner.store)
        .proving_key(&hash)
        .await
        .expect("reads");
    assert_eq!(kept.as_deref(), Some(zkey.as_slice()), "kept");

    // Any other bytes are not the key the chain names.
    let (port, _) = serve(b"not a key".to_vec()).await;
    let singula = singula.with_proving_keys(format!("http://127.0.0.1:{port}/{{hash}}"));
    let refused = singula.download_prover(&hash).await;
    assert!(
        matches!(refused, Err(ClientError::ProvingKey(_))),
        "{refused:?}"
    );

    // Only over HTTPS off this machine.
    let singula = singula.with_proving_keys("http://keys.example/{hash}");
    let refused = singula.download_prover(&hash).await;
    assert!(
        matches!(refused, Err(ClientError::ProvingKey(_))),
        "{refused:?}"
    );
}

/// Reads events until the connection ends, and says why.
async fn end_of(conn: &mut Connection) -> EndReason {
    let ended = async {
        while let Some(event) = conn.next_event().await {
            if let Event::Ended(reason) = event {
                return reason;
            }
        }
        panic!("the connection stopped without ending");
    };
    tokio::time::timeout(Duration::from_secs(60), ended)
        .await
        .expect("in time")
}

/// A second Control Plane of the test federation, as Star 9, known to
/// `singula`, keeping the same clock and Orbit owners.
async fn second_control_plane(
    first: &MockCp,
    singula: Singula<MockRpc, MemoryStore>,
) -> (MockCp, Singula<MockRpc, MemoryStore>, StarId) {
    let star = StarId(9);
    let other = MockCp::new();
    {
        let (ledger, signer, clock) = {
            let s = first.state();
            (
                s.ledger.as_member(star),
                s.node_signer.clone(),
                s.clock.clone(),
            )
        };
        let mut o = other.state();
        o.ledger = ledger;
        o.node_signer = signer;
        o.clock = clock;
    }
    let singula = singula.with_control_plane(other.serve_as(star).await);
    (other, singula, star)
}

#[tokio::test]
async fn refuses_a_nodes_answer_it_cannot_check_and_keeps_the_right() {
    let wallet = LocalWallet::random();
    let (cp_state, singula, _) = singula(&wallet, 1, at(window(), 1_000)).await;
    let options = || ConnectOptions::new().control_plane(CP);

    // The Control Plane admits the session, but the node's answer is not
    // signed, so the client refuses it.
    cp_state.state().unsigned_credentials = true;
    let refused = singula.connect(&wallet, options()).await;
    assert!(
        matches!(&refused, Err(ClientError::NodeAnswer { node, error })
            if *node == NODE && matches!(**error, ClientError::Open(_))),
        "{refused:?}"
    );

    // The window's right is kept: the next session opens on it, unproved.
    cp_state.state().unsigned_credentials = false;
    let conn = singula
        .connect(&wallet, options())
        .await
        .expect("connects again");
    assert_eq!(singula.inner.rights.lock().await.days_made(), 1);
    conn.close().await;
}

#[tokio::test]
async fn a_control_plane_not_admitting_passes_the_session_to_another() {
    let wallet = LocalWallet::random();
    let (cp_state, singula, _) = singula(&wallet, 1, at(window(), 1_000)).await;
    let (other, singula, other_star) = second_control_plane(&cp_state, singula).await;
    cp_state.state().ledger.admitting = false;

    let conn = singula
        .connect(&wallet, ConnectOptions::new())
        .await
        .expect("connects at the one admitting");
    assert_eq!(conn.control_plane(), other_star);
    assert_eq!(cp_state.state().ledger.opened, 0);
    assert_eq!(other.state().ledger.opened, 1);
    conn.close().await;

    other.state().ledger.admitting = false;
    let result = singula.connect(&wallet, ConnectOptions::new()).await;
    assert!(
        matches!(result, Err(ClientError::NotAdmitting)),
        "{result:?}"
    );
}

#[tokio::test]
async fn an_unacknowledged_session_ends_before_its_node_would_close_it() {
    for failing in [testing::Acks::Refused, testing::Acks::Forged] {
        let wallet = LocalWallet::random();
        let start = at(window(), 3 * block());
        let (cp_state, singula, time) = singula(&wallet, 1, start).await;
        let (_, singula, other_star) = second_control_plane(&cp_state, singula).await;
        let options = ConnectOptions::new().control_plane(CP).timing(quick());
        let mut conn = singula.connect(&wallet, options).await.expect("connects");
        let id = conn.id().to_string();
        until_pinged(&cp_state, |p| p.session_uuid == id).await;

        // The session's Control Plane stops acknowledging whole blocks.
        cp_state.state().ledger.acks = failing;
        time.set(UnixTime(at(window(), 4 * block() + 10)));
        until(&mut conn, |e| matches!(e, Event::PingFailed { .. })).await;

        // A block gap short of the acknowledgement lag, the client gives up
        // on it, before the node would close the session.
        time.set(UnixTime(at(window(), 3 * block() + 850)));
        assert_eq!(
            end_of(&mut conn).await,
            EndReason::Unacknowledged { control_plane: CP },
            "{failing:?}"
        );

        // Reconnecting around it opens at the other.
        let options = ConnectOptions::new().avoid(CP).timing(quick());
        let conn = singula
            .connect(&wallet, options)
            .await
            .expect("connects elsewhere");
        assert_eq!(conn.control_plane(), other_star);
        conn.close().await;
    }
}

#[tokio::test]
async fn ends_when_the_network_closes_it_and_leaves_a_busy_slot() {
    let wallet = LocalWallet::random();
    let (cp_state, singula, _) = singula(&wallet, 2, at(window(), 1_000)).await;
    let options = || ConnectOptions::new().control_plane(CP).timing(quick());
    let mut conn = singula.connect(&wallet, options()).await.expect("connects");
    // Another device holds the slot: this session's blocks go
    // unacknowledged, and its node closes it.
    cp_state
        .state()
        .ledger
        .statuses
        .insert(conn.id().to_string(), (2, "node_not_growing".into()));
    assert_eq!(
        end_of(&mut conn).await,
        EndReason::ClosedByNetwork(CloseReason::NodeNotGrowing)
    );

    // The next session takes the other slot.
    let next = singula.connect(&wallet, options()).await.expect("connects");
    assert_eq!(singula.inner.rights.lock().await.days_made(), 2);
    next.close().await;
}

#[tokio::test]
async fn each_of_a_clients_sessions_takes_its_own_slot() {
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, 2, at(window(), 1_000)).await;
    let options = || ConnectOptions::new().control_plane(CP).timing(quick());

    // Two hops of a route, say: two slots, two rights.
    let first = singula.connect(&wallet, options()).await.expect("connects");
    let second = singula
        .connect(&wallet, options())
        .await
        .expect("connects on the other slot");
    assert_eq!(singula.inner.rights.lock().await.days_made(), 2);

    // A third has no slot to go on, rather than opening one to be closed.
    let third = singula.connect(&wallet, options()).await;
    assert!(matches!(third, Err(ClientError::NoFreeSlot)), "{third:?}");

    // A slot given back is taken again, on the right already made.
    first.close().await;
    let again = singula
        .connect(&wallet, options())
        .await
        .expect("connects on the slot given back");
    assert_eq!(singula.inner.rights.lock().await.days_made(), 2);
    again.close().await;
    second.close().await;
}

#[tokio::test]
async fn a_slot_is_free_again_when_its_opening_is_dropped() {
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, 1, at(window(), 1_000)).await;
    let options = || ConnectOptions::new().control_plane(CP).timing(quick());

    // An opening cancelled midway gives its slot back.
    let cancelled = tokio::time::timeout(
        Duration::from_millis(1),
        singula.connect(&wallet, options()),
    )
    .await;
    assert!(cancelled.is_err(), "the opening was still running");
    let conn = singula
        .connect(&wallet, options())
        .await
        .expect("the one slot is free again");
    conn.close().await;
    let again = singula
        .connect(&wallet, options())
        .await
        .expect("free again once closed");
    again.close().await;
}

#[tokio::test]
async fn an_orbit_whose_slots_all_have_identities_has_no_wallet_slots() {
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, ORBIT_SLOTS, at(window(), 1_000)).await;
    let result = singula
        .connect(
            &wallet,
            ConnectOptions::new()
                .control_plane(CP)
                .access(Access::Wallet),
        )
        .await;
    assert!(
        matches!(result, Err(ClientError::NoWalletSlot)),
        "{result:?}"
    );
}

/// Every long-running call can be spawned on a multi-threaded runtime, as an
/// application keeping a session in the background does.
#[tokio::test]
async fn connections_and_calls_can_be_spawned() {
    fn send<T: Send>(_: &T) {}
    let wallet = LocalWallet::random();
    let (_, singula, _) = singula(&wallet, 1, at(window(), 1_000)).await;
    send(&singula.connect(&wallet, ConnectOptions::new()));
    send(&singula.choose_control_plane());
    send(&singula.identity(&wallet));
}
