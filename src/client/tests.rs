//! Every client call, against the Control Plane in `testing`.

use std::sync::Arc;

use alloy_primitives::{FixedBytes, U256};
use alloy_sol_types::SolCall as _;

use super::testing::{self, CP, MockCp, NODE, NODE_ADDRESS, TX, addr, alloy, window};
use super::wallet::{LocalWallet, Wallet as _};
use super::{
    ClientError, ControlPlaneClient, GovernanceAction, Participant, SessionRequest, TunnelSettings,
    Vote, WalletAuth,
};
use crate::chain::contracts::{
    IDirectSettlement, IEip712, IGasStation, IJournalSettlement, IProtocolGovernor,
    ISingulaProtocol, IStarRegistry, ISubscriptionNFT,
};
use crate::chain::testing::{JOURNAL_SETTLEMENT, MockRpc};
use crate::chain::{Chain, Network, Payment, TokenId, TxHash, fee_ceiling};
use crate::id::{Address, Epoch};
use crate::journal::{JournalParams, Nullifier, Right, RightKey, TagKey};
use crate::zk::Identity;

/// The gas fee `GasStation` quotes in these tests, whatever the operation.
const GAS_FEE: u64 = 10u64.pow(17);

/// `DirectSettlement`, as far as registering an identity reads it: the
/// registry it names is `SubscriberRegistryV2`, whose domain is version 2.
fn answer_direct_settlement(rpc: &mut MockRpc, wallet: Address) {
    let direct = Address([0xd1; 20]);
    let registry = addr(testing::REGISTRY_V2);
    rpc.answer(
        JOURNAL_SETTLEMENT,
        &IJournalSettlement::directCall {},
        &alloy(direct),
    );
    rpc.answer(
        JOURNAL_SETTLEMENT,
        &IJournalSettlement::switchWindowCall {},
        &197u64,
    );
    rpc.answer(
        direct,
        &IDirectSettlement::subscribersCall {},
        &alloy(registry),
    );
    rpc.answer(
        direct,
        &IDirectSettlement::clockCall {},
        &alloy(Address([0xd3; 20])),
    );
    rpc.answer(
        direct,
        &IDirectSettlement::verifiersCall {},
        &alloy(Address([0xd4; 20])),
    );
    rpc.answer(
        registry,
        &IEip712::eip712DomainCall {},
        &IEip712::eip712DomainReturn {
            fields: FixedBytes([0x0f]),
            name: "SingulaSubscriberRegistry".into(),
            version: "2".into(),
            chainId: U256::from(testing::CHAIN_ID),
            verifyingContract: alloy(registry),
            salt: FixedBytes::ZERO,
            extensions: Vec::new(),
        },
    );
    rpc.answer(
        registry,
        &IEip712::noncesCall {
            owner: alloy(wallet),
        },
        &U256::ZERO,
    );
}

/// A Control Plane, and a chain that knows about it, its node and `wallet`.
async fn setup(wallet: Address) -> (MockCp, ControlPlaneClient, Chain<MockRpc>) {
    let (cp, client, rpc) = setup_rpc(wallet).await;
    let chain = Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
        .await
        .expect("connects");
    (cp, client, chain)
}

/// As [`setup`], the chain not connected to yet, for a test to add to.
async fn setup_rpc(wallet: Address) -> (MockCp, ControlPlaneClient, MockRpc) {
    let cp = MockCp::new();
    let client = cp.serve().await;
    let node_signer = crate::eth::address_of(cp.state().node_signer.verifying_key());

    let mut rpc = MockRpc::sepolia();
    let stars = addr("0xced082443d1787e8014d2747f463ff9f2888447c");
    rpc.answer(
        stars,
        &IStarRegistry::getStarCall {
            starId: U256::from(NODE.0),
        },
        &IStarRegistry::StarInfo {
            owner: alloy(wallet),
            signer: alloy(node_signer),
            role: 1,
            registerEpoch: 1,
        },
    );
    for (name, contract) in [
        ("SingulaSubscriberRegistry", testing::REGISTRY),
        ("SingulaSubscription", testing::NFT),
        ("Singula USDC", testing::USDC),
        ("SingulaGovernor", testing::GOVERNOR),
    ] {
        rpc.answer(
            addr(contract),
            &IEip712::eip712DomainCall {},
            &IEip712::eip712DomainReturn {
                fields: FixedBytes([0x0f]),
                name: name.into(),
                version: "1".into(),
                chainId: U256::from(testing::CHAIN_ID),
                verifyingContract: alloy(addr(contract)),
                salt: FixedBytes::ZERO,
                extensions: Vec::new(),
            },
        );
        rpc.answer(
            addr(contract),
            &IEip712::noncesCall {
                owner: alloy(wallet),
            },
            &U256::ZERO,
        );
    }
    answer_direct_settlement(&mut rpc, wallet);
    let nft = addr(testing::NFT);
    rpc.answer(
        nft,
        &ISubscriptionNFT::mintNoncesCall {
            wallet: alloy(wallet),
        },
        &U256::ZERO,
    );
    answer_prices(&mut rpc, nft);
    answer_gas_fees(&mut rpc);
    rpc.answer(
        addr(testing::STATION),
        &IGasStation::noncesCall {
            signer: alloy(wallet),
        },
        &U256::ZERO,
    );
    answer_the_control_planes(&mut rpc, &cp);
    let mut governor_name = [0u8; 32];
    governor_name[..16].copy_from_slice(b"ProtocolGovernor");
    rpc.answer(
        Network::ARBITRUM_SEPOLIA.directory,
        &ISingulaProtocol::contractForCall {
            name: FixedBytes(governor_name),
        },
        &alloy(addr(testing::GOVERNOR)),
    );
    (cp, client, rpc)
}

/// `GAS_FEE` for every purchase the tests make.
fn answer_gas_fees(rpc: &mut MockRpc) {
    for (op, k) in [
        (&b"MINT"[..], 1u8),
        (b"MINT", 3),
        (b"MINT", 6),
        (b"ADD_SLOTS", 2),
    ] {
        let mut name = [0u8; 32];
        name[..op.len()].copy_from_slice(op);
        rpc.answer(
            addr(testing::STATION),
            &IGasStation::gasFeeCall {
                op: FixedBytes(name),
                k: U256::from(k),
            },
            &U256::from(GAS_FEE),
        );
    }
}

/// What the subscription contract quotes: a price, a discounted purchase of
/// three slots, and two slots added to Orbit 11.
fn answer_prices(rpc: &mut MockRpc, nft: Address) {
    rpc.answer(
        nft,
        &ISubscriptionNFT::priceUSDCCall {},
        &U256::from(10u64.pow(19)),
    );
    // A discounted price, unlike three times the one above: what the wallet
    // signs is the contract's own figure for the purchase.
    rpc.answer(
        nft,
        &ISubscriptionNFT::mintCostCall { slots: 3 },
        &U256::from(27 * 10u128.pow(18)),
    );
    rpc.answer(
        nft,
        &ISubscriptionNFT::addSlotsCostCall {
            tokenId: U256::from(11),
            extra: 2,
        },
        &U256::from(10u64.pow(19)),
    );
}

/// A purchase of three slots is signed at the contract's discounted price for
/// it, not three full prices, with the gas fee and its room on top.
fn assert_signed_the_quoted_price(cp: &MockCp) {
    assert_eq!(
        cp.state().mint_ceilings,
        [U256::from(
            27 * 10u128.pow(18) + fee_ceiling(u128::from(GAS_FEE))
        )]
    );
}

/// The test federation's Control Planes in `StarRegistry`: created in
/// block 2 and made Control Planes, read from block 0.
fn answer_the_control_planes(rpc: &mut MockRpc, cp: &MockCp) {
    use alloy_sol_types::SolEvent as _;
    let emit = |rpc: &mut MockRpc, at: Address, block: u64, data: alloy_primitives::LogData| {
        let topics = data.topics().iter().map(|t| t.0).collect();
        rpc.emit(at, block, topics, data.data.to_vec());
    };
    for name in ["starRegistryFromBlock", "subscriberRegistryFromBlock"] {
        let mut key = [0u8; 32];
        key[..name.len()].copy_from_slice(name.as_bytes());
        rpc.answer(
            Network::ARBITRUM_SEPOLIA.directory,
            &ISingulaProtocol::paramCall {
                name: FixedBytes(key),
            },
            &U256::ZERO,
        );
    }
    let stars = addr("0xced082443d1787e8014d2747f463ff9f2888447c");
    let members = cp.state().ledger.members();
    for (id, signer) in &members {
        let created = IStarRegistry::StarRegistered {
            starId: U256::from(id.0),
            owner: alloy(addr("0x00000000000000000000000000000000000000ee")),
            signer: alloy(*signer),
        };
        emit(rpc, stars, 2, created.encode_log_data());
        let promoted = IStarRegistry::RoleForced {
            starId: U256::from(id.0),
            oldRole: 1,
            newRole: 2,
            withSlashing: false,
        };
        emit(rpc, stars, 2, promoted.encode_log_data());
        rpc.answer(
            stars,
            &IStarRegistry::getStarCall {
                starId: U256::from(id.0),
            },
            &IStarRegistry::StarInfo {
                owner: alloy(addr("0x00000000000000000000000000000000000000ee")),
                signer: alloy(*signer),
                role: 2,
                registerEpoch: 1,
            },
        );
    }
}

/// The journal's parameters on the test chain.
fn params() -> JournalParams {
    JournalParams::new(testing::CHAIN_ID, crate::chain::testing::JOURNAL_SETTLEMENT)
}

/// A right for window `w`, with its keys. The test Control
/// Plane checks the keys' signatures and tags, not the proof.
fn right_for(nullifier: u8, w: u64) -> (Right, Arc<RightKey>, TagKey) {
    let key = RightKey::derive(&[nullifier; 32], params(), Epoch(w));
    let tag_key = TagKey::for_window(&[nullifier; 32], params(), Epoch(w));
    let right = Right::new(
        Epoch(w),
        Nullifier([nullifier; 32]),
        [0; 32],
        key.public_key(),
        tag_key.commit(),
        [[0; 32]; 8],
    );
    (right, Arc::new(key), tag_key)
}

/// A right of today, with its keys.
fn right(nullifier: u8) -> (Right, Arc<RightKey>, TagKey) {
    right_for(nullifier, window())
}

/// The test identity.
fn member() -> Identity {
    Identity::from_secret("0x08207bd92786697f8bed5caf78eda4d3b78fbc3326eb624744b966e7f94f5f59")
        .expect("a secret")
}

#[tokio::test]
async fn lists_what_the_control_plane_serves() {
    let (_, cp, _) = setup(Address([1; 20])).await;
    let nodes = cp.list_nodes().await.expect("answers");
    assert_eq!(
        (nodes[0].star, nodes[0].country.map(|c| c.to_string())),
        (NODE, Some("DE".to_owned()))
    );
    assert_eq!(cp.list_countries().await.expect("answers")[0].nodes, 1);
    assert!(cp.health().await.expect("answers").healthy);
    assert_eq!(cp.network_info().await.expect("answers").chain_id, 421_614);
}

#[tokio::test]
async fn refuses_credentials_from_a_node_other_than_the_registered_one() {
    let wallet = LocalWallet::random();
    let (cp_state, cp, chain) = setup(wallet.address()).await;
    // The relaying Control Plane swaps in a node key of its own.
    cp_state.state().node_signer = crate::eth::random_key();
    let (right, key, _) = right(5);
    let result = cp
        .open_session(&chain, SessionRequest::on_right(right, key, params()))
        .await;
    assert!(
        matches!(result, Err(ClientError::Open(crate::OpenError::WrongNode))),
        "{result:?}"
    );
}

#[tokio::test]
async fn signs_in_to_read_its_subscription() {
    let wallet = LocalWallet::random();
    let (_, cp, _) = setup(wallet.address()).await;
    let auth = WalletAuth::sign(&wallet, CP).await.expect("signs");

    let subscription = cp.subscription(&auth).await.expect("signs in");
    assert_eq!(
        (subscription.active, subscription.token),
        (true, Some(TokenId(11)))
    );
}

#[tokio::test]
async fn refuses_a_sign_in_for_another_control_plane() {
    let wallet = LocalWallet::random();
    let (_, cp, _) = setup(wallet.address()).await;
    let auth = WalletAuth::sign(&wallet, crate::StarId(9))
        .await
        .expect("signs");
    assert!(matches!(
        cp.subscription(&auth).await,
        Err(ClientError::Mismatch(_))
    ));
}

#[tokio::test]
async fn relays_registration_activation_mint_and_faucet() {
    let wallet = LocalWallet::random();
    let (cp_state, cp, chain) = setup(wallet.address()).await;
    let auth = WalletAuth::sign(&wallet, CP).await.expect("signs");
    let tx: TxHash = TX.parse().expect("a hash");

    let identity = member();
    let registered = cp
        .register_commitment(
            &chain,
            &wallet,
            &auth,
            TokenId(11),
            &[identity.commitment()],
        )
        .await;
    assert_eq!(registered.expect("relayed"), tx);
    // An Orbit with two slots joins with two identities.
    let second = identity.for_slot(1);
    let activated = cp
        .activate(
            &chain,
            &wallet,
            &auth,
            TokenId(11),
            &[identity.commitment(), second.commitment()],
        )
        .await
        .expect("relayed");
    assert_eq!(activated.tx, tx);
    assert_eq!(
        cp_state.state().joined,
        [
            identity.commitment().to_be_bytes(),
            second.commitment().to_be_bytes()
        ],
        "joined on activation"
    );
    cp.activate(&chain, &wallet, &auth, TokenId(12), &[])
        .await
        .expect("relayed without joining");
    assert_eq!(cp_state.state().joined.len(), 2);
    assert!(matches!(
        cp.mint(&chain, &wallet, &auth, Payment::Usdc, 6).await,
        Err(ClientError::Mismatch(_))
    ));
    let minted = cp
        .mint(&chain, &wallet, &auth, Payment::Usdc, 3)
        .await
        .expect("relayed");
    assert_eq!(minted.token, TokenId(12));
    assert_signed_the_quoted_price(&cp_state);
    let funded = cp
        .faucet(&chain, &wallet, &auth, 100 * 10u128.pow(18))
        .await
        .expect("relayed");
    assert_eq!(funded, tx);
    // Two more slots for Orbit 11, with the identities of slots 2 and 3.
    let added = cp
        .add_slots(
            &chain,
            &wallet,
            &auth,
            TokenId(11),
            2,
            &[
                identity.for_slot(2).commitment(),
                identity.for_slot(3).commitment(),
            ],
        )
        .await
        .expect("relayed");
    assert_eq!(added, tx);
    assert_eq!(cp_state.state().joined.len(), 4);

    assert_eq!(
        cp_state.state().relayed,
        [
            "register",
            "activate",
            "activate",
            "mint",
            "faucet",
            "add_slots"
        ]
    );
}

#[tokio::test]
async fn relays_governance_signed_by_the_wallet() {
    let wallet = LocalWallet::random();
    let (cp_state, cp, chain) = setup(wallet.address()).await;
    let tx: TxHash = TX.parse().expect("a hash");

    let propose = GovernanceAction::Propose {
        parameter: "accessQuotaPerEpoch".into(),
        value: 30,
        title: "More openings".into(),
        text: "Phones reconnect a lot".into(),
    };
    let proposed = cp
        .governance(&chain, &wallet, &Participant::Subscriber, &propose)
        .await
        .expect("relayed");
    assert_eq!(proposed, tx);
    let vote = GovernanceAction::Vote {
        proposal: 1,
        vote: Vote::For,
        reason: "as proposed".into(),
    };
    let stars = Participant::Stars(vec![NODE]);
    cp.governance(&chain, &wallet, &stars, &vote)
        .await
        .expect("relayed");

    let s = cp_state.state();
    assert_eq!(s.relayed, ["governance", "governance"]);
    let p =
        IProtocolGovernor::proposeAsSubscriberCall::abi_decode(&s.governed[0]).expect("a proposal");
    assert_eq!(&p.key.0[..19], b"accessQuotaPerEpoch");
    assert_eq!(p.value, U256::from(30));
    assert_eq!(p.text, "Phones reconnect a lot");
    let v = IProtocolGovernor::voteAsStarCall::abi_decode(&s.governed[1]).expect("a vote");
    assert_eq!(v.starIds, [U256::from(NODE.0)]);
    assert_eq!(v.choice, U256::from(1));
}

#[tokio::test]
async fn refuses_to_relay_for_a_wallet_other_than_the_signed_in_one() {
    let wallet = LocalWallet::random();
    let (_, cp, chain) = setup(wallet.address()).await;
    let auth = WalletAuth::sign(&LocalWallet::random(), CP)
        .await
        .expect("signs");
    let result = cp.activate(&chain, &wallet, &auth, TokenId(11), &[]).await;
    assert!(
        matches!(result, Err(ClientError::Mismatch(_))),
        "{result:?}"
    );
}

#[tokio::test]
async fn refuses_an_endpoint_that_changes_what_the_url_means() {
    use std::net::IpAddr;

    use crate::chain::ControlPlane;
    use crate::id::UnixTime;

    let cp = |host: &str| ControlPlane {
        star: CP,
        host: host.to_owned(),
        port: None,
        updated_at: UnixTime(0),
        reality_key: None,
    };
    let here = [IpAddr::from([127, 0, 0, 1])];
    assert!(ControlPlaneClient::new(&cp("cp.example")).is_ok());
    assert!(ControlPlaneClient::at(&cp("cp.example"), &here).is_ok());
    for host in [
        "",
        "cp.example/path",
        "user@cp.example",
        "cp.example?q",
        "cp example",
    ] {
        assert!(
            matches!(
                ControlPlaneClient::new(&cp(host)),
                Err(ClientError::Endpoint)
            ),
            "{host:?}"
        );
        assert!(
            matches!(
                ControlPlaneClient::at(&cp(host), &here),
                Err(ClientError::Endpoint)
            ),
            "{host:?}"
        );
    }
    assert!(
        matches!(
            ControlPlaneClient::at(&cp("cp.example"), &[]),
            Err(ClientError::Endpoint)
        ),
        "an address is needed to connect to"
    );
}

#[tokio::test]
async fn reaches_a_control_plane_through_a_transport_the_application_gives() {
    let port = MockCp::new().listen().await;
    // The application's tunnel, played by a plain connection.
    let cp = ControlPlaneClient::through(CP, move || {
        tokio::net::TcpStream::connect(("127.0.0.1", port))
    });
    assert!(cp.health().await.expect("answers").healthy);
}

// ── Sessions ───────────────────────────────────────────────────────────────

mod session {
    use std::sync::Arc;

    use super::*;
    use crate::client::testing::{Acks, ManualTime, window_start};
    use crate::client::{PingRequest, TimeSource as _};
    use crate::id::{SessionId, StarId, UnixTime};
    use crate::journal::{BLOCK_SECONDS, CloseReason, Ping, SessionStatus};

    /// A session opened on a right of today, its keys, and the Control
    /// Plane's clock at the start of block 3.
    async fn opened(
        mock: &MockCp,
        cp: &ControlPlaneClient,
        chain: &Chain<MockRpc>,
    ) -> (SessionId, Right, Arc<RightKey>, TagKey, ManualTime) {
        let time = ManualTime::at(UnixTime(at(3, 0)));
        mock.state().clock = Some(time.clone());
        let (right, key, tag_key) = right(5);
        let session = cp
            .open_session(
                chain,
                SessionRequest::on_right(right.clone(), Arc::clone(&key), params()),
            )
            .await
            .expect("opens");
        (session.id().clone(), right, key, tag_key, time)
    }

    /// Today's start plus `blocks` blocks and `seconds`.
    fn at(blocks: i64, seconds: i64) -> i64 {
        window_start(Epoch(window()))
            + blocks * i64::try_from(BLOCK_SECONDS).expect("small")
            + seconds
    }

    /// The ping at `time` of the session's blocks `first..=last`, under
    /// `right`, naming `cp`.
    fn ping(
        (right, key, tag_key): (&Right, &RightKey, &TagKey),
        session: &SessionId,
        cp: StarId,
        blocks: std::ops::RangeInclusive<u16>,
        time: i64,
    ) -> PingRequest {
        let ping = Ping::new(
            right.window,
            right.id(),
            NODE,
            cp,
            tag_key.tags(blocks).expect("in the window"),
            tag_key.time_hash(UnixTime(time)),
        );
        PingRequest::new(
            key.sign_ping(params(), ping),
            UnixTime(time),
            session.clone(),
        )
    }

    #[tokio::test]
    async fn opens_a_session_on_a_right() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, chain) = setup(wallet).await;
        let (right, key, _) = right(5);
        let session = cp
            .open_session(&chain, SessionRequest::on_right(right, key, params()))
            .await
            .expect("the right opens a session");
        let tunnel = TunnelSettings::decode(session.credentials()).expect("decodes");
        assert_eq!(tunnel.address, NODE_ADDRESS);
        assert_eq!(session.admitted_by(), CP);
        assert_eq!(mock.state().ledger.opened, 1);
    }

    #[tokio::test]
    async fn refuses_a_challenge_naming_another_control_plane() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, chain) = setup(wallet).await;
        mock.state().ledger.challenge_names = Some(StarId(99));
        let (right, key, _) = right(5);
        let result = cp
            .open_session(&chain, SessionRequest::on_right(right, key, params()))
            .await;
        assert!(
            matches!(result, Err(ClientError::Untrusted(_))),
            "{result:?}"
        );
        assert_eq!(mock.state().ledger.opened, 0, "nothing was signed for it");
    }

    #[tokio::test]
    async fn a_right_carries_one_session_until_its_client_ends_it() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, chain) = setup(wallet).await;
        let (session, right, key, tag_key, time) = opened(&mock, &cp, &chain).await;
        let open = || {
            let request = SessionRequest::on_right(right.clone(), Arc::clone(&key), params());
            cp.open_session(&chain, request)
        };
        let second = open().await;
        assert!(matches!(second, Err(ClientError::RightInUse)), "{second:?}");

        // Another key ends nothing.
        let (_, strangers, _) = right_for(9, window());
        let refused = cp.end_session(params(), &strangers, &session).await;
        assert!(
            matches!(refused, Err(ClientError::Refused { .. })),
            "{refused:?}"
        );
        assert_eq!(
            cp.session_status(&session).await.expect("answers"),
            SessionStatus::Open
        );

        cp.end_session(params(), &key, &session)
            .await
            .expect("ends");
        assert_eq!(
            cp.session_status(&session).await.expect("answers"),
            SessionStatus::Closed(CloseReason::ClientEnded)
        );
        cp.end_session(params(), &key, &session)
            .await
            .expect("is over already");
        let late = ping((&right, &key, &tag_key), &session, CP, 3..=3, time.now().0)
            .with_tag_key(tag_key.clone());
        let late = cp.ping(&chain, params(), &late).await;
        assert!(matches!(late, Err(ClientError::Refused { .. })), "{late:?}");

        open().await.expect("the right is free");
        mock.state().ledger.openings_allowed = false;
        let (right, key, _) = right_for(8, window());
        let limited = cp
            .open_session(&chain, SessionRequest::on_right(right, key, params()))
            .await;
        assert!(
            matches!(limited, Err(ClientError::RateLimited)),
            "{limited:?}"
        );
    }

    #[tokio::test]
    async fn a_block_is_acknowledged_by_its_control_planes_signer() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, chain) = setup(wallet).await;
        let (session, right, key, tag_key, time) = opened(&mock, &cp, &chain).await;
        let keys = (&right, &*key, &tag_key);

        // The first ping opens block 3 and completes none.
        let first = ping(keys, &session, CP, 3..=3, at(3, 0)).with_tag_key(tag_key.clone());
        let answer = cp.ping(&chain, params(), &first).await.expect("taken");
        assert!(answer.is_none(), "{answer:?}");

        // Once block 3 is over, the next ping completes it.
        time.set(UnixTime(at(4, 10)));
        let second = ping(keys, &session, CP, 3..=4, at(4, 10));
        let ack = cp
            .ping(&chain, params(), &second)
            .await
            .expect("taken")
            .expect("acknowledged");
        assert!(ack.acknowledges(&second.ping.ping));
        assert_eq!((ack.cp, ack.acked.len()), (CP, 1));

        // Refused, or answered with a lie, the next block is no
        // acknowledgement.
        time.set(UnixTime(at(5, 10)));
        mock.state().ledger.acks = Acks::Refused;
        let third = ping(keys, &session, CP, 3..=5, at(5, 10));
        let result = cp.ping(&chain, params(), &third).await;
        assert!(
            matches!(result, Err(ClientError::Refused { .. })),
            "{result:?}"
        );
        for (blocks, lie) in [(6, Acks::Forged), (7, Acks::OtherPing)] {
            time.set(UnixTime(at(blocks, 10)));
            mock.state().ledger.acks = lie;
            let next = ping(
                keys,
                &session,
                CP,
                3..=u16::try_from(blocks).expect("small"),
                at(blocks, 10),
            );
            let result = cp.ping(&chain, params(), &next).await;
            assert!(
                matches!(result, Err(ClientError::Untrusted(_))),
                "{lie:?}: {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_ping_naming_another_control_plane_is_refused() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, chain) = setup(wallet).await;
        let (session, right, key, tag_key, _) = opened(&mock, &cp, &chain).await;
        let other = ping(
            (&right, &key, &tag_key),
            &session,
            StarId(9),
            3..=3,
            at(3, 0),
        )
        .with_tag_key(tag_key.clone());
        let result = cp.ping(&chain, params(), &other).await;
        assert!(
            matches!(result, Err(ClientError::Refused { .. })),
            "{result:?}"
        );
        assert!(mock.state().ledger.pings.is_empty());
    }

    #[tokio::test]
    async fn a_new_windows_right_travels_with_its_first_ping() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, chain) = setup(wallet).await;
        let (session, ..) = opened(&mock, &cp, &chain).await;
        let (tomorrow, next_key, next_tags) = right_for(6, window() + 1);
        let midnight = window_start(Epoch(window() + 1));
        mock.state()
            .clock
            .as_ref()
            .expect("a clock")
            .set(UnixTime(midnight + 5));
        let first = ping(
            (&tomorrow, &next_key, &next_tags),
            &session,
            CP,
            0..=0,
            midnight + 5,
        )
        .with_tag_key(next_tags.clone());

        let refused = cp.ping(&chain, params(), &first).await;
        assert!(
            matches!(refused, Err(ClientError::Refused { .. })),
            "an unknown right's ping: {refused:?}"
        );
        let with_right = first.with_right(tomorrow);
        cp.ping(&chain, params(), &with_right)
            .await
            .expect("taken with its right");
        let s = mock.state();
        let taken = s.ledger.pings.last().expect("taken");
        assert!(taken.with_right, "{taken:?}");
        assert_eq!(taken.session_uuid, session.to_string(), "the same session");
    }

    #[tokio::test]
    async fn says_why_a_session_closed() {
        let wallet = LocalWallet::random().address();
        let (mock, cp, _) = setup(wallet).await;
        let open: SessionId = "8f14e45f-ceea-467f-a8d5-000000000001"
            .parse()
            .expect("an id");
        let closed: SessionId = "8f14e45f-ceea-467f-a8d5-000000000002"
            .parse()
            .expect("an id");
        let unknown: SessionId = "8f14e45f-ceea-467f-a8d5-000000000003"
            .parse()
            .expect("an id");
        {
            let mut s = mock.state();
            s.ledger
                .statuses
                .insert(open.to_string(), (1, String::new()));
            s.ledger
                .statuses
                .insert(closed.to_string(), (2, "node_not_growing".into()));
        }
        assert_eq!(
            cp.session_status(&open).await.expect("answers"),
            SessionStatus::Open
        );
        assert_eq!(
            cp.session_status(&closed).await.expect("answers"),
            SessionStatus::Closed(CloseReason::NodeNotGrowing)
        );
        assert_eq!(
            cp.session_status(&unknown).await.expect("answers"),
            SessionStatus::Unknown
        );
    }
}

mod connect;
