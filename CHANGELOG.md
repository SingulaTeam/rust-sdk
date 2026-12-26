# Changelog

All notable changes to this crate are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.6.2] - 2026-12-26

A session opens faster. What it reads from the chain took some forty requests,
one after another; now it takes about ten, those that do not depend on one
another at once, and none but one if it was prepared for.

### Added

- `Singula::prepare`: reads what the day's rights are proved by and proves
  them, ahead of `connect`. Call it when the application starts.
- `Chain::offers`: the ways a wallet can pay for an Orbit, in one request; and
  `Chain::stars`: several Stars in one.

### Changed

- Reads of the chain that go together are made in one `eth_call`, through
  `Multicall3`; on a chain without it, one by one as before.
- What rights for a day are proved by is read once a day.
- A slot's right is kept in the `Store` for its day, as a secret, so a restart
  does not prove it again.
- The record of a node asked for by name is read while the node answers.

### Fixed

- Slots added to an Orbit carry sessions at once. A client that had connected
  before that day did not see them until the next one, or a restart.

## [0.6.1] - 2026-12-26

### Fixed

- `Connection::close_within` with a zero limit, called as soon as a session
  ends as `Unacknowledged`, always closes it without a message. The SDK began
  to tell the Control Plane along with the event, so one could go first.

## [0.6.0] - 2026-12-26

Every session runs on a right proved anonymously. Rights an Orbit's owner
granted to a device key are gone from the protocol, and from here with them:
a slot needs an identity in the subscriber registry
(`ControlPlaneClient::register_commitment`) to carry a session.

A session ends the moment its client is done with it, and its slot is free for
the next at once. A right carries one session at a time, at any Control Plane.
Needs Control Planes that speak this version of the protocol.

### Added

- `ControlPlaneClient::end_session`, and what it signs: `RightKey::sign_end`
  and `journal::end_digest`. `Connection::close`, dropping a `Connection`, and
  a session the client gives up on all end it at its Control Plane; `connect`
  waits for a slot whose session is ending.
- `Connection::close_within`: ends a session telling its Control Plane for a
  limited time, or not at all, for a session opened through a tunnel that is
  going or gone.
- `ConnectOptions::pings_paused`, `Connection::pause_pings` and
  `Connection::resume_pings`: for an application that sends every ping through
  the session's tunnel, and none while it is down.
- `ClientError::RightInUse`: a right has a live session on another device.
  `connect` tries the subscription's other slots first.
  `ClientError::RateLimited`: too many sessions opened in a row.
- `CloseReason::ClientEnded` and `CloseReason::RightInUse`.
- `client::PING_EVERY`: a session pings every 20 seconds.

### Changed

- A block is acknowledged once it is over if a ping came in it. A connection
  ends as `Unacknowledged` after 6 minutes without an acknowledgement, or when
  its Control Plane knows of the session no more.
- One ping takes at most 10 seconds, and one that failed is followed by the
  next in 5. The first goes as soon as the session opens, unless the
  application pauses the pings.
- Past midnight a session keeps pinging on the old right while the new one is
  proved.
- `Connection::close` returns a future that need not be awaited for the session
  to end.

### Breaking

- `Chain::ack_lag`, `Chain::block_gap`, `chain::ACK_LAG_DEFAULT` and
  `chain::BLOCK_GAP_DEFAULT` are gone: these are no longer parameters of the
  network.

- `client::Access` and `ConnectOptions::access` are gone: `connect` always
  proves the right. `Singula::slots` takes the wallet only.
  `ClientError::NoWalletSlot` and `TypedData::wallet_grant` are gone.
- `journal::Right` is the proved right itself, a struct in the place of
  `AnonRight`; `Right::id` takes no parameters. `WalletRight`, `wallet_id`,
  `wallet_key_digest`, `TagKey::for_grant` and `Identity::grant_tag_key` are
  gone.
- `JournalParams::new` takes the chain id and the settlement contract, and
  `JournalParams::protocol` is gone.
- Records a store kept under `wallet-grant/` are no longer read.

### Fixed

- A `Singula` used with two wallets keeps their slots apart. It named a slot
  by its number alone, so one wallet's session or right for the day stood in
  for the other's.

## [0.5.1] - 2026-12-16

### Fixed

- `ControlPlaneClient::register_commitment` registers into the registry
  `DirectSettlement` names (`SubscriberRegistryV2`, signing domain version
  2), the one rights are proven against. It signed for the previous
  registry, where an identity joined no tree a right is proven against. Needs
  a Control Plane that relays to the same registry.

## [0.5.0] - 2026-12-15

Sessions settle directly on chain, five minutes at a time, through the
`DirectSettlement` contract that `JournalSettlement` names. A session pings
the tags of its five-minute blocks; its Control Plane acknowledges each block
it saw whole, and every block pinged over is paid, whether traffic flowed or
not. Rights are proved with the SingulaRight circuit against a subscriber tree
whose leaves carry each slot's term. The day records, the Semaphore circuit,
traffic counts and signed session ends of earlier releases are gone: this
release speaks only to Control Planes that settle directly.

### Breaking

- Right keys are P-256 (scheme 2): `journal::RightKey` signs with `s` in the
  lower half of the order, and `journal::PublicKey` replaces
  `RightPublicKey`. `KeyScheme`, `RightPublicKey` and `RightSignature` are
  gone.
- Records: anonymous right kind 9 (`window ‖ nullifier ‖ root ‖ x ‖ y ‖
  tagCommit ‖ proof`), wallet right 10 (the Orbit owner's grant, with the
  slot's tag commitment), ping 11 (the tags of the session's blocks and a
  time hash) and acknowledgement 12 (the tags acknowledged). `Ping` names no
  session and counts no seconds; `Ack` carries `acked` in place of `total`.
- A wallet right is a grant: `TypedData::wallet_grant` replaces
  `TypedData::wallet_key`, and the grant reaches the end of the Orbit's term.
  Delegations kept by an earlier release are not read; the wallet signs once
  more per slot.
- `zk::Prover` proves a right with the SingulaRight circuit (trees of depth
  32) from a `Claim` and the slot's `Term`, and loads the bundled proving key
  (`Prover::new`) or another the chain names (`Prover::with_key`).
  `Identity::right_key` returns a P-256 key. `AccessProof` and the Semaphore
  circuit are gone.
- `chain`: `ChainHistory`, `subscriber_commitments`, `subscriber_group`,
  `circuit_version` and `ChainError::History` are gone, and with them the
  journal's `History`, `HistoryError`, `Event`, `WindowTree`, `TreeMembers`
  and `WalletSlot`.
- `client::Singula::new` takes the chain and the store; the prover is made
  when a right needs one. `connect` takes no traffic meter, and
  `TrafficMeter` and `Traffic` are gone. `Singula::identities` is gone.
- `SessionRequest::on_right` takes the right, its key and the journal's
  parameters, and the session needs no other key: `end_session` is gone, and
  a session ends when its pings stop.
- `ControlPlaneClient::ping` takes a `PingRequest`: the signed ping, its
  time, the session, and the right's tag key and right when they travel.
- `Event::Acknowledged` carries the blocks acknowledged so far and the
  acknowledgement. `Timing` has `ping_every` only, the most between pings;
  a connection pings every third of the network's block gap.
- `SessionStatus::Open` carries nothing. `CloseReason::Idle`,
  `CloseReason::PingsNotGrowing` and `CloseReason::Overlap` are gone: a
  Control Plane no longer closes a session for its traffic, and another
  device's session on the same slot stops this one's acknowledgements
  instead of closing it.
- The crate root's `CheckpointKey`, `Ending` and their signatures are gone.
- `proto/client.proto`: `SessionEnd`, `SessionEndResult`,
  `SessionRequest.checkpoint_public_key`, `LedgerPing.bytes_up` and
  `bytes_down`, and `LedgerSessionStatus.total` and `last` are gone; their
  field numbers are reserved.

### Added

- `journal::TagKey` and `Tags`, `BLOCK_SECONDS` and `BLOCKS`.
- `zk::Claim`, `Term`, `ZkeyError` and `Prover::key_hash`.
- `chain::DirectSettlement`, `Registration`, `SubscriberLeaves`,
  `BLOCK_GAP_DEFAULT`, and `Chain::direct_settlement`, `window_end`,
  `proving_key_hash`, `block_gap`, `subscriber_leaves` and `registrations`.
- `Identity::tag_key` and `grant_tag_key`.
- `client::PROVING_KEYS`, `Singula::with_proving_keys` and
  `ClientError::ProvingKey`: a proving key the crate does not carry is
  downloaded once, checked against the hash the chain names, and kept.
- The subscriber tree is kept in the `Store` and grown only by the leaves
  added since.
- `Singula::slots`: how many of a wallet's slots can carry a session now.
- `CloseReason::TrafficLimit`: a node closes a session that keeps over the
  network's sustained rate for longer than it allows.

### Changed

- A session that ends with its blocks unacknowledged
  (`EndReason::Unacknowledged`, or `CloseReason::NodeNotGrowing`) marks its
  slot busy for the day, so the next connection tries the other slots
  first: another device's session on the slot stops this one's
  acknowledgements rather than closing it.

### Fixed

- A node that says why it refused a request only in the error's data —
  "invalid params" with "Block range too large" beside it — had its log
  queries fail instead of asked again over less: `RpcError::Node` now
  carries the data's text after the message.

### Removed

- The `ed25519-dalek` dependency.

## [0.4.0] - 2026-12-07

Right keys are Ed25519, and every key and signature in a record names its
scheme, so a later scheme is a new value rather than a new format. Control
Planes released with it read both formats; earlier ones do not
read this release's records.

### Breaking

- `RightKey` is an Ed25519 key. `public_key()` returns a
  `journal::RightPublicKey`, `derive` and `from_secret_bytes` no longer
  fail, and `RightKeyError` is gone. The derivation is
  `HKDF-SHA256(salt "singula-right-key-v2")` over the chain, domain and
  window, with no counter: every 32 bytes are a key.
- `AnonRight::key`, `WalletRight::key`, `Right::key()` and
  `Claim::Right::key` are a `RightPublicKey`; `right_message`,
  `wallet_key_digest` and `TypedData::wallet_key` take one.
- `SignedPing` holds a `RightSignature` in place of `r` and `s`;
  `SignedPing::new` takes one.
- Records: anonymous right kind 6, wallet right 7, ping 8, each key written
  `u8 scheme ‖ key` and each ping signature `u8 scheme ‖ signature`.
- The proof binds the key as `keccak256("singula-right-v2" ‖ scope ‖
  scheme ‖ key) >> 8`. A wallet delegation is `WalletKey(uint64 tokenId,
  uint32 slot, uint8 keyScheme, bytes key, uint64 notAfter)`.
- A wallet delegation kept by an earlier release is of a P-256 key: it is
  not read back, and the slot is delegated again, so the wallet signs once
  more per slot.

### Added

- `journal::KeyScheme`, `RightPublicKey` and `RightSignature`.

### Removed

- The `p256` dependency.

## [0.3.1] - 2026-12-07

### Security

- `serde_json` 1.0.154 → 1.0.157 (RUSTSEC-2026-0649).

### Changed

- `proto/client.proto` matches the Control Plane's again. The messages of
  wallet sessions (`TrafficCheckpoint`, `NonceUpdate`,
  `RenewSessionRequest`, `RenewSessionResult`) and the `challenge_nonce` and
  `report_to_star_id` fields of `SessionCredentials` are gone from the
  generated code; their field numbers are reserved. Nothing in the SDK sent
  or read them.

## [0.3.0] - 2026-12-07

The shared journal now settles through the `JournalSettlement` contract,
which the directory names. Rights are built against the chain's history,
the session's Control Plane acknowledges each ping, and slots without a
commitment take wallet rights. Control Planes from before this release do
not speak it, and this release does not speak to them.

### Security

- `curve25519-dalek` 4.1.3 → 4.2.0 (RUSTSEC-2026-0620), through
  `ed25519-dalek` and `x25519-dalek`: its AVX-512 backend, which nightly
  builds selected on their own, is now used only when asked for by name.

### Breaking

- A right is a `journal::Right`, of either kind: `Right::Anon(AnonRight)`,
  a Semaphore proof at a position of the chain's history, or
  `Right::Wallet(WalletRight)`. Pings name it by `Right::id`.
- `Ping::new` takes the right's id and the Control Plane the session was
  opened at. `JournalParams::new` takes the settlement contract and the
  directory, and `Chain::journal_params` returns a `Result`: it is
  `ChainError::NotDeployed` where the directory names no settlement.
- `ControlPlaneClient::ping` takes the chain and returns the Control
  Plane's checked acknowledgement, `Option<Ack>`: `None` when the ping is
  for another Control Plane's session, which it passes on unacknowledged.
  An acknowledgement whose signer is not the Control Plane's, as
  `StarRegistry` records it, is `ClientError::Untrusted`.
- `Event::Pinged` is now `Event::Acknowledged { total, ack }`.
  `EndReason::Unacknowledged { control_plane }` ends a connection whose
  Control Plane stopped acknowledging, after two thirds of the network's
  `ackLag`; reconnect with `ConnectOptions::avoid`.
- `Access::Wallet` connects on wallet rights rather than a signed-in wallet
  session.
- `RightKey` holds no window, and `AccessProof::to_right` takes the right's
  position.
- `ControlPlaneClient::end_anonymous_session` is now `end_session`, and ends
  any session by its own key.

### Added

- `journal::History`: the chain's history as the settlement counts it —
  activations, slots, registrations, pauses, Control Plane signers — with
  each window's trees, the position a right is built at
  (`History::position_for`, `History::window_tree`), and the wallet slots an
  owner can delegate (`History::wallet_slots`). `chain::ChainHistory` reads
  it from the finalized blocks. Both are checked against the settlement's
  own vectors.
- Wallet rights: `WalletRight`, `wallet_id`, `wallet_key_digest` and
  `TypedData::wallet_key`. `Singula` asks the wallet to sign once per slot,
  for a key it keeps on the device until the Orbit's term ends.
- `Ack`, a Control Plane's acknowledgement, decoded and checked by its
  signer.
- `ClientError::NotAdmitting`: a Control Plane opening no new sessions for
  now. `Singula::connect` asks the next one.
- `ClientError::NoWalletSlot`, `ConnectOptions::avoid`, `Chain::ack_lag`,
  `Chain::network`, `SessionId::from_bytes`, `RightKey::generate`, and
  `Claim::scope` and `Claim::message` made public.

### Removed

- Wallet sessions: `SessionRequest::wallet`, `ControlPlaneClient::report`
  and `renew`, `Session::report_to`, `Session::wallet` and
  `Session::expires_at`, `Event::Reported`, `Event::ReportFailed`,
  `Event::Renewed`, `Event::RenewalFailed`, `EndReason::Expired`, and the
  `Checkpoint` and `Renewal` digests. A wallet's own slots take wallet
  rights instead.
- Majority attestations: `Attestation`, `Committed`, `AckError`,
  `RegistryVersion`, `Versions`, `chain::RegistryHistory`, and
  `ClientError::NotCommitted`.
- `chain::SubscriberLog` and `chain::WindowTree`: the history replaces
  them.

## [0.2.3] - 2026-11-25

### Security

- `url` 2.5.8 → 2.5.9 (RUSTSEC-2026-0592), through `reqwest`.

### Added

- `Cover::port`: the port each cover is reached on. A node without a reverse
  proxy in front serves each cover on a port of its own, and the session's
  `TunnelSettings::port` belongs to the chosen cover only; a client that
  switched to another cover on that port reached an inbound that does not
  know the cover's names. `None` from nodes that do not name it yet; the
  chosen cover's port is always known.

## [0.2.2] - 2026-11-20

### Fixed

- A session on a right sends its first ping one interval after opening, not
  at once: an application brings its tunnel up right after a session opens,
  and a ping in the middle of that could lose its connection. The seconds
  before the first ping count all the same.
- A ping that reaches no majority is tried again after `Timing::ping_retry`
  (30 seconds) rather than a whole interval, so a passing network error no
  longer leaves the session without a ping for ten minutes, when the
  Control Planes close it.

## [0.2.1] - 2026-11-20

### Fixed

- `Singula::connect` keeps each of a client's sessions on a slot of its own:
  a slot holds one session at a time, and a second one on it — another hop
  of a route, say — would be closed as an overlap. With every slot taken it
  returns the new `ClientError::NoFreeSlot` instead of opening a session to
  be closed. A route of several hops needs as many slots. The slot is given
  back when the session ends — before `Event::Ended` arrives, so reconnecting
  at once finds it free — when it fails to open, and when the call opening
  it is cancelled.

- `Singula::connect` and `ControlPlaneClient::open_session` return `Send`
  futures again, so a session can be opened from a spawned task. Opening on a
  right held a non-`Sync` reference across an await.

## [0.2.0] - 2026-11-20

### Added

- The shared journal (`journal`, in the core): a subscriber's slot takes a
  daily `Right` — a Semaphore proof against the day's subscriber tree — and
  delegates the day to a `RightKey`, derived from the slot's secret and the
  day so every device of a subscription derives the same one. Sessions are
  kept by `Ping`s of their seconds so far, signed with that key; Control
  Planes answer with `Attestation`s that `Versions::check_ack` checks against
  the Control Plane registry's history (`RegistryVersion`). `CloseReason` and
  `SessionStatus` say why the network closed a session. Every wire format is
  checked against the Control Planes' fixture of real proofs and signatures.
- `Claim::Right`, `Identity::right_key` and `AccessProof::to_right`.
- `chain::RegistryHistory`, the Control Plane set's history from
  `StarRegistry`'s events up to the finalized block, and
  `chain::SubscriberLog` with `SubscriberLog::window_tree`, a day's subscriber
  trees as the Control Planes build them: read from the chain, never taken
  from a Control Plane. Both start at the deployment blocks the directory
  publishes. `Chain::journal_params`.
- `Rpc::header` and `Rpc::logs`, and `Block::Finalized`. Logs are read one
  event at a time, in spans the node accepts.
- `SessionRequest::on_right`, `ControlPlaneClient::ping` (`Ack`,
  `Ack::committed`) and `ControlPlaneClient::session_status`.
- `Event::Pinged`, `Event::PingFailed`, `EndReason::ClosedByNetwork` and
  `Timing::ping_every`.
- `SessionId::to_bytes`.

- `Singula::governance` and `ControlPlaneClient::governance`: proposals,
  votes and replies in `ProtocolGovernor`, as a subscriber or as a Star's
  owner (`Participant`, `GovernanceAction`, `Vote`), without ETH. The wallet
  signs the action as EIP-712 `Act` typed data in the governor's domain and
  the `GasStation` meta-transaction around it; a Control Plane forwards both.
  `Chain::protocol_governor` reads the governor's address from the directory
  when asked.

- `Chain::mint_cost`: what an Orbit of a given number of slots costs in USDC
  now, read from `SubscriptionNFT.mintCost` — the nominal price less a
  running promotion's discount. Not always the slots times the price of one:
  a campaign may cover a one-slot discount and not a larger one.

- `Chain::directory_moved`: reads the `SingulaProtocol` directory again and
  says whether a contract has been replaced since the `Chain` connected, so
  a long-running client can connect again.

- `Chain::gas_fee` and `GasOp`: what a gasless purchase or addition pays in
  USDC for its gas, read from `GasStation.gasFee`; `fee_ceiling`, the half
  again a wallet signs for so that a moving gas price does not fail it.

- `Singula::add_slots` and `ControlPlaneClient::add_slots`: more slots for an
  Orbit already bought, priced for the part of its term left
  (`Chain::add_slots_cost`), with the new slots' identities joining the set in
  the same transaction.
- `Singula::faucet` and `ControlPlaneClient::faucet`: test USDC, minted
  through a Control Plane's relay so the wallet needs no gas. Test networks
  only; the Control Plane caps what one wallet may hold.

- Control Plane fronts, for networks that block the endpoint: the
  protocol's settings in `chain::front`, each Control Plane's REALITY key in
  `ControlPlane::reality_key` and `ControlPlane::front`, read from
  `CPEndpointRegistry.getRealityKey`, and `ControlPlaneClient::through` to
  call a Control Plane over the application's tunnel to its front.

### Changed

- `Singula::connect` with `Access::Anonymous` opens the session on the day's
  right of one of the wallet's slots and keeps it by pings every five
  minutes: a ping counts once a strict majority of Control Planes recorded
  it, as checked against the chain, and goes to another Control Plane when
  one cannot show that. Past midnight the session carries on under the next
  day's right. A session the network closes ends with the reason; one closed
  because another device holds the slot leaves that slot for the next
  connection. Needs Control Planes that run the shared journal.
- `Rpc` has two more required methods, and `Block` is `#[non_exhaustive]`.
- `EndReason` is no longer `Copy`: `ClosedByNetwork` carries a reason.
- `ControlPlaneClient::renew` takes no permission: only a wallet's session
  is renewed.
- `ClientError::NotRegistered` also covers a slot whose Orbit ends during
  the day; `ClientError::NotCommitted` is a ping no majority recorded.
- `k256` 0.13 → 0.14, which moves its big-integer arithmetic to
  `crypto-bigint` 0.7.6 and later (RUSTSEC-2026-0387). `LocalWallet::random`
  now draws its key from the operating system's generator directly.

- `mint` in USDC signs `mint_cost` plus the gas fee's ceiling, not the
  nominal price: if the discount a wallet was quoted is gone when the
  purchase runs, it is refused rather than charged in full. Needs the
  `SubscriptionNFT` with `mintCost`.

- `mint` and `add_slots` sign and permit the price plus the gas fee's
  ceiling, in USDC; the contract takes what both cost when it runs. Needs the
  `SubscriptionNFT` that charges the fee: against the one before, the wallet
  signs for more than it is charged.

- Orbits have slots: 1 to 5 concurrent sessions, each one price
  (`MAX_SLOTS`). `Singula::mint` and `ControlPlaneClient::mint` take the
  count and pay that many prices; `Subscription::slots` and
  `Chain::slots_of` read it. An Orbit joins the anonymity set with one
  identity per slot, all derived from the one wallet signature
  (`Identity::for_slot`; slot 0 is the identity as before), so activation and
  registration take a list of commitments. `Singula::identities` lists the
  wallet's identities in the set, and `Singula::connect` opens each session
  on one of their rights. Needs `SubscriptionNFT` v3 and
  `SubscriberRegistry` v2, and Control Planes that speak the new `MintRequest`,
  `ActivationRequest` and `RegisterCommitmentRequest`.
- BLAKE-512 for identities is computed in the crate: `blake-hash` panics on
  ARM. Identities are unchanged.

### Removed

- Per-window permissions, which the daily right replaces: `Permission`,
  `IssuerKey`, `ControlPlaneClient::issuer_key` and `take_permission`,
  `SessionRequest::anonymous`, `Claim::Session` and `Claim::Permission`,
  `chain::PermissionKeyCommitment` and `Chain::permission_key_commitment`,
  and `ClientError::NoPermissionFree`, `PermissionTaken` and
  `PermissionFreeAt`. With them go the `blind-rsa-signatures` and `rsa`
  dependencies.

### Fixed

- The RPC client on Android verifies TLS against Mozilla's roots; reqwest's
  platform verifier panicked there without the app's JNI context.

## [0.1.0]

The first release: the whole client side of the protocol.

### Added

- Core: Star, epoch, session and request identifiers; the checkpoint and
  renewal digests; the session key exchange (X25519, HKDF-SHA256,
  AES-256-GCM), with the node's answer checked against its registered signer
  key; checkpoint signing (Ed25519); the wallet sign-in message.
- `chain`: the `SingulaProtocol` directory and the epoch clock; Stars and
  their signer keys; Control Plane endpoints; subscriptions and prices; the
  subscriber set, read against one block; permission key commitments.
  `http`: a JSON-RPC transport over HTTPS.
- `zk`: Semaphore v4 identities compatible with the JavaScript client; the
  subscriber group as a Lean IMT; session and packet claims; a prover with
  the circuit bundled, needing no files and no network.
- `client`: every Control Plane call a client makes — issuer keys and blind
  permission packets, node and country lists, anonymous and wallet sessions,
  traffic reports, renewal, session end, health, subscription status — and
  the gasless relays for mint, activation (joining the anonymity set in the
  same transaction) and commitment registration, with EIP-712 typed data for
  any wallet.
- `client::Singula` and `Connection`: `connect` in one call, with reports
  and renewals kept in the background; `Store` for what must outlive the
  process, with `FileStore` and `MemoryStore`; `TimeSource` for devices
  whose clock cannot be trusted.
- `ControlPlaneClient::at` and `HttpRpc::at`: reach a Control Plane or an
  RPC node at addresses the application resolved itself, with TLS still
  checked against the published host — for clients whose kill switch blocks
  DNS while their tunnel is down.
- Anonymous sessions end early: `Ending`, the end signed by the session's own
  key, and `ControlPlaneClient::end_anonymous_session`; `Connection::close`
  ends every session it holds, so its permission is free again within a
  lease. A permission still held by a Control Plane waits out the hold
  (`ClientError::PermissionFreeAt`) instead of being offered and refused; a
  node whose answer does not check out is named (`ClientError::NodeAnswer`).
  A permission's hold in the `Store` lapses unless reports keep it, so one
  held by a client that died is lent again once Control Planes have swept the
  silent session.
- `Subscription::starts_at`: subscriptions stack, and one activated while
  another still runs starts where it ends.

[Unreleased]: https://github.com/SingulaTeam/rust-sdk/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/SingulaTeam/rust-sdk/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/SingulaTeam/rust-sdk/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/SingulaTeam/rust-sdk/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/SingulaTeam/rust-sdk/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/SingulaTeam/rust-sdk/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/SingulaTeam/rust-sdk/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/SingulaTeam/rust-sdk/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/SingulaTeam/rust-sdk/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/SingulaTeam/rust-sdk/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/SingulaTeam/rust-sdk/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/SingulaTeam/rust-sdk/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/SingulaTeam/rust-sdk/releases/tag/v0.1.0
