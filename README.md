# singula

A Rust client for the [Singula](https://singula.network) protocol: open sessions on independent nodes, anonymously, and keep them alive with pings that settle on chain, five minutes at a time.

Singula routes traffic through Stars — nodes coordinated by Control Planes and paid from an on-chain reward pool. This crate is everything a client needs to take part, except the tunnel itself: a session ends with tunnel settings, and which engine carries the traffic (sing-box, Xray, your own) is up to you.

```rust
use singula::chain::{Chain, HttpRpc, Network};
use singula::client::store::FileStore;
use singula::client::wallet::LocalWallet;
use singula::client::{ConnectOptions, Singula};

let chain = Chain::connect(HttpRpc::new(&rpc_url)?, Network::ARBITRUM_SEPOLIA).await?;
let singula = Singula::new(chain, FileStore::new("./singula-data")?);

let wallet = LocalWallet::random(); // or your own `Wallet` over a real one

let mut conn = singula.connect(&wallet, ConnectOptions::new()).await?;
engine.start(conn.tunnel()); // address, port, REALITY key, covers

while let Some(event) = conn.next_event().await {
    // pings happen on their own; these say how they went, and why it ended
}
```

The whole program is [`examples/connect.rs`](examples/connect.rs).

## Installing

The crate is not on crates.io yet. Take it from this repository, pinned to a tag or a commit:

```toml
[dependencies]
singula = { git = "https://github.com/SingulaTeam/rust-sdk", tag = "v0.5.1", features = ["client", "http"] }
```

Build the API documentation locally with `cargo doc --open --all-features`.

## What it does

- **Anonymous access.** Each day, each slot of a subscription proves, in zero knowledge, that it holds a leaf of the subscriber tree whose term covers the day, and delegates the day to a key bound into the proof. The client builds the tree itself from the chain, keeps it, and grows it only by the leaves added since. The Control Plane learns that *a* paid slot connected today and nothing more. The circuit and its proving key are bundled: proving needs no files and no network. A network that moves to a new key names it on chain, and the client downloads it once and checks it against the hash.
- **Sessions that keep themselves.** `connect` opens a session and returns a `Connection` whose background task pings every third of the network's block gap. A ping carries the tags of the session's five-minute blocks so far; the Control Plane that opened the session acknowledges each block it saw whole, signed by its signer as registered on chain. Every block pinged over is paid, whether traffic flowed or not. If acknowledgements stop, the connection ends with `EndReason::Unacknowledged` before the node would close the session, and `ConnectOptions::avoid` reconnects elsewhere. A Control Plane not admitting new sessions passes `connect` on to the next. Sessions run on past midnight on the next day's right, and a session the network closes ends with the reason.
- **Wallet rights, where privacy is not wanted.** Slots an Orbit activated without identities take rights the owner's wallet grants instead (`Access::Wallet`): one signature per slot for a key on the device, good to the end of the Orbit's term, then no proofs. Such a right is public. It names the Orbit and slot, and what is settled on chain shows which nodes and Control Planes the Orbit used and for how long. Use it for an operator's own devices or a service account, and anonymous access everywhere else.
- **Wallet operations without gas.** Buy (`mint`), activate — which joins the anonymity set in the same transaction — and register, relayed by a Control Plane. The wallet signs EIP-712 intents; the Control Plane cannot change them.
- **Governance without gas.** Open a proposal, vote on it or reply in its discussion (`governance`), as a subscriber or as a Star's owner. The wallet signs the action; a Control Plane relays it and `GasStation` pays.
- **Everything checked against the chain.** Which Control Planes exist and with which keys, who signs an acknowledgement, who runs a node, the tree a right is proved against: all read through the one pinned `SingulaProtocol` address, never taken from the party being checked.

## Features

| Feature       | What it adds                                                                 |
|---------------|------------------------------------------------------------------------------|
| *(default)*   | Identifiers, the session key exchange, rights, pings and acknowledgements    |
| `chain`       | Typed reads of the protocol's contracts, over a transport you provide        |
| `http`        | `HttpRpc`, a JSON-RPC transport over HTTPS                                    |
| `zk`          | Identities, the subscriber tree, the prover (bundles ~6 MB)                  |
| `client`      | Control Plane calls, `Singula`, `Connection`, wallets, stores                |
| `native-roots`| Trust the OS certificate store for Control Planes instead of Mozilla's roots |

`client` implies `chain` and `zk`. Most applications want `client` and `http`.

## What your application provides

| Trait          | For                                                    | Provided                         |
|----------------|--------------------------------------------------------|----------------------------------|
| `Rpc`          | Reaching an Ethereum node                              | `HttpRpc`                        |
| `Wallet`       | Signing as the subscriber                              | `LocalWallet` (key in memory)    |
| `Store`        | Keeping identities, sign-ins, grants and the tree      | `FileStore`, `MemoryStore`       |
| `TimeSource`   | The time, if the device's clock cannot be trusted      | `SystemTime`                     |

`Store` values are marked secret or not; put secret ones where your platform keeps secrets.

## Trust

- **The RPC endpoint is yours to choose.** Everything the client learns about the network comes through it; never use one a Control Plane suggests.
- **A node's answer is checked against the chain.** The credentials a Control Plane relays are signed by the node's registered signer key; the client verifies that before decrypting them.
- **Wallet signatures are checked before use.** A wallet that signs the wrong thing fails locally, not after a relay.
- **No routing in the SDK.** If calls to a Control Plane must travel through a tunnel or proxy, build the channel yourself and use `ControlPlaneClient::from_channel`.

## Lower level

`Singula` is built from public pieces, which you can use directly: `chain::Chain` for reads, `client::ControlPlaneClient` for single calls to a Control Plane, `zk::{Identity, Group, Prover}` for proofs, `journal` for rights, pings and acknowledgements, and `SessionKeypair` for the session's key exchange.

## Minimum supported Rust version

1.87. Raising it is a minor-version change.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). In short:

```text
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
```

Tests against the live test network are ignored by default:

```text
SINGULA_RPC_URL=https://… cargo test --all-features -- --ignored
```

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option. Third-party material bundled with the crate is listed in [NOTICE](NOTICE).

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this crate by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
