//! The whole client, in a few calls.
//!
//! [`Singula`] holds what every call needs — the chain and the store — and
//! runs the protocol's steps in the order they must happen: identity before
//! proof, the day's right before the session it opens.
//! [`Singula::connect`] ends with a running [`Connection`]: tunnel settings
//! to hand to the engine, and a task that keeps the session by pings on the
//! day's right until it is closed.
//!
//! Everything here is built from the calls in [`ControlPlaneClient`] and
//! [`Chain`]; use those directly where this does not fit.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::task::JoinSet;

use super::connection::{Connection, Timing};
use super::governance::{GovernanceAction, Participant};
use super::pinger::{self, OnRight};
use super::records::Records;
use super::relay::{Activated, Minted};
use super::rights::{PROVING_KEYS, Rights};
use super::session::{NotOpened, SessionRequest};
use super::slots::{Slot, SlotLease, Slots};
use super::store::Store;
use super::time::{SystemTime, TimeSource};
use super::wallet::{PersonalMessage, Wallet, sign_message_checked};
use super::{ClientError, ControlPlaneClient, Country, TunnelSettings, WalletAuth};
use crate::chain::{Chain, Payment, Rpc, TokenId, TxHash};
use crate::id::{Epoch, StarId, UnixTime};
use crate::zk::Identity;

/// How long a Control Plane has to answer when one is being chosen.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(5);

/// The SDK's whole client: chain and store, shared by every call.
///
/// Cheap to clone; clones share everything.
pub struct Singula<R, S> {
    pub(super) inner: Arc<Inner<R, S>>,
}

pub(super) struct Inner<R, S> {
    pub(super) chain: Chain<R>,
    pub(super) store: S,
    /// Control Planes reached at an address of the application's choosing
    /// rather than the one they published.
    pinned: Mutex<HashMap<StarId, ControlPlaneClient>>,
    time: Mutex<Arc<dyn TimeSource>>,
    /// Where proving keys the crate does not carry are downloaded from.
    proving_keys: Mutex<Arc<str>>,
    /// Which slots are taken.
    pub(super) slots: Slots,
    /// The rights made, and what making them reads from the chain.
    pub(super) rights: tokio::sync::Mutex<Rights>,
}

impl<R, S> Clone for Singula<R, S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

/// Control Planes to open a session at, the fastest first.
struct Candidates(JoinSet<Option<ControlPlaneClient>>);

impl Candidates {
    /// Just `cp`.
    fn one(cp: ControlPlaneClient) -> Self {
        let mut set = JoinSet::new();
        set.spawn(async move { Some(cp) });
        Self(set)
    }

    /// The next healthy one to answer.
    async fn next(&mut self) -> Option<ControlPlaneClient> {
        while let Some(probe) = self.0.join_next().await {
            if let Ok(Some(cp)) = probe {
                return Some(cp);
            }
        }
        None
    }
}

/// One Control Plane tried by [`Singula::connect`].
struct Attempt<'a> {
    cp: &'a ControlPlaneClient,
    options: &'a ConnectOptions,
    window: Epoch,
}

/// What [`Singula::connect`] should open.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct ConnectOptions {
    control_plane: Option<StarId>,
    avoid: HashSet<StarId>,
    node: Option<StarId>,
    country: Option<Country>,
    cover: Option<String>,
    exit_leg: bool,
    timing: Timing,
    pings_paused: bool,
}

impl ConnectOptions {
    /// A session at whichever Control Plane answers fastest.
    pub fn new() -> Self {
        Self::default()
    }

    /// Use this Control Plane rather than choosing one.
    pub fn control_plane(mut self, cp: StarId) -> Self {
        self.control_plane = Some(cp);
        self
    }

    /// Choose any Control Plane but this one: the one a connection ended
    /// [`Unacknowledged`](super::EndReason::Unacknowledged) by. Has no
    /// effect on a Control Plane named by
    /// [`control_plane`](Self::control_plane).
    pub fn avoid(mut self, cp: StarId) -> Self {
        self.avoid.insert(cp);
        self
    }

    /// Use exactly this node, or fail.
    pub fn node(mut self, node: StarId) -> Self {
        self.node = Some(node);
        self
    }

    /// Prefer a node in this country.
    pub fn country(mut self, country: Country) -> Self {
        self.country = Some(country);
        self
    }

    /// Ask for this cover preset.
    pub fn cover(mut self, preset: impl Into<String>) -> Self {
        self.cover = Some(preset.into());
        self
    }

    /// Mark the session as the exit leg of a chain the application builds;
    /// see [`SessionRequest::exit_leg`].
    pub fn exit_leg(mut self) -> Self {
        self.exit_leg = true;
        self
    }

    /// Ping on another schedule than the default.
    pub fn timing(mut self, timing: Timing) -> Self {
        self.timing = timing;
        self
    }

    /// Send no ping until [`Connection::resume_pings`]: for an application
    /// that brings the tunnel up first, so that every ping travels through
    /// it. The network closes a session whose first ping does not come within
    /// a minute of its opening.
    pub fn pings_paused(mut self) -> Self {
        self.pings_paused = true;
        self
    }

    /// `request`, asking for the node, country, cover and leg chosen here.
    fn shape(&self, mut request: SessionRequest) -> SessionRequest {
        if let Some(node) = self.node {
            request = request.node(node);
        }
        if let Some(country) = self.country {
            request = request.country(country);
        }
        if let Some(cover) = self.cover.clone() {
            request = request.cover(cover);
        }
        if self.exit_leg {
            request = request.exit_leg();
        }
        request
    }
}

impl<R: Rpc + 'static, S: Store + 'static> Singula<R, S> {
    /// A client over `chain`, remembering in `store`.
    pub fn new(chain: Chain<R>, store: S) -> Self {
        Self {
            inner: Arc::new(Inner {
                chain,
                store,
                pinned: Mutex::new(HashMap::new()),
                time: Mutex::new(Arc::new(SystemTime)),
                proving_keys: Mutex::new(PROVING_KEYS.into()),
                slots: Slots::default(),
                rights: tokio::sync::Mutex::new(Rights::default()),
            }),
        }
    }

    /// Reaches `client`'s Control Plane through `client` rather than at the
    /// endpoint it published: a local Control Plane in development, or one
    /// reached through a proxy.
    #[must_use]
    pub fn with_control_plane(self, client: ControlPlaneClient) -> Self {
        self.inner
            .pinned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(client.star(), client);
        self
    }

    /// Reads the time from `source` instead of the system clock.
    #[must_use]
    pub fn with_time(self, source: impl TimeSource) -> Self {
        *self
            .inner
            .time
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(source);
        self
    }

    /// Downloads proving keys the crate does not carry from `template`
    /// rather than [`PROVING_KEYS`]: a mirror, for networks that block
    /// GitHub. `{hash}` in it stands for the key's SHA-256 in lowercase hex.
    ///
    /// A key is needed once a network moves its anonymous rights to a key
    /// set up after this release, and downloaded once: it is kept in the
    /// store. Whatever the source, a key is checked against the hash the
    /// chain names before it is used. The download goes straight to the
    /// source, outside any tunnel: the source sees this machine's address
    /// once per key.
    #[must_use]
    pub fn with_proving_keys(self, template: impl Into<String>) -> Self {
        *self
            .inner
            .proving_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = template.into().into();
        self
    }

    /// Where proving keys are downloaded from.
    pub(super) fn proving_keys(&self) -> Arc<str> {
        Arc::clone(
            &self
                .inner
                .proving_keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Now, by the time source.
    pub(super) fn now(&self) -> UnixTime {
        self.inner
            .time
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .now()
    }

    /// The chain.
    #[must_use]
    pub fn chain(&self) -> &Chain<R> {
        &self.inner.chain
    }

    /// A client for Control Plane `star`, at the endpoint it published.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NoControlPlane`] if `star` publishes no
    /// endpoint or no longer holds the role.
    pub async fn control_plane(&self, star: StarId) -> Result<ControlPlaneClient, ClientError> {
        if let Some(pinned) = self.pinned(star) {
            return Ok(pinned);
        }
        let cp = self
            .inner
            .chain
            .control_plane(star)
            .await?
            .ok_or(ClientError::NoControlPlane)?;
        ControlPlaneClient::new(&cp)
    }

    /// The healthy Control Plane that answers fastest.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NoControlPlane`] if none answers in time.
    pub async fn choose_control_plane(&self) -> Result<ControlPlaneClient, ClientError> {
        self.probe(&HashSet::new())
            .await?
            .next()
            .await
            .ok_or(ClientError::NoControlPlane)
    }

    /// Asks every Control Plane but those in `avoid` whether it is healthy;
    /// the healthy ones come out of the result in the order they answer.
    async fn probe(&self, avoid: &HashSet<StarId>) -> Result<Candidates, ClientError> {
        let mut probes = JoinSet::new();
        for cp in self.control_planes().await? {
            if avoid.contains(&cp.star()) {
                continue;
            }
            probes.spawn(async move {
                let answer = tokio::time::timeout(HEALTH_TIMEOUT, cp.health()).await;
                matches!(answer, Ok(Ok(h)) if h.healthy).then_some(cp)
            });
        }
        Ok(Candidates(probes))
    }

    /// Every Control Plane: those pinned to an address of the application's
    /// choosing, and every other the chain lists, in random order. The
    /// pinned ones are there even when the chain cannot be read.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::Chain`] if the list cannot be read and none is
    /// pinned.
    pub(super) async fn control_planes(&self) -> Result<Vec<ControlPlaneClient>, ClientError> {
        let mut out: Vec<ControlPlaneClient> = self
            .inner
            .pinned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect();
        match self.inner.chain.control_planes().await {
            Ok(listed) => {
                for cp in listed {
                    if !out.iter().any(|c| c.star() == cp.star) {
                        // An endpoint that does not form a URL is skipped, not fatal.
                        out.extend(ControlPlaneClient::new(&cp));
                    }
                }
            }
            Err(e) if out.is_empty() => return Err(e.into()),
            Err(_) => {}
        }
        shuffle(&mut out);
        Ok(out)
    }

    /// The wallet's anonymous identity: the one it derived before, or a new
    /// derivation, which asks the wallet to sign once and is then kept.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the wallet does not sign or the store fails.
    pub async fn identity<W: Wallet>(&self, wallet: &W) -> Result<Arc<Identity>, ClientError> {
        let records = Records(&self.inner.store);
        if let Some(identity) = records.identity(wallet.address()).await? {
            return Ok(Arc::new(identity));
        }
        let signature =
            sign_message_checked(wallet, PersonalMessage::Text(Identity::SIGNING_MESSAGE)).await?;
        // The text the wallet returns, as the JavaScript client passes it on.
        let identity = Identity::from_signature(&format!("0x{}", crate::hex::lower(&signature.0)));
        records.keep_identity(wallet.address(), &identity).await?;
        Ok(Arc::new(identity))
    }

    /// The wallet's sign-in to `cp`: the one kept, or a fresh one.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if the wallet does not sign or the store fails.
    pub async fn sign_in<W: Wallet>(
        &self,
        wallet: &W,
        cp: StarId,
    ) -> Result<WalletAuth, ClientError> {
        let records = Records(&self.inner.store);
        if let Some(auth) = records.sign_in(cp, wallet.address()).await? {
            return Ok(auth);
        }
        let auth = WalletAuth::sign(wallet, cp).await?;
        records.keep_sign_in(&auth).await?;
        Ok(auth)
    }

    /// Buys one subscription with `slots` concurrent sessions, 1 to 5, paid
    /// in `payment`: `slots` times the price.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError`] if no Control Plane answers, the wallet does
    /// not sign, or the relay fails.
    pub async fn mint<W: Wallet>(
        &self,
        wallet: &W,
        payment: Payment,
        slots: u8,
    ) -> Result<Minted, ClientError> {
        let cp = self.choose_control_plane().await?;
        let auth = self.sign_in(wallet, cp.star()).await?;
        cp.mint(&self.inner.chain, wallet, &auth, payment, slots)
            .await
    }

    /// Adds `extra` slots to `token`, an Orbit the wallet holds, for the part
    /// of its term left, and joins the set with the new slots' identities if
    /// it is already activated; an Orbit not activated yet names them all at
    /// activation.
    ///
    /// # Errors
    ///
    /// As [`mint`](Self::mint), and [`ClientError::Mismatch`] if the wallet
    /// does not hold `token`.
    pub async fn add_slots<W: Wallet>(
        &self,
        wallet: &W,
        token: TokenId,
        extra: u8,
    ) -> Result<TxHash, ClientError> {
        let held = self
            .inner
            .chain
            .subscriptions(wallet.address())
            .await?
            .into_iter()
            .find(|s| s.token == token)
            .ok_or(ClientError::Mismatch(
                "this wallet does not hold that Orbit",
            ))?;
        let commitments = if held.starts_at.is_some() {
            let identity = self.identity(wallet).await?;
            (held.slots..held.slots.saturating_add(extra))
                .map(|slot| identity.for_slot(slot).commitment())
                .collect()
        } else {
            Vec::new()
        };
        let cp = self.choose_control_plane().await?;
        let auth = self.sign_in(wallet, cp.star()).await?;
        let added = cp
            .add_slots(&self.inner.chain, wallet, &auth, token, extra, &commitments)
            .await;
        // Said even of a failure: one may come after the transaction.
        self.holdings_changed(wallet.address()).await;
        added
    }

    /// Mints `amount` of test USDC to the wallet, on a test network; see
    /// [`ControlPlaneClient::faucet`].
    ///
    /// # Errors
    ///
    /// As [`mint`](Self::mint), and the Control Plane refuses on a
    /// production network.
    pub async fn faucet<W: Wallet>(&self, wallet: &W, amount: u128) -> Result<TxHash, ClientError> {
        let cp = self.choose_control_plane().await?;
        let auth = self.sign_in(wallet, cp.star()).await?;
        cp.faucet(&self.inner.chain, wallet, &auth, amount).await
    }

    /// Takes part in governance as `who` — a proposal, a vote or a reply —
    /// without ETH; see [`ControlPlaneClient::governance`].
    ///
    /// # Errors
    ///
    /// As [`ControlPlaneClient::governance`].
    pub async fn governance<W: Wallet>(
        &self,
        wallet: &W,
        who: &Participant,
        action: &GovernanceAction,
    ) -> Result<TxHash, ClientError> {
        let cp = self.choose_control_plane().await?;
        cp.governance(&self.inner.chain, wallet, who, action).await
    }

    /// Activates `token` and joins the anonymity set with one of the wallet's
    /// identities per slot, in one transaction.
    ///
    /// # Errors
    ///
    /// As [`mint`](Self::mint).
    pub async fn activate<W: Wallet>(
        &self,
        wallet: &W,
        token: TokenId,
    ) -> Result<Activated, ClientError> {
        let identity = self.identity(wallet).await?;
        let slots = self.inner.chain.slots_of(token).await?;
        let commitments: Vec<_> = (0..slots)
            .map(|slot| match slot {
                0 => identity.commitment(),
                _ => identity.for_slot(slot).commitment(),
            })
            .collect();
        let cp = self.choose_control_plane().await?;
        let auth = self.sign_in(wallet, cp.star()).await?;
        let activated = cp
            .activate(&self.inner.chain, wallet, &auth, token, &commitments)
            .await;
        // Said even of a failure: one may come after the transaction.
        self.holdings_changed(wallet.address()).await;
        activated
    }

    /// Opens a session and keeps it by pings on the day's right until the
    /// returned [`Connection`] is closed.
    ///
    /// The Control Plane is the one asked for, or else the healthy ones in
    /// the order they answer, past those to
    /// [`avoid`](ConnectOptions::avoid): one not admitting new sessions now
    /// passes the request to the next.
    ///
    /// The right is proved against the subscriber tree with a term of the
    /// slot's that covers the window. The network learns that some paid slot
    /// connected today, and nothing else.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NotRegistered`] if none of the wallet's slots
    /// has a term that covers the window, [`ClientError::NoFreeSlot`] if each
    /// carries one of this client's sessions, [`ClientError::RightInUse`] if
    /// other devices' sessions are on the rest,
    /// [`ClientError::RateLimited`] if sessions opened on them too often,
    /// [`ClientError::NotAdmitting`] if no Control Plane admits,
    /// [`ClientError::NodeAnswer`] if the node's answer does not check out,
    /// [`ClientError::ProvingKey`] if the window's proving key cannot be
    /// had, and any error of the steps along the way.
    pub async fn connect<W: Wallet>(
        &self,
        wallet: &W,
        options: ConnectOptions,
    ) -> Result<Connection, ClientError> {
        let window = self.window_now()?;
        let slots = self.usable_slots(wallet, window).await?;
        let mut candidates = match options.control_plane {
            Some(star) => Candidates::one(self.control_plane(star).await?),
            None => self.probe(&options.avoid).await?,
        };
        let mut not_admitting = false;
        while let Some(cp) = candidates.next().await {
            let attempt = Attempt {
                cp: &cp,
                options: &options,
                window,
            };
            match self.open_on_a_slot(&attempt, &slots).await {
                Ok(opened) => {
                    return Ok(pinger::start(
                        self.clone(),
                        opened,
                        options.timing,
                        options.pings_paused,
                    ));
                }
                Err(ClientError::NotAdmitting) => not_admitting = true,
                Err(e) => return Err(e),
            }
        }
        Err(if not_admitting {
            ClientError::NotAdmitting
        } else {
            ClientError::NoControlPlane
        })
    }

    /// How many of `wallet`'s slots can carry a session today, as read when
    /// first needed today or by the last [`prepare`](Self::prepare):
    /// how many sessions it can hold at once, this device's and others'.
    ///
    /// # Errors
    ///
    /// Returns [`ClientError::NotRegistered`] as [`connect`](Self::connect)
    /// would, and any error reading the chain.
    pub async fn slots<W: Wallet>(&self, wallet: &W) -> Result<usize, ClientError> {
        let window = self.window_now()?;
        Ok(self.usable_slots(wallet, window).await?.len())
    }

    /// The window now.
    pub(super) fn window_now(&self) -> Result<Epoch, ClientError> {
        self.window_at(self.now(), Duration::ZERO)
            .ok_or(ClientError::Mismatch("the protocol has not started"))
    }

    /// Opens a session at `attempt`'s Control Plane on one of `slots`.
    /// Slots another device was found on today are tried last; a slot that
    /// has no right for the day, or whose right is in use on another device
    /// or opened sessions too often, passes to the next.
    async fn open_on_a_slot(
        &self,
        attempt: &Attempt<'_>,
        slots: &[Slot],
    ) -> Result<OnRight, ClientError> {
        let mut tried = HashSet::new();
        let mut refused = ClientError::NoFreeSlot;
        // The lease is given back when dropped: by an error here, or a
        // cancelled call.
        while let Some((lease, slot)) = self.take_slot(slots, attempt.window, &tried).await {
            let key = lease.slot();
            tried.insert(key);
            match self.open_on_slot(attempt, lease, slot).await {
                Ok(opened) => return Ok(opened),
                Err(e @ ClientError::RightInUse) => {
                    self.slot_busy(key, attempt.window);
                    refused = e;
                }
                // Its term does not cover the window: another slot's may. A
                // slot that could carry a session, only not now, says more.
                Err(e @ (ClientError::NotRegistered | ClientError::RateLimited)) => {
                    if !matches!(refused, ClientError::RightInUse | ClientError::RateLimited) {
                        refused = e;
                    }
                }
                Err(e) => return Err(e),
            }
        }
        Err(refused)
    }

    /// Opens a session at `attempt`'s Control Plane on the right of `slot`,
    /// which `lease` holds. The session keeps the lease while it lives.
    async fn open_on_slot(
        &self,
        attempt: &Attempt<'_>,
        lease: SlotLease,
        slot: Slot,
    ) -> Result<OnRight, ClientError> {
        let params = self.inner.chain.journal_params()?;
        let day = self.day(&slot, attempt.window).await?;
        let request = SessionRequest::on_right(day.right.clone(), Arc::clone(&day.key), params);
        let session = attempt
            .cp
            .open(&self.inner.chain, attempt.options.shape(request))
            .await
            .map_err(not_opened)?;
        let tunnel = match TunnelSettings::decode(session.credentials()) {
            Ok(tunnel) => tunnel,
            Err(e) => {
                // The session is open, and no use to anyone.
                attempt
                    .cp
                    .end_or_leave(params, &day.key, session.id())
                    .await;
                return Err(e);
            }
        };
        Ok(OnRight {
            session,
            tunnel,
            admitting: attempt.cp.clone(),
            slot,
            lease,
            window: attempt.window,
            day,
        })
    }

    fn pinned(&self, star: StarId) -> Option<ControlPlaneClient> {
        self.inner
            .pinned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&star)
            .cloned()
    }
}

impl<R, S> std::fmt::Debug for Singula<R, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Singula").finish_non_exhaustive()
    }
}

/// The error a failed open stands for: the node's answer refused, when the
/// Control Plane admitted the session and the node's answer did not check
/// out.
fn not_opened(failed: NotOpened) -> ClientError {
    match failed.node {
        Some(node) if failed.admitted => ClientError::NodeAnswer {
            node,
            error: Box::new(failed.error),
        },
        _ => failed.error,
    }
}

/// Puts `items` in a uniformly random order (Fisher–Yates).
fn shuffle<T>(items: &mut [T]) {
    use rand_core::{OsRng, RngCore as _};
    for i in (1..items.len()).rev() {
        let j = usize::try_from(OsRng.next_u64() % (i as u64 + 1)).unwrap_or(0);
        items.swap(i, j);
    }
}
