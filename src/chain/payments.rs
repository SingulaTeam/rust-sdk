//! What a subscription costs, and what a wallet can pay with.

use alloy_primitives::{FixedBytes, U256};

use super::batch::{Answers, Asked, Batch};
use super::contracts::{IErc20, IGasStation, ISubscriptionNFT};
use super::{Block, Chain, ChainError, Rpc, required, to_alloy};
use crate::id::Address;

/// A token a subscription can be paid in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Payment {
    /// The stablecoin.
    Usdc,
    /// ECHO, at the contract's discount — when the contract accepts it.
    Echo,
}

/// A gasless purchase whose gas it pays for itself, in USDC, on top of its
/// price: the gas of the purchase and of what follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum GasOp {
    /// Buying an Orbit, then activating it and joining the set with one
    /// identity per slot.
    Purchase,
    /// Adding slots to an Orbit, their identities included.
    AddSlots,
}

impl GasOp {
    /// The name `GasStation` prices it under, as a `bytes32` string.
    fn name(self) -> FixedBytes<32> {
        let name: &[u8] = match self {
            Self::Purchase => b"MINT",
            Self::AddSlots => b"ADD_SLOTS",
        };
        let mut word = [0u8; 32];
        word[..name.len()].copy_from_slice(name);
        FixedBytes(word)
    }

    /// The question of its fee with `slots` slots.
    fn fee(self, slots: u8) -> IGasStation::gasFeeCall {
        IGasStation::gasFeeCall {
            op: self.name(),
            k: U256::from(slots),
        }
    }
}

/// What a wallet signs for a gas fee it has been quoted: half as much again.
/// Gas prices move between signing and the relay; the contract takes the fee
/// at the moment it runs, never more than this.
#[must_use]
pub fn fee_ceiling(fee: u128) -> u128 {
    fee.saturating_add(fee / 2)
}

/// The most slots one Orbit carries.
const MAX_ORBIT_SLOTS: u8 = 5;

/// One way to pay for an Orbit; see [`Chain::offers`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Offer {
    /// The token it is paid in.
    pub payment: Payment,
    /// What an Orbit of 1, 2, … slots costs, in the token's smallest unit;
    /// in USDC as [`Chain::mint_cost`] gives it. The gas fee is not in it.
    pub costs: Vec<u128>,
    /// The gas fee of a gasless purchase of 1, 2, … slots, in USDC whatever
    /// the token; see [`Chain::gas_fee`].
    pub gas_fees: Vec<u128>,
    /// What the wallet holds of the token, in its smallest unit.
    pub balance: u128,
}

/// The reads that make a price.
enum AskedPrice {
    Usdc(Asked<ISubscriptionNFT::priceUSDCCall>),
    Echo {
        enabled: Asked<ISubscriptionNFT::echoMintingEnabledCall>,
        full: Asked<ISubscriptionNFT::priceEchoCall>,
        discount: Asked<ISubscriptionNFT::echoDiscountCall>,
    },
}

impl AskedPrice {
    fn of(payment: Payment, nft: Address, batch: &mut Batch) -> Self {
        match payment {
            Payment::Usdc => {
                Self::Usdc(batch.ask(nft, &ISubscriptionNFT::priceUSDCCall {}, "priceUSDC"))
            }
            Payment::Echo => Self::Echo {
                enabled: batch.ask(
                    nft,
                    &ISubscriptionNFT::echoMintingEnabledCall {},
                    "echoMintingEnabled",
                ),
                full: batch.ask(nft, &ISubscriptionNFT::priceEchoCall {}, "priceEcho"),
                discount: batch.ask(nft, &ISubscriptionNFT::echoDiscountCall {}, "echoDiscount"),
            },
        }
    }

    /// One slot's price, or `None` if the contract does not take the token.
    fn answer(&self, answers: &Answers) -> Result<Option<u128>, ChainError> {
        let price = match self {
            Self::Usdc(price) => answers.take(price)?,
            Self::Echo {
                enabled,
                full,
                discount,
            } => {
                if !answers.take(enabled)? {
                    return Ok(None);
                }
                // The contract's own arithmetic, rounding included.
                let hundred = U256::from(100);
                let left = hundred
                    .checked_sub(answers.take(discount)?)
                    .ok_or(ChainError::OutOfRange("echoDiscount"))?;
                let full = answers.take(full)?;
                full.checked_mul(left)
                    .ok_or(ChainError::OutOfRange("priceEcho"))?
                    / hundred
            }
        };
        to_u128(price, "price").map(Some)
    }
}

fn to_u128(v: U256, method: &'static str) -> Result<u128, ChainError> {
    u128::try_from(v).map_err(|_| ChainError::OutOfRange(method))
}

impl<R: Rpc> Chain<R> {
    /// The gas fee of `op` with `slots` slots, in USDC's smallest unit, at
    /// today's gas and ETH prices. Charged only on the gasless path.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if the read fails.
    pub async fn gas_fee(&self, op: GasOp, slots: u8) -> Result<u128, ChainError> {
        let station = required(self.deployment.contracts.gas_station, "GasStation")?;
        let fee = self
            .read(station, op.fee(slots), Block::Latest, "gasFee")
            .await?;
        u128::try_from(fee).map_err(|_| ChainError::OutOfRange("gasFee"))
    }

    /// What one subscription costs in `payment`, in the token's smallest
    /// unit, or `None` if the contract does not accept that token now.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if a read fails.
    pub async fn subscription_price(&self, payment: Payment) -> Result<Option<u128>, ChainError> {
        let nft = required(self.deployment.contracts.subscriptions, "SubscriptionNFT")?;
        let mut batch = Batch::default();
        let price = AskedPrice::of(payment, nft, &mut batch);
        price.answer(&self.read_all(batch).await?)
    }

    /// The ways `owner` can pay for an Orbit now, those the contract accepts,
    /// with what each size costs and what the wallet holds: the whole of a
    /// purchase screen, as one block has it, in one request.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if a read fails.
    pub async fn offers(&self, owner: Address) -> Result<Vec<Offer>, ChainError> {
        let nft = required(self.deployment.contracts.subscriptions, "SubscriptionNFT")?;
        let station = required(self.deployment.contracts.gas_station, "GasStation")?;
        let mut batch = Batch::default();
        let fees: Vec<_> = (1..=MAX_ORBIT_SLOTS)
            .map(|k| batch.ask(station, &GasOp::Purchase.fee(k), "gasFee"))
            .collect();
        let costs: Vec<_> = (1..=MAX_ORBIT_SLOTS)
            .map(|slots| batch.ask(nft, &ISubscriptionNFT::mintCostCall { slots }, "mintCost"))
            .collect();
        let mut asked = Vec::new();
        for payment in [Payment::Usdc, Payment::Echo] {
            let held = IErc20::balanceOfCall {
                owner: to_alloy(owner),
            };
            let held = batch.ask(self.payment_token(payment)?, &held, "balanceOf");
            asked.push((payment, AskedPrice::of(payment, nft, &mut batch), held));
        }

        let answers = self.read_all(batch).await?;
        let fees = fees
            .iter()
            .map(|f| to_u128(answers.take(f)?, "gasFee"))
            .collect::<Result<Vec<_>, _>>()?;
        let mut offers = Vec::new();
        for (payment, price, held) in &asked {
            let Some(price) = price.answer(&answers)? else {
                continue;
            };
            offers.push(Offer {
                payment: *payment,
                costs: match payment {
                    // Each size is the contract's own price: a promotion may
                    // cover a one-slot discount and not a larger one.
                    Payment::Usdc => costs
                        .iter()
                        .map(|c| to_u128(answers.take(c)?, "mintCost"))
                        .collect::<Result<_, _>>()?,
                    Payment::Echo => (1..=MAX_ORBIT_SLOTS)
                        .map(|k| price.checked_mul(u128::from(k)))
                        .collect::<Option<_>>()
                        .ok_or(ChainError::OutOfRange("price"))?,
                },
                gas_fees: fees.clone(),
                balance: to_u128(answers.take(held)?, "balanceOf")?,
            });
        }
        Ok(offers)
    }

    /// What an Orbit of `slots` slots costs in USDC now, in its smallest
    /// unit: `slots` prices less the running promotion's discount, if any —
    /// the contract's own figure for this purchase, which is not always
    /// `slots` times the price of one, since a campaign may have the
    /// allowance for a one-slot discount and not for a larger one. The gas
    /// fee is not in it ([`Chain::gas_fee`]).
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if the read fails, which it does for a count
    /// outside 1 to 5, the most slots one Orbit carries.
    pub async fn mint_cost(&self, slots: u8) -> Result<u128, ChainError> {
        let nft = required(self.deployment.contracts.subscriptions, "SubscriptionNFT")?;
        let cost = self
            .read(
                nft,
                ISubscriptionNFT::mintCostCall { slots },
                Block::Latest,
                "mintCost",
            )
            .await?;
        u128::try_from(cost).map_err(|_| ChainError::OutOfRange("mintCost"))
    }

    /// `owner`'s balance of `payment`, in the token's smallest unit.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if the read fails.
    pub async fn balance(&self, owner: Address, payment: Payment) -> Result<u128, ChainError> {
        let token = self.payment_token(payment)?;
        let balance = self
            .read(
                token,
                IErc20::balanceOfCall {
                    owner: to_alloy(owner),
                },
                Block::Latest,
                "balanceOf",
            )
            .await?;
        u128::try_from(balance).map_err(|_| ChainError::OutOfRange("balanceOf"))
    }

    /// The contract of the token `payment` names.
    pub(crate) fn payment_token(&self, payment: Payment) -> Result<Address, ChainError> {
        match payment {
            Payment::Usdc => required(self.deployment.contracts.usdc_token, "USDC"),
            Payment::Echo => required(self.deployment.contracts.echo_token, "EchoToken"),
        }
    }

    /// How many subscriptions `owner` holds but has not activated.
    ///
    /// # Errors
    ///
    /// Returns [`ChainError`] if the read fails.
    pub async fn unactivated_subscriptions(&self, owner: Address) -> Result<u64, ChainError> {
        let nft = required(self.deployment.contracts.subscriptions, "SubscriptionNFT")?;
        let n = self
            .read(
                nft,
                ISubscriptionNFT::unactivatedCountCall {
                    wallet: to_alloy(owner),
                },
                Block::Latest,
                "unactivatedCount",
            )
            .await?;
        super::to_u64(n, "unactivatedCount")
    }
}

#[cfg(test)]
mod tests {
    use super::super::Network;
    use super::super::testing::MockRpc;
    use super::*;

    #[tokio::test]
    async fn a_purchase_screen_takes_one_request() {
        let owner = Address([7; 20]);
        let connect = || Chain::connect(MockRpc::sepolia(), Network::ARBITRUM_SEPOLIA);
        let known = connect().await.expect("connects");
        let of = &known.deployment().contracts;
        let at = |a: Option<Address>| a.expect("deployed");
        let nft = at(of.subscriptions);
        let mut rpc = MockRpc::sepolia();
        rpc.answer(nft, &ISubscriptionNFT::priceUSDCCall {}, &U256::from(10));
        rpc.answer(nft, &ISubscriptionNFT::priceEchoCall {}, &U256::from(99));
        rpc.answer(nft, &ISubscriptionNFT::echoDiscountCall {}, &U256::from(10));
        for k in 1..=MAX_ORBIT_SLOTS {
            // A promotion on one slot only.
            let cost = if k == 1 { 5 } else { u64::from(k) * 10 };
            rpc.answer(
                nft,
                &ISubscriptionNFT::mintCostCall { slots: k },
                &U256::from(cost),
            );
            rpc.answer(at(of.gas_station), &GasOp::Purchase.fee(k), &U256::from(k));
        }
        for (token, held) in [(of.usdc_token, 70), (of.echo_token, 80)] {
            let held_by = IErc20::balanceOfCall {
                owner: to_alloy(owner),
            };
            rpc.answer(at(token), &held_by, &U256::from(held));
        }

        rpc.answer(nft, &ISubscriptionNFT::echoMintingEnabledCall {}, &true);
        let chain = Chain::connect(rpc, Network::ARBITRUM_SEPOLIA)
            .await
            .expect("connects");
        let before = chain.rpc().requests();
        let offers = chain.offers(owner).await.expect("reads");
        assert_eq!(chain.rpc().requests() - before, 1);
        let offer = |payment, costs: [u128; 5], balance| Offer {
            payment,
            costs: costs.to_vec(),
            gas_fees: vec![1, 2, 3, 4, 5],
            balance,
        };
        assert_eq!(
            offers,
            [
                offer(Payment::Usdc, [5, 20, 30, 40, 50], 70),
                // 99 less a tenth, rounded down as the contract does.
                offer(Payment::Echo, [89, 178, 267, 356, 445], 80),
            ]
        );
    }

    #[test]
    fn names_the_operations_as_gas_station_does() {
        let mut mint = [0u8; 32];
        mint[..4].copy_from_slice(b"MINT");
        assert_eq!(GasOp::Purchase.name(), FixedBytes(mint));
        let mut add = [0u8; 32];
        add[..9].copy_from_slice(b"ADD_SLOTS");
        assert_eq!(GasOp::AddSlots.name(), FixedBytes(add));
    }

    #[test]
    fn signs_for_half_as_much_again() {
        assert_eq!(fee_ceiling(100), 150);
        assert_eq!(fee_ceiling(u128::MAX), u128::MAX);
    }
}
