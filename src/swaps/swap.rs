//! The supported interface for running swaps: [`SubmarineSwap`],
//! [`ReverseSwap`] and [`ChainSwap`].
//!
//! Boltz is treated as untrusted. Everything it returns is checked here, and
//! everything it claims about a chain is read again through the caller's own
//! [`ChainClient`], before a handle or a transaction is returned. The one
//! exception is a swap rebuilt from Boltz's restore endpoint, which trusts
//! Boltz for the amount.
//!
//! # Getting a handle
//!
//! - `create` posts the request to Boltz and runs every check the crate has
//!   on the response before returning: script, address, key and hashlock
//!   binding, amount binding against the request and the approved fees,
//!   BIP21, timeout bounds against the chain tip and, for a reverse swap
//!   requested with an address signature, the magic routing hint. A response
//!   that fails a check is never returned.
//! - `from_script` rebuilds a swap from the caller's own storage.
//! - `from_restore` rebuilds a swap from an entry of Boltz's restore endpoint.
//!   Such a swap trusts Boltz for the amount.
//!
//! # Amounts
//!
//! An amount is passed in exactly one place: `verify_server_lockup`, which
//! checks Boltz's lockup through the caller's own chain client and returns a
//! [`VerifiedLockup`]. `claim` takes that proof and no amount. A restored swap
//! obtains the proof from `server_lockup` instead, without an amount. Refunds
//! never take an amount.
//!
//! A lockup that holds less than the amount passed fails with
//! [`Error::LockupUnderfunded`], which names the swap, the output and both
//! amounts. A claim spends one output; `unspent_outputs` lists everything the
//! chain client sees at the address of a swap.
//!
//! [`Error::LockupNotVisible`] and [`Error::LockupNotConfirmed`] mean the
//! chain client has not caught up yet: call again. [`Error::LockupSpent`]
//! means a confirmed transaction already spends the lockup; `spent_outputs`
//! names that transaction, for the caller to compare with the claim or refund
//! it signed.
//!
//! The fees passed to `create` are the fees of the pair the user approved,
//! fetched from Boltz before the swap. They are what the amounts of the
//! response are checked against, so a wallet can show the user the exact
//! result first: see [`ChainFees::server_lock_amount`],
//! [`ReverseFees::onchain_amount`] and [`SubmarineFees::expected_amount`].
//! These mirror Boltz's own arithmetic; its figure can still differ by a
//! satoshi, and the validated response is the amount to act on.
//!
//! # Keys
//!
//! Keys and preimages are passed per call and are not kept in the handles.
//! A handle on Liquid does hold the blinding key of its lockup, which Boltz
//! chose and returned with the swap: it unblinds amounts and spends nothing.
//! Deriving them from a [`SwapMasterKey`](crate::util::secrets::SwapMasterKey)
//! by index, and the preimage from the claim key with
//! [`Preimage::from_swap_key`], is what makes a swap recoverable from the seed
//! alone through `from_restore`.
//!
//! # Setup
//!
//! Every example below uses these clients and keys. The chain client is the
//! caller's own view of both chains; point it at a server the user trusts.
//!
//! ```no_run
//! use boltz_client::boltz::{BoltzApiClientV2, BOLTZ_MAINNET_URL_V2};
//! use boltz_client::network::esplora::{EsploraBitcoinClient, EsploraLiquidClient};
//! use boltz_client::network::{BitcoinChain, LiquidChain, Network};
//! use boltz_client::swaps::ChainClient;
//! use boltz_client::util::secrets::{Preimage, SwapMasterKey};
//! use boltz_client::PublicKey;
//!
//! # fn main() -> Result<(), boltz_client::error::Error> {
//! let boltz = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
//! let chain_client = ChainClient::new()
//!     .with_bitcoin(EsploraBitcoinClient::default(BitcoinChain::Bitcoin, None))
//!     .with_liquid(EsploraLiquidClient::default(LiquidChain::Liquid, None));
//!
//! // One key per role and swap, derived by index. Never reuse an index.
//! let wallet_mnemonic = "..."; // from the wallet's secure storage
//! let master = SwapMasterKey::new(wallet_mnemonic, None, Network::Mainnet)?;
//! let claim_keys = master.derive_swapkey(0)?;
//! let refund_keys = master.derive_swapkey(1)?;
//! let claim_public_key = PublicKey::new(claim_keys.public_key());
//! let refund_public_key = PublicKey::new(refund_keys.public_key());
//! let preimage = Preimage::from_swap_key(&claim_keys);
//! # Ok(())
//! # }
//! ```
//!
//! # Chain swap: bitcoin to Liquid
//!
//! The user locks on one chain and claims what Boltz locks on the other.
//!
//! ```no_run
//! # use boltz_client::boltz::{BoltzApiClientV2, CreateChainRequest};
//! # use boltz_client::error::Error;
//! # use boltz_client::fees::Fee;
//! # use boltz_client::swaps::{ChainClaimParams, ChainClient, ChainSwap, TransactionOptions};
//! # use boltz_client::util::secrets::Preimage;
//! # use boltz_client::{Keypair, PublicKey};
//! # async fn run(boltz: BoltzApiClientV2, chain_client: ChainClient, claim_keys: Keypair,
//! #     refund_keys: Keypair, preimage: Preimage, liquid_address: &str) -> Result<(), Error> {
//! // 1. The fees the user approves, and what they give for this amount.
//! let pair = boltz
//!     .get_chain_pairs()
//!     .await?
//!     .get_btc_to_lbtc_pair()
//!     .ok_or(Error::Protocol("Pair not offered".to_string()))?;
//! let user_lock_sat = 100_000;
//! let will_receive_about = pair.fees.server_lock_amount(user_lock_sat)?;
//!
//! // 2. Create. Every check on the response runs here.
//! let swap = ChainSwap::create(
//!     &boltz,
//!     &chain_client,
//!     CreateChainRequest {
//!         from: "BTC".to_string(),
//!         to: "L-BTC".to_string(),
//!         preimage_hash: preimage.sha256,
//!         claim_public_key: Some(PublicKey::new(claim_keys.public_key())),
//!         refund_public_key: Some(PublicKey::new(refund_keys.public_key())),
//!         user_lock_amount: Some(user_lock_sat),
//!         server_lock_amount: None,
//!         pair_hash: Some(pair.hash.clone()),
//!         referral_id: None,
//!         webhook: None,
//!     },
//!     &pair.fees,
//! )
//! .await?;
//! let response = swap.response().expect("a created swap carries its response");
//!
//! // 3. Persist the response and the two key indices, then pay
//! //    `lockup_details.amount` to `lockup_details.lockup_address`.
//! let pay_to = &response.lockup_details.lockup_address;
//! let pay_sat = response.lockup_details.amount;
//!
//! // 4. Wait until Boltz reports `transaction.server.confirmed`
//! //    (`BoltzApiClientV2::get_swap` or the websocket), then verify its
//! //    lockup on your own chain source. This is the only place an amount
//! //    is passed.
//! let options = TransactionOptions::default();
//! let lockup = swap
//!     .verify_server_lockup(&chain_client, response.claim_details.amount, &options)
//!     .await?;
//!
//! // 5. Claim. No amount: the proof carries it.
//! let tx = swap
//!     .claim(
//!         &lockup,
//!         ChainClaimParams {
//!             claim_keys: &claim_keys,
//!             refund_keys: Some(&refund_keys),
//!             preimage: &preimage,
//!             destination: liquid_address,
//!             fee: Fee::Relative(0.1),
//!             options: &options,
//!         },
//!         &chain_client,
//!         &boltz,
//!     )
//!     .await?;
//! chain_client.broadcast_tx(&tx).await?;
//! # let _ = (will_receive_about, pay_to, pay_sat);
//! # Ok(())
//! # }
//! ```
//!
//! If Boltz rejects the lockup (`transaction.lockupFailed`, for instance a
//! wrong amount), either refund it or accept a new amount:
//!
//! ```no_run
//! # use boltz_client::boltz::{BoltzApiClientV2, ChainFees};
//! # use boltz_client::error::Error;
//! # use boltz_client::fees::Fee;
//! # use boltz_client::swaps::{ChainClient, ChainSwap, RefundParams, TransactionOptions};
//! # use boltz_client::Keypair;
//! # async fn run(swap: ChainSwap, boltz: BoltzApiClientV2, chain_client: ChainClient,
//! #     fees: ChainFees, refund_keys: Keypair, bitcoin_address: &str) -> Result<(), Error> {
//! // Refund: cooperative with Boltz before the timeout, on the script path
//! // within the timeout margin and after it.
//! let tx = swap
//!     .refund(
//!         RefundParams {
//!             keys: &refund_keys,
//!             destination: bitcoin_address,
//!             fee: Fee::Relative(2.0),
//!             options: &TransactionOptions::default(),
//!         },
//!         &chain_client,
//!         &boltz,
//!     )
//!     .await?;
//! chain_client.broadcast_tx(&tx).await?;
//!
//! // Or renegotiate: the quote is checked against what was really locked and
//! // the approved fees before it is accepted. The returned amount is what
//! // `verify_server_lockup` takes afterwards.
//! let accepted_sat = swap.accept_quote(&boltz, &chain_client, &fees).await?;
//! # let _ = accepted_sat;
//! # Ok(())
//! # }
//! ```
//!
//! # Reverse swap: Lightning to chain
//!
//! The user pays a Lightning invoice and claims what Boltz locks on chain.
//!
//! ```no_run
//! # use boltz_client::boltz::{BoltzApiClientV2, CreateReverseRequest};
//! # use boltz_client::error::Error;
//! # use boltz_client::fees::Fee;
//! # use boltz_client::swaps::{ChainClient, ClaimParams, ReverseSwap, TransactionOptions};
//! # use boltz_client::util::secrets::Preimage;
//! # use boltz_client::{Keypair, PublicKey};
//! # async fn run(boltz: BoltzApiClientV2, chain_client: ChainClient, claim_keys: Keypair,
//! #     preimage: Preimage, liquid_address: &str) -> Result<(), Error> {
//! let pair = boltz
//!     .get_reverse_pairs()
//!     .await?
//!     .get_btc_to_lbtc_pair()
//!     .ok_or(Error::Protocol("Pair not offered".to_string()))?;
//! let invoice_sat = 50_000;
//! let will_receive_about = pair.fees.onchain_amount(invoice_sat)?;
//!
//! let swap = ReverseSwap::create(
//!     &boltz,
//!     &chain_client,
//!     CreateReverseRequest {
//!         from: "BTC".to_string(),
//!         to: "L-BTC".to_string(),
//!         claim_public_key: PublicKey::new(claim_keys.public_key()),
//!         invoice: None,
//!         invoice_amount: Some(invoice_sat),
//!         preimage_hash: Some(preimage.sha256),
//!         description: None,
//!         description_hash: None,
//!         address: None,
//!         address_signature: None,
//!         referral_id: None,
//!         webhook: None,
//!     },
//!     &pair.fees,
//!     &preimage,
//! )
//! .await?;
//!
//! // Hand this invoice to the payer. It is a hold invoice: Boltz only
//! // settles it once the claim reveals the preimage.
//! let invoice = swap.invoice().expect("a created swap carries its invoice");
//! // The validated response holds the amount to verify the lockup against.
//! let response = swap.response().expect("a created swap carries its response");
//!
//! // Once Boltz reports `transaction.confirmed` (or `transaction.mempool`
//! // when claiming under the zero-conf option), verify and claim.
//! let options = TransactionOptions::default();
//! let lockup = swap
//!     .verify_server_lockup(&chain_client, response.onchain_amount, &options)
//!     .await?;
//! let tx = swap
//!     .claim(
//!         &lockup,
//!         ClaimParams {
//!             keys: &claim_keys,
//!             preimage: &preimage,
//!             destination: liquid_address,
//!             fee: Fee::Relative(0.1),
//!             options: &options,
//!         },
//!         &chain_client,
//!         &boltz,
//!     )
//!     .await?;
//! chain_client.broadcast_tx(&tx).await?;
//! # let _ = (invoice, will_receive_about);
//! # Ok(())
//! # }
//! ```
//!
//! # Submarine swap: chain to Lightning
//!
//! The user locks coins on chain and Boltz pays a Lightning invoice.
//!
//! ```no_run
//! # use boltz_client::boltz::{BoltzApiClientV2, CreateSubmarineRequest};
//! # use boltz_client::error::Error;
//! # use boltz_client::fees::Fee;
//! # use boltz_client::swaps::{ChainClient, RefundParams, SubmarineSwap, TransactionOptions};
//! # use boltz_client::{Keypair, PublicKey};
//! # async fn run(boltz: BoltzApiClientV2, chain_client: ChainClient, refund_keys: Keypair,
//! #     invoice: String, bitcoin_address: &str) -> Result<(), Error> {
//! let pair = boltz
//!     .get_submarine_pairs()
//!     .await?
//!     .get_btc_to_btc_pair()
//!     .ok_or(Error::Protocol("Pair not offered".to_string()))?;
//!
//! let swap = SubmarineSwap::create(
//!     &boltz,
//!     &chain_client,
//!     CreateSubmarineRequest {
//!         from: "BTC".to_string(),
//!         to: "BTC".to_string(),
//!         invoice: invoice.clone(),
//!         refund_public_key: PublicKey::new(refund_keys.public_key()),
//!         pair_hash: Some(pair.hash.clone()),
//!         referral_id: None,
//!         webhook: None,
//!     },
//!     &pair.fees,
//! )
//! .await?;
//!
//! // Pay exactly `expected_amount` to `address`. Both were validated.
//! let pay_to = swap.address().expect("a created swap carries its address");
//! let pay_sat = swap.expected_amount().expect("and its amount");
//!
//! // When Boltz reports `transaction.claim.pending` it has paid the invoice.
//! // Co-signing its claim is optional and saves Boltz fees; it is refused
//! // unless Boltz proves the payment with the preimage of this invoice.
//! swap.cooperative_claim(&refund_keys, &invoice, &boltz).await?;
//!
//! // If the payment fails instead (`invoice.failedToPay`,
//! // `transaction.lockupFailed`, `swap.expired`), take the coins back.
//! let tx = swap
//!     .refund(
//!         RefundParams {
//!             keys: &refund_keys,
//!             destination: bitcoin_address,
//!             fee: Fee::Relative(2.0),
//!             options: &TransactionOptions::default(),
//!         },
//!         &chain_client,
//!         &boltz,
//!     )
//!     .await?;
//! chain_client.broadcast_tx(&tx).await?;
//! # let _ = (pay_to, pay_sat);
//! # Ok(())
//! # }
//! ```
//!
//! To pay a BOLT12 offer, fetch an invoice for it first. It is checked against
//! the offer before it is returned, because Boltz, which relays it, could
//! answer with an invoice of its own:
//!
//! ```no_run
//! # use boltz_client::boltz::{BoltzApiClientV2, GetBolt12FetchRequest};
//! # use boltz_client::error::Error;
//! # use boltz_client::network::Network;
//! # async fn run(boltz: BoltzApiClientV2, offer: String) -> Result<(), Error> {
//! let request = GetBolt12FetchRequest { offer, amount: 50_000, note: None };
//! let fetched = boltz.get_bolt12_invoice(request, Network::Mainnet).await?;
//! // Pass `fetched.invoice` to `SubmarineSwap::create`.
//! # let _ = fetched;
//! # Ok(())
//! # }
//! ```
//!
//! # Restoring from the seed
//!
//! When local swap data is lost, Boltz's restore endpoint returns what it
//! holds for the swap master key, and the keys are derived again from the
//! index each entry names. Scripts and addresses of an entry are still
//! checked against those keys; the amount is taken from Boltz.
//!
//! ```no_run
//! # use boltz_client::boltz::{BoltzApiClientV2, SwapRestoreType};
//! # use boltz_client::error::Error;
//! # use boltz_client::fees::Fee;
//! # use boltz_client::network::{BitcoinChain, Chain, LiquidChain};
//! # use boltz_client::swaps::{ChainClaimParams, ChainClient, ChainSwap, TransactionOptions};
//! # use boltz_client::util::secrets::{Preimage, SwapMasterKey};
//! # use boltz_client::PublicKey;
//! # async fn run(boltz: BoltzApiClientV2, chain_client: ChainClient, master: SwapMasterKey,
//! #     liquid_address: &str) -> Result<(), Error> {
//! let entries = boltz
//!     .post_swap_restore(&master.get_master_xpub().to_string(), Some("m".to_string()), Some(100))
//!     .await?;
//!
//! for entry in entries.iter().filter(|entry| matches!(entry.swap_type, SwapRestoreType::Chain)) {
//!     let (Some(claim), Some(refund)) = (&entry.claim_details, &entry.refund_details) else {
//!         continue;
//!     };
//!     let claim_keys = master.derive_swapkey(u64::from(claim.key_index))?;
//!     let refund_keys = master.derive_swapkey(u64::from(refund.key_index))?;
//!     let swap = ChainSwap::from_restore(
//!         entry,
//!         Some(PublicKey::new(claim_keys.public_key())),
//!         Some(PublicKey::new(refund_keys.public_key())),
//!         Chain::Bitcoin(BitcoinChain::Bitcoin),
//!         Chain::Liquid(LiquidChain::Liquid),
//!     )?;
//!
//!     // No expected amount: a restored swap trusts Boltz for it.
//!     let options = TransactionOptions::default();
//!     let lockup = swap.server_lockup(&chain_client, &options).await?;
//!     let tx = swap
//!         .claim(
//!             &lockup,
//!             ChainClaimParams {
//!                 claim_keys: &claim_keys,
//!                 refund_keys: Some(&refund_keys),
//!                 preimage: &Preimage::from_swap_key(&claim_keys),
//!                 destination: liquid_address,
//!                 fee: Fee::Relative(0.1),
//!                 options: &options,
//!             },
//!             &chain_client,
//!             &boltz,
//!         )
//!         .await?;
//!     chain_client.broadcast_tx(&tx).await?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! # Things to know
//!
//! - **Confirmations.** A lockup has to be confirmed before it verifies or
//!   claims, unless the zero-conf option of its chain is set with
//!   [`TransactionOptions::with_zero_conf`]. The option is per chain and off
//!   by default; an unconfirmed lockup can be replaced by Boltz.
//! - **Timeouts.** Within a few blocks of the lockup timeout (three by
//!   default, [`TransactionOptions::with_timeout_margin`]) claims and refunds
//!   stop asking Boltz for a signature and take the script path. A claim at
//!   or after the timeout fails unless
//!   [`TransactionOptions::with_claim_after_timeout`] is set, because Boltz
//!   can refund from that block on. Read that option before setting it: a
//!   late claim that loses the race can cost the user their own side.
//! - **Retrying.** [`Error::LockupNotVisible`] and
//!   [`Error::LockupNotConfirmed`] mean the chain source has not caught up
//!   yet: wait and call again. Network errors of the chain source are returned
//!   as they come and are the caller's to retry.
//! - **One output.** Lockup amounts are checked on a single output and never
//!   summed. A lockup split over several outputs does not verify.
//! - **Persistence.** Store the creation response and the key indices before
//!   paying a lockup. `from_script` rebuilds the handle from them, and
//!   `from_restore` is the fallback when they are lost.

use std::fmt;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::secp256k1::Keypair;
use bitcoin::{Amount, PublicKey};
use serde_json::Value;

use super::boltz::{
    BoltzApiClientV2, ChainFees, ChainSwapDetails, ClaimDetails, CreateChainRequest,
    CreateChainResponse, CreateReverseRequest, CreateReverseResponse, CreateSubmarineRequest,
    CreateSubmarineResponse, RefundDetails, ReverseFees, Side, SubmarineFees, SwapRestoreResponse,
    SwapRestoreType, SwapTree, SwapType,
};
use super::validations::{self, LockupAmount, ZeroConfGuard};
use super::wrappers::{
    verify_direct_payment, BtcLikeTransaction, ChainClient, CheckedLockup, LockupOutput,
    SwapScript, SwapTransactionParams, TransactionOptions,
};
use crate::error::Error;
use crate::network::Chain;
use crate::swaps::bitcoin::BtcSwapScript;
use crate::swaps::liquid::LBtcSwapScript;
use crate::util::fees::Fee;
use crate::util::invoice::unix_time;
use crate::util::secrets::Preimage;

/// Proof that the lockup Boltz funded for a swap was checked through the
/// caller's chain client.
///
/// It cannot be constructed by a caller. It is returned by
/// `verify_server_lockup` of [`ReverseSwap`] and [`ChainSwap`], and by
/// `server_lockup` of a swap restored through Boltz, and is what `claim`
/// takes.
#[derive(Clone, Debug)]
pub struct VerifiedLockup {
    swap_id: String,
    lockup: CheckedLockup,
    tip_height: u32,
}

impl VerifiedLockup {
    /// Id of the swap the lockup was verified for.
    pub fn swap_id(&self) -> &str {
        &self.swap_id
    }

    /// Amount the lockup output holds, in satoshis.
    pub fn amount_sat(&self) -> u64 {
        self.lockup.amount.to_sat()
    }

    /// Id of the lockup transaction.
    pub fn txid(&self) -> String {
        match &self.lockup.output {
            LockupOutput::Bitcoin(outpoint, _) => outpoint.txid.to_string(),
            LockupOutput::Liquid(outpoint, _) => outpoint.txid.to_string(),
        }
    }

    /// Index of the lockup output in its transaction.
    pub fn vout(&self) -> u32 {
        match &self.lockup.output {
            LockupOutput::Bitcoin(outpoint, _) => outpoint.vout,
            LockupOutput::Liquid(outpoint, _) => outpoint.vout,
        }
    }

    /// Whether the lockup was seen confirmed and unspent. `false` when it was
    /// verified with the zero-conf option of its chain, which skips that
    /// check.
    pub fn confirmed(&self) -> bool {
        self.lockup.confirmed
    }

    /// Height of the chain tip when the lockup was verified.
    pub fn tip_height(&self) -> u32 {
        self.tip_height
    }
}

/// A payment the payer made directly to the receiver's address under a magic
/// routing hint, as [`ReverseSwap::verify_direct_payment`] saw it through the
/// caller's chain client.
#[derive(Clone, Debug)]
pub struct DirectPayment {
    txid: String,
    vout: u32,
    amount_sat: u64,
    confirmed: bool,
}

impl DirectPayment {
    /// Id of the transaction that pays the receiver.
    pub fn txid(&self) -> &str {
        &self.txid
    }

    /// Index of the output that pays the receiver's address.
    pub fn vout(&self) -> u32 {
        self.vout
    }

    /// Amount that output holds, in satoshis.
    pub fn amount_sat(&self) -> u64 {
        self.amount_sat
    }

    /// Whether the payment is in a block. `false` only when it was verified
    /// with the Liquid zero-conf option.
    pub fn confirmed(&self) -> bool {
        self.confirmed
    }
}

/// An unspent output at the address of a swap, as the caller's chain client
/// lists it. Returned by `unspent_outputs` of the swap handles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnspentOutput {
    pub(crate) txid: String,
    pub(crate) vout: u32,
    pub(crate) amount_sat: Option<u64>,
    pub(crate) confirmed: bool,
}

impl UnspentOutput {
    /// Id of the transaction the output is in.
    pub fn txid(&self) -> &str {
        &self.txid
    }

    /// Index of the output in its transaction.
    pub fn vout(&self) -> u32 {
        self.vout
    }

    /// Amount the output holds, in satoshis. `None` on Liquid for an output
    /// the swap's blinding key does not unblind or that is not L-BTC: a claim
    /// or refund never spends such an output.
    pub fn amount_sat(&self) -> Option<u64> {
        self.amount_sat
    }

    /// Whether the output is in a block.
    pub fn confirmed(&self) -> bool {
        self.confirmed
    }
}

/// An output at the address of a swap that a transaction spends, as the
/// caller's chain client lists it. Returned by `spent_outputs` of the swap
/// handles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentOutput {
    pub(crate) txid: String,
    pub(crate) vout: u32,
    pub(crate) amount_sat: Option<u64>,
    pub(crate) spending_txid: String,
    pub(crate) spend_confirmed: bool,
    pub(crate) spend_height: Option<u32>,
}

impl SpentOutput {
    /// Id of the transaction the output is in.
    pub fn txid(&self) -> &str {
        &self.txid
    }

    /// Index of the output in its transaction.
    pub fn vout(&self) -> u32 {
        self.vout
    }

    /// Amount the output held, in satoshis. `None` on Liquid for an output
    /// the swap's blinding key does not unblind or that is not L-BTC.
    pub fn amount_sat(&self) -> Option<u64> {
        self.amount_sat
    }

    /// Id of the transaction that spends the output: a claim or a refund.
    /// Compare it with the id of the transaction the caller signed to tell
    /// its own spend from the other party's.
    pub fn spending_txid(&self) -> &str {
        &self.spending_txid
    }

    /// Whether the spending transaction is in a block. While it is not, it
    /// can still be replaced or dropped.
    pub fn spend_confirmed(&self) -> bool {
        self.spend_confirmed
    }

    /// Height of the block the spending transaction is in, when the chain
    /// client tells it: with the tip height it gives the number of
    /// confirmations, for a caller that waits for more than one before it
    /// treats a spend as final. `None` while the transaction is not in a
    /// block.
    pub fn spend_height(&self) -> Option<u32> {
        self.spend_height
    }
}

/// What a claim of Boltz's lockup needs besides the [`VerifiedLockup`].
#[derive(Clone, Copy)]
pub struct ClaimParams<'a> {
    /// Keys of the claim public key the swap was created with.
    pub keys: &'a Keypair,
    pub preimage: &'a Preimage,
    /// Address the claimed coins are sent to.
    pub destination: &'a str,
    pub fee: Fee,
    pub options: &'a TransactionOptions,
}

/// What a claim of a chain swap needs besides the [`VerifiedLockup`].
#[derive(Clone, Copy)]
pub struct ChainClaimParams<'a> {
    /// Keys of the claim public key the swap was created with.
    pub claim_keys: &'a Keypair,
    /// Keys of the refund public key the swap was created with. In a
    /// cooperative claim they sign Boltz's claim of the user's lockup, in
    /// exchange for Boltz's signature of this claim. Required for a
    /// cooperative claim whenever the swap has its lockup side; `None` only
    /// for a claim on the script path, or for a chain swap restored without
    /// its refund side, where they are ignored.
    pub refund_keys: Option<&'a Keypair>,
    pub preimage: &'a Preimage,
    /// Address the claimed coins are sent to.
    pub destination: &'a str,
    pub fee: Fee,
    pub options: &'a TransactionOptions,
}

/// What a refund of the user's own lockup needs.
#[derive(Clone, Copy)]
pub struct RefundParams<'a> {
    /// Keys of the refund public key the swap was created with.
    pub keys: &'a Keypair,
    /// Address the refunded coins are sent to.
    pub destination: &'a str,
    pub fee: Fee,
    pub options: &'a TransactionOptions,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Origin {
    Created,
    Stored,
    Restored,
}

fn chain_of(symbol: &str, chain_client: &ChainClient) -> Result<Chain, Error> {
    match symbol {
        "BTC" => Ok(Chain::Bitcoin(
            chain_client.require_bitcoin_client()?.network(),
        )),
        "L-BTC" => Ok(Chain::Liquid(
            chain_client.require_liquid_client()?.network(),
        )),
        other => Err(Error::Protocol(format!(
            "Unsupported swap currency: {other}"
        ))),
    }
}

async fn tip_of(chain: Chain, chain_client: &ChainClient) -> Result<u32, Error> {
    match chain {
        Chain::Bitcoin(_) => {
            chain_client
                .require_bitcoin_client()?
                .get_tip_height()
                .await
        }
        Chain::Liquid(_) => chain_client.require_liquid_client()?.get_tip_height().await,
    }
}

struct RestoredSide<'a> {
    tree: &'a SwapTree,
    lockup_address: &'a str,
    server_public_key: &'a str,
    timeout_block_height: u32,
    blinding_key: &'a Option<String>,
}

impl<'a> From<&'a ClaimDetails> for RestoredSide<'a> {
    fn from(details: &'a ClaimDetails) -> Self {
        Self {
            tree: &details.tree,
            lockup_address: &details.lockup_address,
            server_public_key: &details.server_public_key,
            timeout_block_height: details.timeout_block_height,
            blinding_key: &details.blinding_key,
        }
    }
}

impl<'a> From<&'a RefundDetails> for RestoredSide<'a> {
    fn from(details: &'a RefundDetails) -> Self {
        Self {
            tree: &details.tree,
            lockup_address: &details.lockup_address,
            server_public_key: &details.server_public_key,
            timeout_block_height: details.timeout_block_height,
            blinding_key: &details.blinding_key,
        }
    }
}

impl RestoredSide<'_> {
    fn script(
        &self,
        swap_id: &str,
        swap_type: SwapType,
        side: Option<Side>,
        our_pubkey: PublicKey,
        chain: Chain,
    ) -> Result<SwapScript, Error> {
        let server_public_key = PublicKey::from_str(self.server_public_key)
            .map_err(|e| Error::Protocol(format!("Invalid server public key: {e}")))?;
        let script = match (swap_type, side) {
            (SwapType::Submarine, _) => {
                let response = CreateSubmarineResponse {
                    accept_zero_conf: false,
                    address: self.lockup_address.to_string(),
                    bip21: String::new(),
                    claim_public_key: server_public_key,
                    expected_amount: 0,
                    id: swap_id.to_string(),
                    referral_id: None,
                    swap_tree: self.tree.clone(),
                    timeout_block_height: u64::from(self.timeout_block_height),
                    blinding_key: self.blinding_key.clone(),
                };
                match chain {
                    Chain::Bitcoin(_) => SwapScript::from_bitcoin(
                        BtcSwapScript::submarine_from_swap_resp(&response, our_pubkey)?,
                    ),
                    Chain::Liquid(_) => SwapScript::from_liquid(
                        LBtcSwapScript::submarine_from_swap_resp(&response, our_pubkey)?,
                    ),
                }
            }
            (SwapType::ReverseSubmarine, _) => {
                let response = CreateReverseResponse {
                    id: swap_id.to_string(),
                    invoice: None,
                    swap_tree: self.tree.clone(),
                    lockup_address: self.lockup_address.to_string(),
                    refund_public_key: server_public_key,
                    timeout_block_height: self.timeout_block_height,
                    onchain_amount: 0,
                    blinding_key: self.blinding_key.clone(),
                };
                match chain {
                    Chain::Bitcoin(_) => SwapScript::from_bitcoin(
                        BtcSwapScript::reverse_from_swap_resp(&response, our_pubkey)?,
                    ),
                    Chain::Liquid(_) => SwapScript::from_liquid(
                        LBtcSwapScript::reverse_from_swap_resp(&response, our_pubkey)?,
                    ),
                }
            }
            (SwapType::Chain, Some(side)) => {
                let details = ChainSwapDetails {
                    swap_tree: self.tree.clone(),
                    lockup_address: self.lockup_address.to_string(),
                    server_public_key,
                    timeout_block_height: self.timeout_block_height,
                    amount: 0,
                    blinding_key: self.blinding_key.clone(),
                    refund_address: None,
                    claim_address: None,
                    bip21: None,
                };
                match chain {
                    Chain::Bitcoin(_) => SwapScript::from_bitcoin(
                        BtcSwapScript::chain_from_swap_resp(side, details, our_pubkey)?,
                    ),
                    Chain::Liquid(_) => SwapScript::from_liquid(
                        LBtcSwapScript::chain_from_swap_resp(side, details, our_pubkey)?,
                    ),
                }
            }
            (SwapType::Chain, None) => {
                return Err(Error::Protocol(
                    "Chain swap script needs a side".to_string(),
                ))
            }
        };
        script.validate_address(chain, self.lockup_address)?;
        Ok(script)
    }
}

fn validate_restored_hashlock(script: &SwapScript, details: &ClaimDetails) -> Result<(), Error> {
    validations::validate_hashlock(
        &script.hashlock(),
        &Preimage::from_sha256_str(&details.preimage_hash)?.hash160,
    )
}

async fn lockup(
    script: &SwapScript,
    swap_id: &str,
    chain_client: &ChainClient,
    options: &TransactionOptions,
    amount: LockupAmount,
) -> Result<VerifiedLockup, Error> {
    let (timeout_guard, _) = script
        .claim_timeout_guard(chain_client, Some(options), false)
        .await?;
    let tip_height = timeout_guard.tip_height().ok_or(Error::Protocol(
        "Chain tip is not known for this lockup".to_string(),
    ))?;
    let lockup = script
        .check_lockup(chain_client, Some(options), amount)
        .await
        .map_err(|e| e.for_swap(swap_id))?;
    Ok(VerifiedLockup {
        swap_id: swap_id.to_string(),
        lockup,
        tip_height,
    })
}

async fn verify_lockup(
    script: &SwapScript,
    swap_id: &str,
    chain_client: &ChainClient,
    expected_amount_sat: u64,
    options: &TransactionOptions,
) -> Result<VerifiedLockup, Error> {
    validations::validate_expected_amount_positive(expected_amount_sat)?;
    lockup(
        script,
        swap_id,
        chain_client,
        options,
        LockupAmount::AtLeast(Amount::from_sat(expected_amount_sat)),
    )
    .await
}

async fn restored_lockup(
    origin: Origin,
    script: &SwapScript,
    swap_id: &str,
    restored_amount_sat: Option<u64>,
    chain_client: &ChainClient,
    options: &TransactionOptions,
) -> Result<VerifiedLockup, Error> {
    validations::validate_restored_origin(origin == Origin::Restored)?;
    lockup(
        script,
        swap_id,
        chain_client,
        options,
        LockupAmount::restored(restored_amount_sat),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn claim(
    script: &SwapScript,
    swap_id: &str,
    lockup: &VerifiedLockup,
    keys: &Keypair,
    preimage: &Preimage,
    destination: &str,
    fee: Fee,
    options: TransactionOptions,
    script_path_fallback: bool,
    chain_client: &ChainClient,
    boltz_client: &BoltzApiClientV2,
) -> Result<BtcLikeTransaction, Error> {
    validations::validate_lockup_swap_id(&lockup.swap_id, swap_id)?;
    validations::validate_claim_confirmation(lockup.lockup.confirmed, options.zero_conf(script))?;
    script.validate_claim_inputs(chain_client, preimage, destination)?;
    let (timeout_guard, cooperative) = script
        .claim_timeout_guard(chain_client, Some(&options), options.cooperative())
        .await?;
    script
        .recheck_claim_lockup(chain_client, &lockup.lockup)
        .await?;
    let params = SwapTransactionParams {
        keys: *keys,
        output_address: destination.to_string(),
        fee,
        swap_id: swap_id.to_string(),
        chain_client,
        boltz_client,
        options: Some(options.clone()),
    };
    let signed = script
        .sign_checked_claim(
            &lockup.lockup,
            timeout_guard,
            cooperative,
            preimage,
            params.clone(),
        )
        .await;
    match signed {
        Err(first) if cooperative && script_path_fallback => {
            let fallback = async {
                let (timeout_guard, _) = script
                    .claim_timeout_guard(chain_client, Some(&options), false)
                    .await?;
                script
                    .recheck_claim_lockup(chain_client, &lockup.lockup)
                    .await?;
                script
                    .sign_checked_claim(&lockup.lockup, timeout_guard, false, preimage, params)
                    .await
            }
            .await;
            match first {
                Error::PreimageSent(_) => fallback.map_err(Error::preimage_sent),
                _ => fallback,
            }
        }
        signed => signed,
    }
}

#[allow(deprecated)]
async fn refund(
    script: &SwapScript,
    swap_id: &str,
    params: RefundParams<'_>,
    chain_client: &ChainClient,
    boltz_client: &BoltzApiClientV2,
) -> Result<BtcLikeTransaction, Error> {
    script
        .construct_refund(SwapTransactionParams {
            keys: *params.keys,
            output_address: params.destination.to_string(),
            fee: params.fee,
            swap_id: swap_id.to_string(),
            chain_client,
            boltz_client,
            options: Some(params.options.clone()),
        })
        .await
}

/// A submarine swap: the user locks coins on chain and Boltz pays a Lightning
/// invoice.
#[derive(Clone)]
pub struct SubmarineSwap {
    id: String,
    script: SwapScript,
    invoice: Option<String>,
    response: Option<CreateSubmarineResponse>,
    restored_amount: Option<u64>,
}

impl fmt::Debug for SubmarineSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubmarineSwap")
            .field("id", &self.id)
            .field("script", &self.script)
            .finish_non_exhaustive()
    }
}

impl SubmarineSwap {
    /// Creates the swap at Boltz and validates the response: the lockup
    /// script, address and keys, the hashlock against the invoice, the amount
    /// to lock against the invoice amount and `fees` (the fees of the pair the
    /// user approved), the BIP21 and the timeout against the tip of the lockup
    /// chain, read through `chain_client`.
    ///
    /// - `request.from` names the chain the user locks on (`"BTC"` or
    ///   `"L-BTC"`); `chain_client` needs a client for it, because the tip is
    ///   read from there.
    /// - `fees` are the fees of the pair as the user saw them. A response
    ///   asking for more than the invoice amount plus those fees (one satoshi
    ///   of rounding allowed) is rejected, so fetch them once, show them,
    ///   and pass the same value here.
    /// - `request.invoice` has to be for the network of the lockup chain and
    ///   not expired, BOLT11 or BOLT12: checked before Boltz is contacted, and
    ///   the expiry again on the response. The check holds at creation only;
    ///   an invoice can expire before the lockup is paid.
    /// - Nothing is locked by this call. The swap exists at Boltz afterwards,
    ///   but no funds are at risk until the caller pays
    ///   [`Self::expected_amount`] to [`Self::address`].
    /// - Store [`Self::response`] and the index of the refund key before
    ///   paying: they are what [`Self::from_script`] needs to refund later.
    /// - An error means the response was not accepted; do not pay an address
    ///   obtained any other way.
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateSubmarineRequest,
        fees: &SubmarineFees,
    ) -> Result<Self, Error> {
        let chain = chain_of(&request.from, chain_client)?;
        validations::validate_submarine_request(&request.invoice, chain, unix_time())?;
        let tip = tip_of(chain, chain_client).await?;
        let response = boltz_client.post_swap_req(&request).await?;
        Self::from_response(&request, response, fees, chain, tip, unix_time())
    }

    fn from_response(
        request: &CreateSubmarineRequest,
        response: CreateSubmarineResponse,
        fees: &SubmarineFees,
        chain: Chain,
        tip: u32,
        now: Duration,
    ) -> Result<Self, Error> {
        response.validate(&request.invoice, &request.refund_public_key, chain, fees)?;
        validations::validate_invoice_expiry(&request.invoice, now)?;
        response.validate_timeout(chain, tip)?;
        let script =
            SwapScript::submarine_from_swap_resp(chain, &response, request.refund_public_key)?;
        Ok(Self {
            id: response.id.clone(),
            script,
            invoice: Some(request.invoice.clone()),
            response: Some(response),
            restored_amount: None,
        })
    }

    /// Rebuilds the swap from a script in the caller's own storage.
    ///
    /// The script is built from the stored creation response with
    /// [`SwapScript::submarine_from_swap_resp`], from the response and the
    /// refund public key. The result is not compared with the response's
    /// lockup address again: pass the key the swap was created with. Nothing
    /// is fetched and Boltz is not contacted.
    ///
    /// A swap rebuilt this way can [`Self::refund`]. It carries no invoice,
    /// response, address or amount: those accessors return `None`.
    /// [`Self::cooperative_claim`] then checks Boltz's preimage against the
    /// invoice the caller passes and against the hashlock of the script, so
    /// a wrong invoice is refused instead of being signed for. Fails for a
    /// script of another swap type.
    pub fn from_script(script: SwapScript, swap_id: impl Into<String>) -> Result<Self, Error> {
        validations::validate_script_swap_type(script.swap_type(), SwapType::Submarine)?;
        Ok(Self {
            id: swap_id.into(),
            script,
            invoice: None,
            response: None,
            restored_amount: None,
        })
    }

    /// Rebuilds the swap from an entry of Boltz's restore endpoint.
    /// `refund_public_key` is the user's key at the entry's key index and
    /// `chain` the chain the user locked on. Fails unless the entry's swap
    /// tree and keys make up its lockup address.
    ///
    /// Boltz is trusted for what it reports about the swap, but not for the
    /// script: a tree that does not hash to the lockup address with the
    /// user's key is rejected, so a refund built from the result can only
    /// spend the user's own lockup. The invoice of the entry is kept, which
    /// lets [`Self::cooperative_claim`] work on a restored swap.
    /// [`Self::restored_amount_sat`] is for display only.
    pub fn from_restore(
        entry: &SwapRestoreResponse,
        refund_public_key: PublicKey,
        chain: Chain,
    ) -> Result<Self, Error> {
        validations::validate_restore_type(
            &entry.id,
            &entry.swap_type,
            matches!(entry.swap_type, SwapRestoreType::Submarine),
        )?;
        let details = entry.refund_details.as_ref().ok_or(Error::Protocol(
            "Restored submarine swap has no refund details".to_string(),
        ))?;
        let script = RestoredSide::from(details).script(
            &entry.id,
            SwapType::Submarine,
            None,
            refund_public_key,
            chain,
        )?;
        Ok(Self {
            id: entry.id.clone(),
            script,
            invoice: entry.invoice.clone(),
            response: None,
            restored_amount: details.amount,
        })
    }

    /// The id Boltz gave the swap: what its status is queried and subscribed
    /// with.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The lockup script of the swap.
    pub fn script(&self) -> &SwapScript {
        &self.script
    }

    /// The validated response of Boltz. `None` unless the swap was made with
    /// [`Self::create`].
    pub fn response(&self) -> Option<&CreateSubmarineResponse> {
        self.response.as_ref()
    }

    /// The amount of the user's lockup, in satoshis, as the entry of Boltz's
    /// restore endpoint states it. For display: it is not checked against
    /// the chain. `None` unless the swap was made with [`Self::from_restore`]
    /// and the entry carries an amount.
    pub fn restored_amount_sat(&self) -> Option<u64> {
        self.restored_amount
    }

    /// The validated address to lock coins at. `None` unless the swap was
    /// made with [`Self::create`].
    pub fn address(&self) -> Option<&str> {
        self.response
            .as_ref()
            .map(|response| response.address.as_str())
    }

    /// The validated amount to lock, in satoshis. `None` unless the swap was
    /// made with [`Self::create`].
    pub fn expected_amount(&self) -> Option<u64> {
        self.response
            .as_ref()
            .map(|response| response.expected_amount)
    }

    /// The validated BIP21 URI paying [`Self::expected_amount`] to
    /// [`Self::address`]. `None` unless the swap was made with
    /// [`Self::create`].
    pub fn bip21(&self) -> Option<&str> {
        self.response
            .as_ref()
            .map(|response| response.bip21.as_str())
    }

    /// Signs Boltz's claim of the user's lockup together with Boltz, after
    /// checking that the preimage Boltz presents is the one of `invoice`: the
    /// proof that the invoice was paid. Fails when `invoice` is not the
    /// invoice the swap was created or restored with.
    ///
    /// Call it when Boltz reports `transaction.claim.pending`. It is
    /// optional: if it is never called, Boltz claims on the script path with
    /// the preimage, which costs Boltz more fees and changes nothing for the
    /// user. No signature leaves this call unless the preimage Boltz sends
    /// hashes to the payment hash of `invoice` and opens the hashlock of the
    /// swap script, so a signature can never help Boltz take a lockup whose
    /// invoice it did not pay. `keys` is the
    /// refund keypair of the swap. Signing gives up the cooperative refund of
    /// this lockup, which is the point: the invoice is paid.
    #[allow(deprecated)]
    pub async fn cooperative_claim(
        &self,
        keys: &Keypair,
        invoice: &str,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<Value, Error> {
        validations::validate_swap_invoice(self.invoice.as_deref(), invoice)?;
        self.script
            .submarine_cooperative_claim(&self.id, keys, invoice, boltz_client)
            .await
    }

    /// Every unspent output at the lockup address of this swap, as
    /// `chain_client` lists them, confirmed or not: what the user sent there
    /// and has not been claimed or refunded. An output a transaction in the
    /// mempool spends is left out. On Liquid a refund spends one output, so
    /// several outputs take several refunds.
    pub async fn unspent_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<UnspentOutput>, Error> {
        self.script.unspent_outputs(chain_client).await
    }

    /// Every output at the lockup address of this swap that a transaction
    /// `chain_client` knows spends, with that transaction: Boltz's claim or
    /// the user's refund, in a block or not
    /// ([`SpentOutput::spend_confirmed`]). Compare
    /// [`SpentOutput::spending_txid`] with the refund the caller signed to
    /// tell the two apart. Fails on a chain client that cannot list spent
    /// outputs.
    pub async fn spent_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<SpentOutput>, Error> {
        self.script.spent_outputs(chain_client).await
    }

    /// Refunds the user's own lockup. Takes no amount: on Bitcoin every
    /// output at the lockup script is refunded, on Liquid the largest L-BTC
    /// output the swap's blinding key unblinds. Within the timeout margin of
    /// the lockup timeout, and after it, the refund is built on the script
    /// path, without Boltz's signature.
    ///
    /// - Before the timeout the refund is cooperative: Boltz co-signs a
    ///   key-path spend, and only for a swap it considers failed
    ///   (`invoice.failedToPay`, `transaction.lockupFailed`, `swap.expired`).
    ///   Its refusal for a healthy swap comes back as the error. The lockup
    ///   does not have to be confirmed.
    /// - With [`TransactionOptions::with_cooperative`] set to `false` the
    ///   refund is built on the script path at any time. Such a transaction
    ///   carries the timeout as its locktime and the network rejects it until
    ///   that block: building it early is safe, broadcasting it early fails.
    /// - The lockup is read through `chain_client`. When the chain client
    ///   cannot list it (an error, or on Liquid nothing at the address), Boltz
    ///   is asked which transaction it is, and the chain client has to return
    ///   that transaction: nothing Boltz says about it is taken unchecked, and
    ///   a script-path refund asks Boltz for nothing else. A refund built
    ///   this way spends the one output of that transaction that pays the
    ///   script. When the lockup is not found the call fails and can be
    ///   repeated.
    /// - The returned transaction is not broadcast. Send it with
    ///   [`ChainClient::broadcast_tx`]; `params.destination` receives
    ///   everything at the script minus `params.fee`.
    pub async fn refund(
        &self,
        params: RefundParams<'_>,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        refund(&self.script, &self.id, params, chain_client, boltz_client).await
    }
}

/// A reverse swap: the user pays a Lightning invoice and claims the coins
/// Boltz locks on chain.
#[derive(Clone)]
pub struct ReverseSwap {
    id: String,
    script: SwapScript,
    origin: Origin,
    response: Option<CreateReverseResponse>,
    restored_amount: Option<u64>,
    requested_address: Option<String>,
}

impl fmt::Debug for ReverseSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReverseSwap")
            .field("id", &self.id)
            .field("script", &self.script)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl ReverseSwap {
    /// Creates the swap at Boltz and validates the response: the lockup
    /// script, address and keys against the claim key of `request`, the
    /// hashlock and the invoice against `preimage`, the invoice amount against
    /// the request, Boltz's lockup amount against `fees` (the fees of the pair
    /// the user approved), the timeout against the tip of the lockup chain,
    /// read through `chain_client`, and the magic routing hint whenever the
    /// request carries an address signature.
    ///
    /// - `preimage` has to be the one `request.preimage_hash` commits to; a
    ///   mismatch is rejected before Boltz is contacted. Keep it secret until
    ///   the claim: whoever learns it can settle the invoice.
    /// - `request.to` names the chain Boltz locks on; `chain_client` needs a
    ///   client for it.
    /// - The invoice of the response is checked to carry the requested amount
    ///   and the hash of `preimage`, so paying it cannot settle without the
    ///   claim revealing the preimage. A response without an invoice is
    ///   rejected unless the request carried one.
    /// - With `request.address` and `request.address_signature` set, Boltz
    ///   embeds a magic routing hint that lets a payer who supports it pay the
    ///   address directly. The hint is validated here; a direct payment is
    ///   then checked with [`Self::verify_direct_payment`], not claimed.
    /// - Store [`Self::response`], the claim key index and the amount
    ///   expected on chain before handing out the invoice.
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateReverseRequest,
        fees: &ReverseFees,
        preimage: &Preimage,
    ) -> Result<Self, Error> {
        let chain = chain_of(&request.to, chain_client)?;
        validations::validate_requested_preimage(request.preimage_hash, preimage)?;
        let tip = tip_of(chain, chain_client).await?;
        let response = boltz_client.post_reverse_req(request.clone()).await?;
        Self::from_response(&request, response, fees, preimage, chain, tip)
    }

    fn from_response(
        request: &CreateReverseRequest,
        response: CreateReverseResponse,
        fees: &ReverseFees,
        preimage: &Preimage,
        chain: Chain,
        tip: u32,
    ) -> Result<Self, Error> {
        response.validate(preimage, &request.claim_public_key, chain, request, fees)?;
        response.validate_timeout(chain, tip)?;
        if request.address_signature.is_some() {
            response.validate_magic_routing_hint(&request.claim_public_key)?;
        } else {
            response.validate_no_magic_routing_hint()?;
        }
        let script =
            SwapScript::reverse_from_swap_resp(chain, &response, request.claim_public_key)?;
        Ok(Self {
            id: response.id.clone(),
            script,
            origin: Origin::Created,
            response: Some(response),
            restored_amount: None,
            requested_address: request.address.clone(),
        })
    }

    /// Rebuilds the swap from a script in the caller's own storage. The
    /// amount Boltz has to lock comes from that storage too, and is passed to
    /// [`Self::verify_server_lockup`].
    ///
    /// The script is built from the stored creation response with
    /// [`SwapScript::reverse_from_swap_resp`]. Nothing is fetched. The result
    /// verifies and claims like a created swap; [`Self::server_lockup`],
    /// which skips the amount, is refused for it. The address the swap was
    /// requested with is not known to a rebuilt swap, so
    /// [`Self::verify_direct_payment`] cannot bind the address it is given
    /// to the request: pass the address stored with the swap. Fails for a
    /// script of another swap type.
    pub fn from_script(script: SwapScript, swap_id: impl Into<String>) -> Result<Self, Error> {
        validations::validate_script_swap_type(script.swap_type(), SwapType::ReverseSubmarine)?;
        Ok(Self {
            id: swap_id.into(),
            script,
            origin: Origin::Stored,
            response: None,
            restored_amount: None,
            requested_address: None,
        })
    }

    /// Rebuilds the swap from an entry of Boltz's restore endpoint.
    /// `claim_public_key` is the user's key at the entry's key index and
    /// `chain` the chain Boltz locks on. Fails unless the entry's swap tree
    /// and keys make up its lockup address and its preimage hash is the
    /// script's hashlock.
    ///
    /// A restored swap trusts Boltz for the amount: its lockup is read with
    /// [`Self::server_lockup`], without an expected amount.
    pub fn from_restore(
        entry: &SwapRestoreResponse,
        claim_public_key: PublicKey,
        chain: Chain,
    ) -> Result<Self, Error> {
        validations::validate_restore_type(
            &entry.id,
            &entry.swap_type,
            matches!(entry.swap_type, SwapRestoreType::Reverse),
        )?;
        let details = entry.claim_details.as_ref().ok_or(Error::Protocol(
            "Restored reverse swap has no claim details".to_string(),
        ))?;
        let script = RestoredSide::from(details).script(
            &entry.id,
            SwapType::ReverseSubmarine,
            None,
            claim_public_key,
            chain,
        )?;
        validate_restored_hashlock(&script, details)?;
        Ok(Self {
            id: entry.id.clone(),
            script,
            origin: Origin::Restored,
            response: None,
            restored_amount: details.amount,
            requested_address: None,
        })
    }

    /// The id Boltz gave the swap: what its status is queried and subscribed
    /// with.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The lockup script of the swap.
    pub fn script(&self) -> &SwapScript {
        &self.script
    }

    /// The validated response of Boltz. `None` unless the swap was made with
    /// [`Self::create`].
    pub fn response(&self) -> Option<&CreateReverseResponse> {
        self.response.as_ref()
    }

    /// The amount of the lockup Boltz funds, in satoshis, as the entry of Boltz's
    /// restore endpoint states it. It is not checked against the chain:
    /// [`Self::server_lockup`] only uses it to pick the lockup among several
    /// outputs. `None` unless the swap was made with [`Self::from_restore`]
    /// and the entry carries an amount.
    pub fn restored_amount_sat(&self) -> Option<u64> {
        self.restored_amount
    }

    /// The validated invoice to pay. `None` unless the swap was made with
    /// [`Self::create`] and Boltz returned an invoice.
    pub fn invoice(&self) -> Option<&str> {
        self.response
            .as_ref()
            .and_then(|response| response.invoice.as_deref())
    }

    /// Checks Boltz's lockup through `chain_client` and returns the proof
    /// [`Self::claim`] takes. This is the one place an amount is passed.
    ///
    /// Before returning, all of these hold:
    /// - the output pays the swap's script;
    /// - it is confirmed and not spent by a confirmed transaction, unless the
    ///   zero-conf option of its chain is set in `options`
    ///   ([`TransactionOptions::with_zero_conf`]). Under that option the
    ///   chain client has to list it and know no transaction that spends it,
    ///   unconfirmed ones included, also for a lockup given with
    ///   [`TransactionOptions::with_lockup_tx`]: otherwise this fails with
    ///   [`Error::LockupNotVisible`], for the caller to retry, or
    ///   [`Error::LockupSpent`];
    /// - on Liquid, it unblinds with the swap's blinding key to the L-BTC of
    ///   the chain client's network;
    /// - it holds at least `expected_amount_sat`, which has to be above zero.
    ///   While only a smaller output is confirmed and an unconfirmed one
    ///   holds the amount, this fails with [`Error::LockupNotConfirmed`];
    /// - the lockup timeout is not reached: at or after it this fails with
    ///   [`Error::LockupTimeoutReached`] unless
    ///   [`TransactionOptions::with_claim_after_timeout`] is set.
    ///
    /// A lockup that a confirmed transaction already spends, the caller's own
    /// claim or Boltz's refund, is no longer among the outputs the chain
    /// client lists. Once such a spend of an output holding at least
    /// `expected_amount_sat` is in a block this fails with
    /// [`Error::LockupSpent`], not with the retryable
    /// [`Error::LockupNotVisible`] or [`Error::LockupNotConfirmed`], and
    /// [`Self::spent_outputs`] names the spending transaction. A chain client
    /// that cannot list spent outputs
    /// (`get_spent_address_outputs`) keeps the retryable error. One
    /// confirmation of the spend is enough for this answer; a caller that
    /// wants more before it gives up on a claim reads
    /// [`SpentOutput::spend_height`]. The timeout is checked first: at or
    /// after it, a lockup Boltz refunded reads as
    /// [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set.
    ///
    /// Limitation: the amount is checked on a single output, and that output
    /// is the one the claim spends. On Bitcoin the largest qualifying output
    /// at the script is taken; on Liquid the largest L-BTC output the
    /// swap's blinding key unblinds. Outputs are never summed, so a lockup split over several
    /// outputs fails unless one of them alone holds the expected amount.
    pub async fn verify_server_lockup(
        &self,
        chain_client: &ChainClient,
        expected_amount_sat: u64,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        verify_lockup(
            &self.script,
            &self.id,
            chain_client,
            expected_amount_sat,
            options,
        )
        .await
    }

    /// Reads Boltz's lockup of a swap made with [`Self::from_restore`],
    /// trusting Boltz for the amount. Runs every check of
    /// [`Self::verify_server_lockup`] except the amount comparison, on the
    /// same single output: no amount is refused, and the lockup returned
    /// carries what its output holds.
    ///
    /// The amount of Boltz's restore entry ([`Self::restored_amount_sat`])
    /// only picks the output: the largest confirmed output is taken once it
    /// holds at least that, whatever else is at the address. While none
    /// does, or the entry states no amount, Boltz's lockup cannot be told
    /// from a small output anyone can send to the address: the largest
    /// output is taken, and unless zero-conf is set this fails with
    /// [`Error::LockupNotConfirmed`], for the caller to retry, while an
    /// output larger than the largest confirmed one is still confirming. A
    /// client that has the amount in its own records can call
    /// [`Self::verify_server_lockup`] with it instead, which refuses a
    /// lockup that holds less. Fails for a swap that was not restored
    /// through Boltz.
    pub async fn server_lockup(
        &self,
        chain_client: &ChainClient,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        restored_lockup(
            self.origin,
            &self.script,
            &self.id,
            self.restored_amount,
            chain_client,
            options,
        )
        .await
    }

    /// Every unspent output at the lockup address of this swap, as
    /// `chain_client` lists them: Boltz's lockup and anything else sent
    /// there, confirmed or not. A claim spends one output, the one
    /// [`Self::verify_server_lockup`] returns; this shows what else is at the
    /// address, before or after a claim. An output a transaction in the
    /// mempool spends is left out, so a claim just broadcast no longer shows.
    /// Nothing is checked beyond the address, so it does not stand in for
    /// `verify_server_lockup`, and the list is as complete as the chain
    /// client's own listing.
    pub async fn unspent_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<UnspentOutput>, Error> {
        self.script.unspent_outputs(chain_client).await
    }

    /// Every output at the lockup address of this swap that a transaction
    /// `chain_client` knows spends, with that transaction: the caller's
    /// claim or Boltz's refund, in a block or not
    /// ([`SpentOutput::spend_confirmed`]). Compare
    /// [`SpentOutput::spending_txid`] with the claim the caller signed to
    /// tell the two apart: once a confirmed transaction that is not that
    /// claim spends the lockup, the claim can no longer be made. Fails on a
    /// chain client that cannot list spent outputs.
    pub async fn spent_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<SpentOutput>, Error> {
        self.script.spent_outputs(chain_client).await
    }

    /// Verifies a payment the payer made directly to the receiver's address
    /// under the magic routing hint of this swap, in place of paying the
    /// invoice. Liquid only.
    ///
    /// The status update `transaction.direct` and the transaction Boltz sends
    /// with it are not a source of truth: they only say where to look. This
    /// reads transaction `txid` through `chain_client` and checks that copy.
    /// Before returning, all of these hold:
    /// - `claim_address` is an address of the chain client's network, and the
    ///   address the swap was requested with when the swap was made with
    ///   [`Self::create`];
    /// - an output of the transaction pays that address;
    /// - it is the L-BTC of the network; a confidential output is unblinded
    ///   with `blinding_key`, the blinding key of the address;
    /// - it holds at least `expected_amount_sat`, which has to be above zero;
    /// - the transaction is in a block, unless the Liquid zero-conf option is
    ///   set in `options` ([`TransactionOptions::with_zero_conf`]): otherwise
    ///   this fails with [`Error::LockupNotConfirmed`], for the caller to
    ///   retry.
    ///
    /// The amount is passed here because this is where the receiver states
    /// what it accepts in place of the swap's payout. The handle does not
    /// derive it: the amount Boltz announces to the payer is its own figure,
    /// the on-chain amount of the swap less Boltz's estimate of the claim
    /// fee, and is not part of the validated response.
    ///
    /// The address has to come from a wallet dedicated to swaps that never
    /// reuses an address. With a reused address an older payment to it can
    /// be taken for the payment of this swap.
    pub async fn verify_direct_payment(
        &self,
        chain_client: &ChainClient,
        txid: &str,
        claim_address: &str,
        blinding_key: Option<bitcoin::secp256k1::SecretKey>,
        expected_amount_sat: u64,
        options: &TransactionOptions,
    ) -> Result<DirectPayment, Error> {
        validations::validate_expected_direct_amount(expected_amount_sat)?;
        validations::validate_direct_address(self.requested_address.as_deref(), claim_address)?;
        let seen = verify_direct_payment(
            chain_client,
            txid,
            claim_address,
            blinding_key,
            Amount::from_sat(expected_amount_sat),
            options.zero_conf_liquid(),
        )
        .await?;
        Ok(DirectPayment {
            txid: seen.txid.to_string(),
            vout: seen.vout,
            amount_sat: seen.amount.to_sat(),
            confirmed: seen.confirmed,
        })
    }

    /// Claims the verified lockup. Takes no amount.
    ///
    /// Fails when `lockup` was verified for another swap or script, and with
    /// [`Error::LockupNotConfirmed`] when it was verified with a zero-conf
    /// option that `params.options` does not set.
    ///
    /// The lockup is read again through `chain_client` before anything is
    /// signed or sent to Boltz. One verified confirmed has to be confirmed
    /// and unspent still, whatever the zero-conf option of the claim says:
    /// otherwise the claim fails with [`Error::LockupNotConfirmed`] or, on
    /// Liquid when a confirmed transaction spends it, [`Error::LockupSpent`].
    /// One verified under the zero-conf option has to be listed by the chain
    /// client still, and no transaction it knows may spend it, unconfirmed
    /// ones included: otherwise the claim fails with
    /// [`Error::LockupNotVisible`], for the caller to retry, or
    /// [`Error::LockupSpent`]. That read narrows the time in which an
    /// unconfirmed lockup can be replaced before the preimage is revealed,
    /// and does not close it: only a confirmation does.
    ///
    /// The chain tip is fetched again here. Within the timeout margin of the
    /// lockup timeout the claim is built on the script path and Boltz is not
    /// contacted; at or after the timeout it fails with
    /// [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set.
    /// With it set, the claim still fails with [`Error::LockupSpent`] when any
    /// transaction the chain client knows spends the lockup, unconfirmed or
    /// not.
    ///
    /// A cooperative claim sends the preimage to Boltz with its request.
    /// When it fails from then on, a transport error included, the error is
    /// [`Error::PreimageSent`] with the cause inside: Boltz may hold the
    /// preimage, so the claim has to go through before the lockup timeout.
    /// The library does not retry; a claim with
    /// [`TransactionOptions::with_cooperative`] set to false spends the script
    /// path without Boltz.
    pub async fn claim(
        &self,
        lockup: &VerifiedLockup,
        params: ClaimParams<'_>,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        claim(
            &self.script,
            &self.id,
            lockup,
            params.keys,
            params.preimage,
            params.destination,
            params.fee,
            params.options.clone(),
            false,
            chain_client,
            boltz_client,
        )
        .await
    }
}

/// A chain swap: the user locks coins on one chain and claims the coins Boltz
/// locks on another. The handle owns both sides; only a swap made with
/// [`Self::from_restore`] can lack one of them.
#[derive(Clone)]
pub struct ChainSwap {
    id: String,
    lockup_script: Option<SwapScript>,
    claim_script: Option<SwapScript>,
    origin: Origin,
    response: Option<CreateChainResponse>,
    restored_claim_amount: Option<u64>,
    restored_lockup_amount: Option<u64>,
}

impl fmt::Debug for ChainSwap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainSwap")
            .field("id", &self.id)
            .field("lockup_script", &self.lockup_script)
            .field("claim_script", &self.claim_script)
            .field("origin", &self.origin)
            .finish_non_exhaustive()
    }
}

impl ChainSwap {
    /// Creates the swap at Boltz and validates both sides of the response:
    /// scripts, addresses, keys and hashlocks against the keys and preimage
    /// hash of `request`, the amounts against the request and `fees` (the
    /// fees of the pair the user approved), the BIP21 of the user's lockup,
    /// and both timeouts against the tips of their chains, read through
    /// `chain_client`. `request` has to carry both public keys; a request
    /// without them is rejected before Boltz is contacted.
    ///
    /// A request without amounts is answered with zero amounts: the amount is
    /// agreed afterwards with [`Self::accept_quote`], and the accepted amount
    /// is what [`Self::verify_server_lockup`] takes.
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateChainRequest,
        fees: &ChainFees,
    ) -> Result<Self, Error> {
        let from_chain = chain_of(&request.from, chain_client)?;
        let to_chain = chain_of(&request.to, chain_client)?;
        validations::chain_request_keys(&request)?;
        let from_tip = tip_of(from_chain, chain_client).await?;
        let to_tip = tip_of(to_chain, chain_client).await?;
        let response = boltz_client.post_chain_req(request.clone()).await?;
        Self::from_response(
            &request,
            response,
            fees,
            (from_chain, from_tip),
            (to_chain, to_tip),
        )
    }

    fn from_response(
        request: &CreateChainRequest,
        response: CreateChainResponse,
        fees: &ChainFees,
        (from_chain, from_tip): (Chain, u32),
        (to_chain, to_tip): (Chain, u32),
    ) -> Result<Self, Error> {
        let (claim_public_key, refund_public_key) = validations::chain_request_keys(request)?;
        response.validate(
            &claim_public_key,
            &refund_public_key,
            from_chain,
            to_chain,
            request,
            fees,
        )?;
        response.validate_timeouts(from_chain, from_tip, to_chain, to_tip)?;
        let lockup_script = SwapScript::chain_from_swap_resp(
            from_chain,
            Side::Lockup,
            response.lockup_details.clone(),
            refund_public_key,
        )?;
        let claim_script = SwapScript::chain_from_swap_resp(
            to_chain,
            Side::Claim,
            response.claim_details.clone(),
            claim_public_key,
        )?;
        Ok(Self {
            id: response.id.clone(),
            lockup_script: Some(lockup_script),
            claim_script: Some(claim_script),
            origin: Origin::Created,
            response: Some(response),
            restored_claim_amount: None,
            restored_lockup_amount: None,
        })
    }

    /// Accepts the quote Boltz offers for what the user locked, after checking
    /// it, and returns the accepted amount: the amount Boltz will lock, which
    /// is what [`Self::verify_server_lockup`] takes afterwards.
    ///
    /// Boltz offers a quote for a swap created without amounts once the user
    /// has locked, and for a swap whose lockup differs from the agreed amount
    /// (`transaction.lockupFailed`), as long as no refund was signed and
    /// enough time is left before the timeout. Boltz decides whether a swap
    /// is eligible; its refusal comes back as the error.
    ///
    /// Before anything is accepted:
    /// - the user's lockup is read through `chain_client`, not taken from
    ///   Boltz: the largest output paying the lockup script of this swap,
    ///   L-BTC on Liquid. It does not have to be confirmed. It is the user's
    ///   own transaction, so its confirmation protects the user from nobody,
    ///   and Boltz applies its own confirmation rule before it locks;
    /// - the quote has to be at least what `fees`, the fees of the pair the
    ///   user approved, leave of the locked amount, less one satoshi of
    ///   rounding allowance, and above zero.
    ///
    /// Fails with [`Error::LockupNotVisible`], for the caller to retry, while
    /// the chain client does not see the lockup. A swap restored without its
    /// refund side has no lockup script to read and is refused.
    #[allow(deprecated)]
    pub async fn accept_quote(
        &self,
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        fees: &ChainFees,
    ) -> Result<u64, Error> {
        let own_lockup = TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: true,
        });
        let locked = self
            .refund_side()?
            .check_lockup(chain_client, Some(&own_lockup), LockupAmount::Trusted)
            .await?
            .amount
            .to_sat();
        let quote = boltz_client.get_quote(&self.id).await?.amount;
        validations::validate_chain_quote(quote, locked, fees)?;
        boltz_client.accept_quote(&self.id, quote).await?;
        Ok(quote)
    }

    /// Rebuilds the swap from the scripts of both sides in the caller's own
    /// storage. The amount Boltz has to lock comes from that storage too, and
    /// is passed to [`Self::verify_server_lockup`].
    ///
    /// Each script is built from the stored creation response with
    /// [`SwapScript::chain_from_swap_resp`]: the lockup side with the refund
    /// key, the claim side with the claim key. Fails unless the two are the
    /// lockup and claim side of a chain swap and share one hashlock, so
    /// scripts of two different swaps cannot be paired. The result can
    /// verify, claim, refund and [`Self::accept_quote`];
    /// [`Self::server_lockup`], which skips the amount, is refused for it.
    pub fn from_script(
        lockup_script: SwapScript,
        claim_script: SwapScript,
        swap_id: impl Into<String>,
    ) -> Result<Self, Error> {
        validations::validate_script_swap_type(lockup_script.swap_type(), SwapType::Chain)?;
        validations::validate_script_swap_type(claim_script.swap_type(), SwapType::Chain)?;
        validations::validate_chain_script_sides(lockup_script.side(), claim_script.side())?;
        validations::validate_shared_hashlock(&lockup_script.hashlock(), &claim_script.hashlock())?;
        Ok(Self {
            id: swap_id.into(),
            lockup_script: Some(lockup_script),
            claim_script: Some(claim_script),
            origin: Origin::Stored,
            response: None,
            restored_claim_amount: None,
            restored_lockup_amount: None,
        })
    }

    /// Rebuilds the swap from an entry of Boltz's restore endpoint.
    ///
    /// An entry can carry the claim details, the refund details or both: a
    /// restore from one key covers one side only. A side is built from its
    /// details and its public key, the user's key at the details' key index;
    /// `from_chain` is the chain the user locks on and `to_chain` the one
    /// Boltz locks on. Fails when details are present without their key,
    /// when no side can be built, and unless each side's swap tree and keys
    /// make up its lockup address and the claim details' preimage hash is the
    /// hashlock of the scripts built. A key without details is ignored.
    ///
    /// Operations on a side the swap lacks fail: [`Self::server_lockup`] and
    /// [`Self::claim`] need the claim side, [`Self::refund`] the refund side.
    ///
    /// A restored swap trusts Boltz for the amount: its lockup is read with
    /// [`Self::server_lockup`], without an expected amount.
    pub fn from_restore(
        entry: &SwapRestoreResponse,
        claim_public_key: Option<PublicKey>,
        refund_public_key: Option<PublicKey>,
        from_chain: Chain,
        to_chain: Chain,
    ) -> Result<Self, Error> {
        validations::validate_restore_type(
            &entry.id,
            &entry.swap_type,
            matches!(entry.swap_type, SwapRestoreType::Chain),
        )?;
        let claim_details = entry.claim_details.as_ref();
        let refund_details = entry.refund_details.as_ref();
        validations::validate_restore_side_key(
            claim_details.is_some(),
            claim_public_key.is_some(),
            "claim",
        )?;
        validations::validate_restore_side_key(
            refund_details.is_some(),
            refund_public_key.is_some(),
            "refund",
        )?;
        validations::validate_restore_has_side(
            claim_details.is_some() || refund_details.is_some(),
        )?;

        let claim_script = claim_details
            .zip(claim_public_key)
            .map(|(details, key)| {
                RestoredSide::from(details).script(
                    &entry.id,
                    SwapType::Chain,
                    Some(Side::Claim),
                    key,
                    to_chain,
                )
            })
            .transpose()?;
        let lockup_script = refund_details
            .zip(refund_public_key)
            .map(|(details, key)| {
                RestoredSide::from(details).script(
                    &entry.id,
                    SwapType::Chain,
                    Some(Side::Lockup),
                    key,
                    from_chain,
                )
            })
            .transpose()?;
        if let Some(details) = claim_details {
            for script in claim_script.iter().chain(lockup_script.iter()) {
                validate_restored_hashlock(script, details)?;
            }
        }
        Ok(Self {
            id: entry.id.clone(),
            lockup_script,
            claim_script,
            origin: Origin::Restored,
            response: None,
            restored_claim_amount: claim_details.and_then(|details| details.amount),
            restored_lockup_amount: refund_details.and_then(|details| details.amount),
        })
    }

    /// The id Boltz gave the swap: what its status is queried and subscribed
    /// with.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The script of the user's lockup. `None` only for a swap restored
    /// without its refund side.
    pub fn lockup_script(&self) -> Option<&SwapScript> {
        self.lockup_script.as_ref()
    }

    /// The script of Boltz's lockup, which the user claims. `None` only for
    /// a swap restored without its claim side.
    pub fn claim_script(&self) -> Option<&SwapScript> {
        self.claim_script.as_ref()
    }

    fn claim_side(&self) -> Result<&SwapScript, Error> {
        validations::require_chain_swap_side(self.claim_script.as_ref(), "claim")
    }

    fn refund_side(&self) -> Result<&SwapScript, Error> {
        validations::require_chain_swap_side(self.lockup_script.as_ref(), "refund")
    }

    /// The amount of the lockup Boltz funds, in satoshis, as the entry of
    /// Boltz's restore endpoint states it. It is not checked against the
    /// chain: [`Self::server_lockup`] only uses it to pick the lockup among
    /// several outputs. `None` unless the swap was made with
    /// [`Self::from_restore`] and the claim details carry an amount.
    pub fn restored_claim_amount_sat(&self) -> Option<u64> {
        self.restored_claim_amount
    }

    /// The amount of the user's lockup, in satoshis, as the entry of Boltz's
    /// restore endpoint states it. For display: it is not checked against
    /// the chain. `None` unless the swap was made with
    /// [`Self::from_restore`] and the refund details carry an amount.
    pub fn restored_lockup_amount_sat(&self) -> Option<u64> {
        self.restored_lockup_amount
    }

    /// The validated response of Boltz. `None` unless the swap was made with
    /// [`Self::create`].
    pub fn response(&self) -> Option<&CreateChainResponse> {
        self.response.as_ref()
    }

    /// Checks Boltz's lockup, the claim side of the swap, through
    /// `chain_client` and returns the proof [`Self::claim`] takes. This is the
    /// one place an amount is passed: for a swap created without amounts, the
    /// amount of the accepted quote.
    ///
    /// Before returning, all of these hold:
    /// - the output pays the script of the claim side;
    /// - it is confirmed and not spent by a confirmed transaction, unless the
    ///   zero-conf option of its chain is set in `options`
    ///   ([`TransactionOptions::with_zero_conf`]). Under that option the
    ///   chain client has to list it and know no transaction that spends it,
    ///   unconfirmed ones included, also for a lockup given with
    ///   [`TransactionOptions::with_lockup_tx`]: otherwise this fails with
    ///   [`Error::LockupNotVisible`], for the caller to retry, or
    ///   [`Error::LockupSpent`];
    /// - on Liquid, it unblinds with the swap's blinding key to the L-BTC of
    ///   the chain client's network;
    /// - it holds at least `expected_amount_sat`, which has to be above zero.
    ///   While only a smaller output is confirmed and an unconfirmed one
    ///   holds the amount, this fails with [`Error::LockupNotConfirmed`];
    /// - the lockup timeout is not reached: at or after it this fails with
    ///   [`Error::LockupTimeoutReached`] unless
    ///   [`TransactionOptions::with_claim_after_timeout`] is set.
    ///
    /// A lockup that a confirmed transaction already spends, the caller's own
    /// claim or Boltz's refund, is no longer among the outputs the chain
    /// client lists. Once such a spend of an output holding at least
    /// `expected_amount_sat` is in a block this fails with
    /// [`Error::LockupSpent`], not with the retryable
    /// [`Error::LockupNotVisible`] or [`Error::LockupNotConfirmed`], and
    /// [`Self::spent_claim_outputs`] names the spending transaction. A chain client
    /// that cannot list spent outputs
    /// (`get_spent_address_outputs`) keeps the retryable error. One
    /// confirmation of the spend is enough for this answer; a caller that
    /// wants more before it gives up on a claim reads
    /// [`SpentOutput::spend_height`]. The timeout is checked first: at or
    /// after it, a lockup Boltz refunded reads as
    /// [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set.
    ///
    /// Limitation: the amount is checked on a single output, and that output
    /// is the one the claim spends. On Bitcoin the largest qualifying output
    /// at the script is taken; on Liquid the largest L-BTC output the
    /// swap's blinding key unblinds. Outputs are never summed, so a lockup split over several
    /// outputs fails unless one of them alone holds the expected amount.
    pub async fn verify_server_lockup(
        &self,
        chain_client: &ChainClient,
        expected_amount_sat: u64,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        verify_lockup(
            self.claim_side()?,
            &self.id,
            chain_client,
            expected_amount_sat,
            options,
        )
        .await
    }

    /// Reads Boltz's lockup of a swap made with [`Self::from_restore`],
    /// trusting Boltz for the amount. Runs every check of
    /// [`Self::verify_server_lockup`] except the amount comparison, on the
    /// same single output: no amount is refused, and the lockup returned
    /// carries what its output holds.
    ///
    /// The amount of Boltz's restore entry ([`Self::restored_claim_amount_sat`])
    /// only picks the output: the largest confirmed output is taken once it
    /// holds at least that, whatever else is at the address. While none
    /// does, or the entry states no amount, Boltz's lockup cannot be told
    /// from a small output anyone can send to the address: the largest
    /// output is taken, and unless zero-conf is set this fails with
    /// [`Error::LockupNotConfirmed`], for the caller to retry, while an
    /// output larger than the largest confirmed one is still confirming. A
    /// client that has the amount in its own records can call
    /// [`Self::verify_server_lockup`] with it instead, which refuses a
    /// lockup that holds less. Fails for a swap that was not restored
    /// through Boltz.
    pub async fn server_lockup(
        &self,
        chain_client: &ChainClient,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        restored_lockup(
            self.origin,
            self.claim_side()?,
            &self.id,
            self.restored_claim_amount,
            chain_client,
            options,
        )
        .await
    }

    /// Every unspent output at the address of Boltz's lockup, the claim side,
    /// as `chain_client` lists them: Boltz's lockup and anything else sent
    /// there, confirmed or not. A claim spends one output, the one
    /// [`Self::verify_server_lockup`] returns; this shows what else is at the
    /// address, before or after a claim. An output a transaction in the
    /// mempool spends is left out, so a claim just broadcast no longer shows.
    /// Nothing is checked beyond the address, so it does not stand in for
    /// `verify_server_lockup`, and the list is as complete as the chain
    /// client's own listing.
    pub async fn unspent_claim_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<UnspentOutput>, Error> {
        self.claim_side()?.unspent_outputs(chain_client).await
    }

    /// Every output at the address of Boltz's lockup, the claim side, that a
    /// transaction `chain_client` knows spends, with that transaction: the
    /// caller's claim or Boltz's refund, in a block or not
    /// ([`SpentOutput::spend_confirmed`]). Compare
    /// [`SpentOutput::spending_txid`] with the claim the caller signed to
    /// tell the two apart: once a confirmed transaction that is not that
    /// claim spends the lockup, the claim can no longer be made. Fails on a
    /// chain client that cannot list spent outputs.
    pub async fn spent_claim_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<SpentOutput>, Error> {
        self.claim_side()?.spent_outputs(chain_client).await
    }

    /// Every output at the address of the user's lockup that a transaction
    /// `chain_client` knows spends, with that transaction: Boltz's claim or
    /// the user's refund, in a block or not
    /// ([`SpentOutput::spend_confirmed`]). Compare
    /// [`SpentOutput::spending_txid`] with the refund the caller signed to
    /// tell the two apart. Fails on a chain client that cannot list spent
    /// outputs.
    pub async fn spent_lockup_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<SpentOutput>, Error> {
        self.refund_side()?.spent_outputs(chain_client).await
    }

    /// Every unspent output at the address of the user's lockup, as
    /// `chain_client` lists them, confirmed or not: what the user sent there
    /// and has not been claimed or refunded. An output a transaction in the
    /// mempool spends is left out. On Liquid a refund spends one output, so
    /// several outputs take several refunds.
    pub async fn unspent_lockup_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<UnspentOutput>, Error> {
        self.refund_side()?.unspent_outputs(chain_client).await
    }

    /// Claims the verified lockup. Takes no amount.
    ///
    /// Fails when `lockup` was verified for another swap or script, and with
    /// [`Error::LockupNotConfirmed`] when it was verified with a zero-conf
    /// option that `params.options` does not set.
    ///
    /// In a cooperative claim the refund keys sign Boltz's claim of the
    /// user's lockup, in exchange for Boltz's signature of this claim; that
    /// exchange is set up here, replacing
    /// [`TransactionOptions::with_chain_claim`]. A cooperative claim without
    /// `params.refund_keys` fails when the swap has its lockup side.
    ///
    /// A swap restored without its refund side cannot sign Boltz's claim. Its
    /// cooperative claim asks Boltz for a signature without offering one, and
    /// when that fails the claim is built on the script path instead, so
    /// such a claim does not depend on Boltz. Before that the chain tip is
    /// fetched and the lockup read again: at or after the timeout the
    /// fallback fails with [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set, which is for
    /// a caller that has to assume Boltz received the preimage. When the
    /// cooperative request had gone out, a failed fallback is returned inside
    /// [`Error::PreimageSent`]. A preimage
    /// that does not open the swap's hashlock, or a destination that is not
    /// an address of the chain client's network, fails before Boltz is
    /// contacted and is not retried on the script path.
    ///
    /// The lockup is read again through `chain_client` before anything is
    /// signed or sent to Boltz. One verified confirmed has to be confirmed
    /// and unspent still, whatever the zero-conf option of the claim says:
    /// otherwise the claim fails with [`Error::LockupNotConfirmed`] or, on
    /// Liquid when a confirmed transaction spends it, [`Error::LockupSpent`].
    /// One verified under the zero-conf option has to be listed by the chain
    /// client still, and no transaction it knows may spend it, unconfirmed
    /// ones included: otherwise the claim fails with
    /// [`Error::LockupNotVisible`], for the caller to retry, or
    /// [`Error::LockupSpent`]. That read narrows the time in which an
    /// unconfirmed lockup can be replaced before the preimage is revealed,
    /// and does not close it: only a confirmation does.
    ///
    /// The chain tip is fetched again here. Within the timeout margin of the
    /// lockup timeout the claim is built on the script path and Boltz is not
    /// contacted; at or after the timeout it fails with
    /// [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set.
    /// With it set, the claim still fails with [`Error::LockupSpent`] when any
    /// transaction the chain client knows spends the lockup, unconfirmed or
    /// not.
    ///
    /// A cooperative claim sends the preimage to Boltz with its request.
    /// When it fails from then on, a transport error included, the error is
    /// [`Error::PreimageSent`] with the cause inside: Boltz may hold the
    /// preimage, so the claim has to go through before the lockup timeout.
    /// Apart from the fallback of a swap restored without its refund side,
    /// the library does not retry; a claim with
    /// [`TransactionOptions::with_cooperative`] set to false spends the script
    /// path without Boltz.
    pub async fn claim(
        &self,
        lockup: &VerifiedLockup,
        params: ChainClaimParams<'_>,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        let claim_script = self.claim_side()?;
        let options = match (&self.lockup_script, params.refund_keys) {
            (Some(lockup_script), Some(refund_keys)) => params
                .options
                .clone()
                .chain_claim(*refund_keys, lockup_script.clone()),
            (Some(_), None) => {
                validations::require_refund_keys_for_cooperative_claim(
                    params.options.cooperative(),
                    false,
                )?;
                params.options.clone().chain_claim_without_signature()
            }
            (None, _) => params.options.clone().chain_claim_without_signature(),
        };
        claim(
            claim_script,
            &self.id,
            lockup,
            params.claim_keys,
            params.preimage,
            params.destination,
            params.fee,
            options,
            self.lockup_script.is_none(),
            chain_client,
            boltz_client,
        )
        .await
    }

    /// Refunds the user's own lockup, the lockup side of the swap. Takes no
    /// amount: on Bitcoin every output at the lockup script is refunded, on
    /// Liquid the largest L-BTC output the swap's blinding key unblinds.
    /// Within the timeout margin of the lockup timeout, and after it, the
    /// refund is built on the script path, without Boltz's signature. The
    /// lockup is read as [`SubmarineSwap::refund`] reads it.
    ///
    /// - Before the timeout the refund is cooperative: Boltz co-signs a
    ///   key-path spend, and only for a swap it considers failed
    ///   (`transaction.lockupFailed`, `swap.expired`). A lockup of the wrong
    ///   amount can be refunded this way as soon as Boltz has rejected it,
    ///   confirmed or not; the alternative is [`Self::accept_quote`]. Once a
    ///   refund is signed, Boltz no longer offers a quote for the swap.
    /// - With [`TransactionOptions::with_cooperative`] set to `false` the
    ///   refund is built on the script path at any time, but the network
    ///   rejects it until the timeout block.
    /// - Never refund a swap whose claim was broadcast: the claim reveals the
    ///   preimage, which is what Boltz takes this lockup with.
    /// - `params.keys` is the refund keypair. The transaction is returned,
    ///   not broadcast. A swap restored without its refund side is refused.
    pub async fn refund(
        &self,
        params: RefundParams<'_>,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        refund(
            self.refund_side()?,
            &self.id,
            params,
            chain_client,
            boltz_client,
        )
        .await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::key::rand::thread_rng;
    use bitcoin::key::Secp256k1;

    use super::*;
    use crate::network::{
        BitcoinChain, BitcoinClient, LiquidChain, LiquidClient, LockupStatus, Spend,
        SpentBitcoinOutput, SpentLiquidOutput,
    };
    use crate::swaps::bitcoin::tests::{
        chain_details, public_key, swap_tree, test_invoice, test_invoice_with_hints, TestInvoice,
    };
    use crate::swaps::boltz::{ChainMinerFees, PairMinerFees, SwapTree, SwapTxKind};
    use crate::swaps::liquid::tests as liquid_fixtures;
    use crate::swaps::ZeroConfGuard;

    const TIMEOUT: u32 = 200;
    const LOCKUP_SAT: u64 = 100_000;
    const FEE_SAT: u64 = 500;
    const DESTINATION: &str = "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080";
    const REGTEST: Chain = Chain::Bitcoin(BitcoinChain::BitcoinRegtest);
    const LIQUID: Chain = Chain::Liquid(LiquidChain::Liquid);

    fn unreachable_boltz() -> BoltzApiClientV2 {
        BoltzApiClientV2::new(
            "http://127.0.0.1:9".to_string(),
            Some(std::time::Duration::from_secs(1)),
        )
    }

    /// What [`MockBitcoin`] reports at an address.
    enum Outputs {
        /// These amounts, under the zero txid, at whichever address is asked.
        Anywhere {
            confirmed: Vec<u64>,
            unconfirmed: Vec<u64>,
        },
        /// These outputs, and only when `address` is asked.
        At {
            address: bitcoin::Address,
            confirmed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
            unconfirmed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
        },
        /// Nothing: addresses cannot be read, only this transaction.
        OnlyTx(bitcoin::Transaction),
        /// A confirmed output of [`LOCKUP_SAT`] under the zero txid, which an
        /// unconfirmed transaction spends.
        SpentInMempool,
    }

    struct MockBitcoin {
        outputs: Outputs,
        tip: Arc<AtomicU32>,
    }

    impl MockBitcoin {
        fn utxos(
            address: &bitcoin::Address,
            amounts: &[u64],
            first_vout: usize,
        ) -> Vec<(bitcoin::OutPoint, bitcoin::TxOut)> {
            amounts
                .iter()
                .enumerate()
                .map(|(index, amount)| {
                    (
                        bitcoin::OutPoint {
                            txid: bitcoin::Txid::all_zeros(),
                            vout: (first_vout + index) as u32,
                        },
                        bitcoin::TxOut {
                            value: Amount::from_sat(*amount),
                            script_pubkey: address.script_pubkey(),
                        },
                    )
                })
                .collect()
        }
    }

    #[macros::async_trait]
    impl BitcoinClient for MockBitcoin {
        async fn get_address_balance(
            &self,
            _address: &bitcoin::Address,
        ) -> Result<(u64, i64), Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            match &self.outputs {
                Outputs::Anywhere {
                    confirmed,
                    unconfirmed,
                } => {
                    let mut utxos = Self::utxos(address, unconfirmed, confirmed.len());
                    utxos.extend(Self::utxos(address, confirmed, 0));
                    Ok(utxos)
                }
                Outputs::At { unconfirmed, .. } => {
                    let mut utxos = unconfirmed.clone();
                    utxos.extend(self.get_confirmed_address_utxos(address).await?);
                    Ok(utxos)
                }
                Outputs::OnlyTx(_) | Outputs::SpentInMempool => {
                    self.get_confirmed_address_utxos(address).await
                }
            }
        }

        async fn get_confirmed_address_utxos(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            match &self.outputs {
                Outputs::Anywhere { confirmed, .. } => Ok(Self::utxos(address, confirmed, 0)),
                Outputs::At {
                    address: script_address,
                    confirmed,
                    ..
                } => {
                    assert_eq!(address, script_address);
                    Ok(confirmed.clone())
                }
                Outputs::OnlyTx(_) => Err(Error::Generic("address index is down".to_string())),
                Outputs::SpentInMempool => Ok(Self::utxos(address, &[LOCKUP_SAT], 0)),
            }
        }

        async fn is_unspent(
            &self,
            address: &bitcoin::Address,
            outpoint: bitcoin::OutPoint,
        ) -> Result<bool, Error> {
            let utxos = self.get_address_utxos(address).await?;
            assert!(utxos.iter().any(|utxo| utxo.0 == outpoint));
            Ok(!matches!(self.outputs, Outputs::SpentInMempool))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(self.tip.load(Ordering::SeqCst))
        }

        async fn get_tx(&self, txid: bitcoin::Txid) -> Result<bitcoin::Transaction, Error> {
            match &self.outputs {
                Outputs::OnlyTx(tx) => {
                    assert_eq!(txid, tx.compute_txid());
                    Ok(tx.clone())
                }
                _ => unreachable!(),
            }
        }

        async fn broadcast_tx(
            &self,
            signed_tx: &bitcoin::Transaction,
        ) -> Result<bitcoin::Txid, Error> {
            match &self.outputs {
                Outputs::Anywhere { .. } | Outputs::OnlyTx(_) | Outputs::SpentInMempool => {
                    unreachable!()
                }
                Outputs::At { .. } => Ok(signed_tx.compute_txid()),
            }
        }

        fn network(&self) -> BitcoinChain {
            BitcoinChain::BitcoinRegtest
        }
    }

    fn bitcoin_client(
        confirmed: &[u64],
        unconfirmed: &[u64],
        tip: u32,
    ) -> (ChainClient, Arc<AtomicU32>) {
        let tip = Arc::new(AtomicU32::new(tip));
        let client = ChainClient::new().with_bitcoin(MockBitcoin {
            outputs: Outputs::Anywhere {
                confirmed: confirmed.to_vec(),
                unconfirmed: unconfirmed.to_vec(),
            },
            tip: tip.clone(),
        });
        (client, tip)
    }

    /// A client that holds exactly `confirmed` at the address of `script`
    /// and refuses to be asked about any other address.
    fn bitcoin_client_at(
        script: &BtcSwapScript,
        confirmed: &[(bitcoin::OutPoint, bitcoin::TxOut)],
        tip: u32,
    ) -> ChainClient {
        ChainClient::new().with_bitcoin(MockBitcoin {
            outputs: Outputs::At {
                address: script.to_address(BitcoinChain::BitcoinRegtest).unwrap(),
                confirmed: confirmed.to_vec(),
                unconfirmed: Vec::new(),
            },
            tip: Arc::new(AtomicU32::new(tip)),
        })
    }

    /// An output of `sat` paying `script_pubkey`, in a transaction of its own
    /// whose id is `txid_byte` repeated.
    fn output_paying(
        script_pubkey: bitcoin::ScriptBuf,
        txid_byte: u8,
        sat: u64,
    ) -> (bitcoin::OutPoint, bitcoin::TxOut) {
        (
            bitcoin::OutPoint {
                txid: bitcoin::Txid::from_byte_array([txid_byte; 32]),
                vout: 0,
            },
            bitcoin::TxOut {
                value: Amount::from_sat(sat),
                script_pubkey,
            },
        )
    }

    fn lockup_tx(output: bitcoin::TxOut) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![bitcoin::TxIn::default()],
            output: vec![output],
        }
    }

    fn script_pubkey(script: &BtcSwapScript) -> bitcoin::ScriptBuf {
        script
            .to_address(BitcoinChain::BitcoinRegtest)
            .unwrap()
            .script_pubkey()
    }

    struct BitcoinFixture {
        script: BtcSwapScript,
        receiver_keys: Keypair,
        sender_keys: Keypair,
        preimage: Preimage,
    }

    fn bitcoin_fixture(swap_type: SwapType, side: Option<Side>) -> BitcoinFixture {
        bitcoin_fixture_with_preimage(swap_type, side, Preimage::random())
    }

    fn bitcoin_fixture_with_preimage(
        swap_type: SwapType,
        side: Option<Side>,
        preimage: Preimage,
    ) -> BitcoinFixture {
        let secp = Secp256k1::new();
        let receiver_keys = Keypair::new(&secp, &mut thread_rng());
        let sender_keys = Keypair::new(&secp, &mut thread_rng());
        BitcoinFixture {
            script: BtcSwapScript {
                swap_type,
                side,
                funding_addrs: None,
                hashlock: preimage.hash160,
                receiver_pubkey: public_key(&receiver_keys),
                locktime: LockTime::from_consensus(TIMEOUT),
                sender_pubkey: public_key(&sender_keys),
            },
            receiver_keys,
            sender_keys,
            preimage,
        }
    }

    fn reverse_swap() -> (ReverseSwap, BitcoinFixture) {
        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let swap =
            ReverseSwap::from_script(SwapScript::from_bitcoin(fixture.script.clone()), "swap")
                .unwrap();
        (swap, fixture)
    }

    fn chain_swap() -> (ChainSwap, BitcoinFixture, BitcoinFixture) {
        let claim = bitcoin_fixture(SwapType::Chain, Some(Side::Claim));
        let lockup = bitcoin_fixture_with_preimage(
            SwapType::Chain,
            Some(Side::Lockup),
            claim.preimage.clone(),
        );
        let swap = ChainSwap::from_script(
            SwapScript::from_bitcoin(lockup.script.clone()),
            SwapScript::from_bitcoin(claim.script.clone()),
            "swap",
        )
        .unwrap();
        (swap, lockup, claim)
    }

    fn script_path() -> TransactionOptions {
        TransactionOptions::default().with_cooperative(false)
    }

    fn claim_params<'a>(
        fixture: &'a BitcoinFixture,
        options: &'a TransactionOptions,
    ) -> ClaimParams<'a> {
        ClaimParams {
            keys: &fixture.receiver_keys,
            preimage: &fixture.preimage,
            destination: DESTINATION,
            fee: Fee::Absolute(FEE_SAT),
            options,
        }
    }

    fn destination_script() -> bitcoin::ScriptBuf {
        bitcoin::Address::from_str(DESTINATION)
            .unwrap()
            .assume_checked()
            .script_pubkey()
    }

    fn assert_script_path_claim(tx: &BtcLikeTransaction, lockup_sat: u64) {
        let tx = tx.as_bitcoin().unwrap();
        assert_eq!(tx.input[0].witness.len(), 4);
        assert_eq!(tx.output[0].script_pubkey, destination_script());
        assert_eq!(tx.output[0].value.to_sat(), lockup_sat - FEE_SAT);
    }

    fn assert_script_path_refund(tx: &BtcLikeTransaction, lockup_sat: u64) {
        let tx = tx.as_bitcoin().unwrap();
        assert_eq!(tx.input[0].witness.len(), 3);
        assert_eq!(tx.lock_time, LockTime::from_consensus(TIMEOUT));
        assert_eq!(tx.output[0].script_pubkey, destination_script());
        assert_eq!(tx.output[0].value.to_sat(), lockup_sat - FEE_SAT);
    }

    #[macros::async_test_all]
    async fn bitcoin_lockup_holds_at_least_the_expected_amount() {
        let (swap, _) = reverse_swap();
        let options = TransactionOptions::default();

        for (locked, accepted) in [
            (LOCKUP_SAT, true),
            (LOCKUP_SAT + 1, true),
            (LOCKUP_SAT * 2, true),
            (LOCKUP_SAT - 1, false),
        ] {
            let (chain_client, _) = bitcoin_client(&[locked], &[], 100);
            let result = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await;
            match accepted {
                true => {
                    let lockup = result.unwrap();
                    assert_eq!(lockup.amount_sat(), locked);
                    assert_eq!(lockup.swap_id(), "swap");
                    assert_eq!(lockup.tip_height(), 100);
                    assert_eq!(lockup.vout(), 0);
                    assert_eq!(lockup.txid(), bitcoin::Txid::all_zeros().to_string());
                    assert!(lockup.confirmed());
                }
                false => assert!(result
                    .unwrap_err()
                    .message()
                    .starts_with("Lockup amount is below the expected amount")),
            }
        }
    }

    #[macros::async_test_all]
    async fn expected_amount_of_zero_is_rejected() {
        let (swap, _) = reverse_swap();
        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);

        let err = swap
            .verify_server_lockup(&chain_client, 0, &TransactionOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Expected lockup amount has to be above zero");
    }

    #[macros::async_test_all]
    async fn bitcoin_lockup_takes_the_largest_qualifying_output() {
        let (swap, fixture) = reverse_swap();
        let options = script_path();

        let (chain_client, _) = bitcoin_client(&[40_000, 120_000, 70_000], &[900_000], 100);
        let lockup = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap();
        assert_eq!(lockup.amount_sat(), 120_000);
        assert_eq!(lockup.vout(), 1);
        let tx = swap
            .claim(
                &lockup,
                claim_params(&fixture, &options),
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, 120_000);
        assert_eq!(tx.as_bitcoin().unwrap().input.len(), 1);

        let (chain_client, _) = bitcoin_client(&[60_000, 60_000], &[], 100);
        let err = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap_err();
        assert!(err
            .message()
            .starts_with("Lockup amount is below the expected amount"));
    }

    #[macros::async_test_all]
    async fn unconfirmed_bitcoin_lockup_needs_the_bitcoin_zero_conf_option() {
        let (swap, fixture) = reverse_swap();
        let (chain_client, _) = bitcoin_client(&[], &[LOCKUP_SAT], 100);

        for options in [
            TransactionOptions::default(),
            TransactionOptions::default().with_zero_conf(ZeroConfGuard {
                bitcoin: false,
                liquid: true,
            }),
        ] {
            let err = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotConfirmed));
        }

        let zero_conf = script_path().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: false,
        });
        let lockup = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &zero_conf)
            .await
            .unwrap();
        assert!(!lockup.confirmed());

        for options in [
            script_path(),
            script_path().with_zero_conf(ZeroConfGuard {
                bitcoin: false,
                liquid: true,
            }),
        ] {
            let err = swap
                .claim(
                    &lockup,
                    claim_params(&fixture, &options),
                    &chain_client,
                    &unreachable_boltz(),
                )
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotConfirmed));
        }
        let tx = swap
            .claim(
                &lockup,
                claim_params(&fixture, &zero_conf),
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, LOCKUP_SAT);
    }

    #[macros::async_test_all]
    async fn bitcoin_lockup_fails_at_or_after_the_timeout() {
        let (swap, _) = reverse_swap();

        for tip in [TIMEOUT, TIMEOUT + 50] {
            let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], tip);
            let err = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &TransactionOptions::default())
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupTimeoutReached));

            swap.verify_server_lockup(
                &chain_client,
                LOCKUP_SAT,
                &TransactionOptions::default().with_claim_after_timeout(true),
            )
            .await
            .unwrap();
        }

        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], TIMEOUT - 1);
        swap.verify_server_lockup(&chain_client, LOCKUP_SAT, &TransactionOptions::default())
            .await
            .unwrap();
    }

    struct MockLiquid {
        utxo: Option<(elements::OutPoint, elements::TxOut)>,
        status: LockupStatus,
        tip: u32,
        tx: Option<elements::Transaction>,
        spent_in_mempool: bool,
    }

    #[macros::async_trait]
    impl LiquidClient for MockLiquid {
        async fn is_unspent(
            &self,
            _address: &elements::Address,
            outpoint: elements::OutPoint,
        ) -> Result<bool, Error> {
            assert_eq!(Some(outpoint), self.utxo.as_ref().map(|utxo| utxo.0));
            Ok(!self.spent_in_mempool)
        }

        async fn get_lockup_status(
            &self,
            _address: &elements::Address,
            outpoint: elements::OutPoint,
        ) -> Result<LockupStatus, Error> {
            assert_eq!(Some(outpoint), self.utxo.as_ref().map(|utxo| utxo.0));
            Ok(self.status)
        }

        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error> {
            Ok(self.utxo.clone())
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            Ok(elements::BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(self.tip)
        }

        async fn get_tx(&self, txid: elements::Txid) -> Result<elements::Transaction, Error> {
            let tx = self.tx.clone().unwrap();
            assert_eq!(txid, tx.txid());
            Ok(tx)
        }

        async fn broadcast_tx(&self, _signed_tx: &elements::Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    struct LiquidFixture {
        swap: ReverseSwap,
        script: LBtcSwapScript,
        utxo: (elements::OutPoint, elements::TxOut),
        keys: Keypair,
        preimage: Preimage,
        destination: elements::Address,
    }

    impl LiquidFixture {
        fn new(asset: elements::AssetId) -> Self {
            let (swap_tx, keys, preimage, ..) = liquid_fixtures::swap_tx_fixture_with_asset(
                SwapType::ReverseSubmarine,
                SwapTxKind::Claim,
                asset,
            );
            Self {
                swap: ReverseSwap::from_script(
                    SwapScript::from_liquid(swap_tx.swap_script.clone()),
                    "swap",
                )
                .unwrap(),
                script: swap_tx.swap_script,
                utxo: (swap_tx.funding_outpoint, swap_tx.funding_utxo),
                keys,
                preimage,
                destination: swap_tx.output_address,
            }
        }

        fn lbtc() -> Self {
            Self::new(LiquidChain::Liquid.bitcoin())
        }

        fn client(&self, status: LockupStatus, tip: u32) -> ChainClient {
            ChainClient::new().with_liquid(MockLiquid {
                utxo: Some(self.utxo.clone()),
                status,
                tip,
                tx: None,
                spent_in_mempool: false,
            })
        }
    }

    #[macros::async_test_all]
    async fn liquid_lockup_holds_at_least_the_expected_amount() {
        let fixture = LiquidFixture::lbtc();
        let chain_client = fixture.client(LockupStatus::Confirmed, 100);
        let options = TransactionOptions::default();
        let locked = liquid_fixtures::FUNDING_SAT;

        for expected in [locked, locked - 1, 1] {
            let lockup = fixture
                .swap
                .verify_server_lockup(&chain_client, expected, &options)
                .await
                .unwrap();
            assert_eq!(lockup.amount_sat(), locked);
            assert!(lockup.confirmed());
            assert_eq!(lockup.tip_height(), 100);
        }

        let err = fixture
            .swap
            .verify_server_lockup(&chain_client, locked + 1, &options)
            .await
            .unwrap_err();
        assert!(err
            .message()
            .starts_with("Lockup amount is below the expected amount"));
    }

    #[macros::async_test_all]
    async fn unconfirmed_liquid_lockup_needs_the_liquid_zero_conf_option() {
        let fixture = LiquidFixture::lbtc();
        let chain_client = fixture.client(LockupStatus::Unconfirmed, 100);
        let locked = liquid_fixtures::FUNDING_SAT;

        for options in [
            TransactionOptions::default(),
            TransactionOptions::default().with_zero_conf(ZeroConfGuard {
                bitcoin: true,
                liquid: false,
            }),
        ] {
            let err = fixture
                .swap
                .verify_server_lockup(&chain_client, locked, &options)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotConfirmed));
        }

        let lockup = fixture
            .swap
            .verify_server_lockup(
                &chain_client,
                locked,
                &TransactionOptions::default().with_zero_conf(ZeroConfGuard {
                    bitcoin: false,
                    liquid: true,
                }),
            )
            .await
            .unwrap();
        assert!(!lockup.confirmed());
    }

    #[macros::async_test_all]
    async fn spent_liquid_lockup_is_rejected() {
        let fixture = LiquidFixture::lbtc();
        let chain_client = fixture.client(LockupStatus::Spent, 100);

        let err = fixture
            .swap
            .verify_server_lockup(
                &chain_client,
                liquid_fixtures::FUNDING_SAT,
                &TransactionOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent));
    }

    #[macros::async_test_all]
    async fn liquid_lockup_of_another_asset_is_rejected() {
        for asset in [
            elements::AssetId::from_byte_array([0x11; 32]),
            LiquidChain::LiquidTestnet.bitcoin(),
        ] {
            let fixture = LiquidFixture::new(asset);
            let chain_client = fixture.client(LockupStatus::Confirmed, 100);

            for options in [
                TransactionOptions::default(),
                TransactionOptions::default().with_zero_conf(ZeroConfGuard {
                    bitcoin: false,
                    liquid: true,
                }),
            ] {
                let err = fixture
                    .swap
                    .verify_server_lockup(&chain_client, 1, &options)
                    .await
                    .unwrap_err();
                assert!(err.message().starts_with("Asset is not bitcoin"));
            }
        }
    }

    #[macros::async_test_all]
    async fn liquid_lockup_fails_at_or_after_the_timeout() {
        let fixture = LiquidFixture::lbtc();
        let locked = liquid_fixtures::FUNDING_SAT;

        for tip in [TIMEOUT, TIMEOUT + 50] {
            let chain_client = fixture.client(LockupStatus::Confirmed, tip);
            let err = fixture
                .swap
                .verify_server_lockup(&chain_client, locked, &TransactionOptions::default())
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupTimeoutReached));

            fixture
                .swap
                .verify_server_lockup(
                    &chain_client,
                    locked,
                    &TransactionOptions::default().with_claim_after_timeout(true),
                )
                .await
                .unwrap();
        }
    }

    /// The outputs at a Liquid swap address, each with its state.
    struct BaitedLiquid {
        utxos: Vec<((elements::OutPoint, elements::TxOut), LockupStatus)>,
    }

    #[macros::async_trait]
    impl LiquidClient for BaitedLiquid {
        async fn get_lockup_status(
            &self,
            _address: &elements::Address,
            outpoint: elements::OutPoint,
        ) -> Result<LockupStatus, Error> {
            let utxo = self.utxos.iter().find(|(utxo, _)| utxo.0 == outpoint);
            Ok(utxo.unwrap().1)
        }

        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            _address: &elements::Address,
        ) -> Result<Vec<(elements::OutPoint, elements::TxOut)>, Error> {
            Ok(self.utxos.iter().map(|(utxo, _)| utxo.clone()).collect())
        }

        async fn is_unspent(
            &self,
            _address: &elements::Address,
            _outpoint: elements::OutPoint,
        ) -> Result<bool, Error> {
            Ok(true)
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            Ok(elements::BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<elements::Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &elements::Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    /// Boltz knows the address and the blinding key, and can send there an
    /// output that never confirms.
    #[macros::async_test_all]
    async fn unconfirmed_bait_does_not_hide_a_confirmed_liquid_lockup() {
        use LockupStatus::{Confirmed, Unconfirmed};

        let fixture = LiquidFixture::lbtc();
        let locked = liquid_fixtures::FUNDING_SAT;
        let mut blinded = std::collections::HashMap::new();
        let mut output = |vout: u32, value: u64| {
            let output = blinded
                .entry(value)
                .or_insert_with(|| {
                    liquid_fixtures::blinded_output(
                        &fixture.utxo.1.script_pubkey,
                        LiquidChain::Liquid.bitcoin(),
                        value,
                        fixture.script.blinding_key.public_key(),
                    )
                })
                .clone();
            (
                elements::OutPoint::new(elements::Txid::from_byte_array([0; 32]), vout),
                output,
            )
        };
        let confirmed_only = TransactionOptions::default();
        let zero_conf = TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: false,
            liquid: true,
        });
        let mut verify = |outputs: Vec<(u32, u64, LockupStatus)>, options: TransactionOptions| {
            let utxos = outputs
                .into_iter()
                .map(|(vout, value, status)| (output(vout, value), status))
                .collect();
            let chain_client = ChainClient::new().with_liquid(BaitedLiquid { utxos });
            let swap = &fixture.swap;
            async move {
                swap.verify_server_lockup(&chain_client, locked, &options)
                    .await
                    .map(|lockup| (lockup.vout(), lockup.amount_sat()))
            }
        };

        for bait in [locked, locked + 1, locked * 10] {
            for options in [&confirmed_only, &zero_conf] {
                for outputs in [
                    vec![(0, locked, Confirmed), (1, bait, Unconfirmed)],
                    vec![(1, bait, Unconfirmed), (0, locked, Confirmed)],
                ] {
                    let found = verify(outputs, options.clone()).await.unwrap();
                    assert_eq!(found, (0, locked), "bait of {bait}");
                }
            }
        }

        let more = vec![(0, locked, Confirmed), (1, locked + 1, Confirmed)];
        let found = verify(more, confirmed_only.clone()).await.unwrap();
        assert_eq!(found, (1, locked + 1));

        let dust_confirmed = vec![(0, 2_000, Confirmed), (1, locked, Unconfirmed)];
        let found = verify(dust_confirmed.clone(), zero_conf).await.unwrap();
        assert_eq!(found, (1, locked));
        assert!(matches!(
            verify(dust_confirmed, confirmed_only.clone()).await,
            Err(Error::LockupNotConfirmed)
        ));
        let dust_only = vec![(0, 2_000, Confirmed), (1, locked - 1, Unconfirmed)];
        assert_eq!(
            verify(dust_only, confirmed_only.clone())
                .await
                .unwrap_err()
                .message()
                .split(':')
                .next(),
            Some("Lockup amount is below the expected amount")
        );
        assert!(matches!(
            verify(vec![(0, locked, Unconfirmed)], confirmed_only).await,
            Err(Error::LockupNotConfirmed)
        ));
    }

    #[macros::async_test_all]
    async fn zero_conf_takes_a_confirmed_bitcoin_lockup_over_larger_bait() {
        let (swap, _) = reverse_swap();
        let zero_conf = TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: false,
        });
        for (confirmed, unconfirmed, amount) in [
            (LOCKUP_SAT, LOCKUP_SAT * 5, LOCKUP_SAT),
            (2_000, LOCKUP_SAT, LOCKUP_SAT),
        ] {
            let (chain_client, _) = bitcoin_client(&[confirmed], &[unconfirmed], 100);
            let lockup = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &zero_conf)
                .await
                .unwrap();
            assert_eq!(lockup.amount_sat(), amount);
        }
    }

    /// Boltz can refund from the timeout on, and a claim reveals the preimage:
    /// a late claim is built only while nothing spends the lockup.
    #[macros::async_test_all]
    async fn late_bitcoin_claim_is_refused_once_a_refund_is_in_the_mempool() {
        let (swap, fixture) = reverse_swap();
        let late = TransactionOptions::default().with_claim_after_timeout(true);
        let claim = |outputs: Outputs, tip: u32| {
            let chain_client = ChainClient::new().with_bitcoin(MockBitcoin {
                outputs,
                tip: Arc::new(AtomicU32::new(tip)),
            });
            let (swap, fixture, late) = (&swap, &fixture, &late);
            async move {
                let lockup = swap
                    .verify_server_lockup(&chain_client, LOCKUP_SAT, late)
                    .await
                    .unwrap();
                swap.claim(
                    &lockup,
                    claim_params(fixture, late),
                    &chain_client,
                    &unreachable_boltz(),
                )
                .await
            }
        };
        let unspent = || Outputs::Anywhere {
            confirmed: vec![LOCKUP_SAT],
            unconfirmed: vec![],
        };

        for tip in [TIMEOUT, TIMEOUT + 50] {
            assert_script_path_claim(&claim(unspent(), tip).await.unwrap(), LOCKUP_SAT);
            assert!(matches!(
                claim(Outputs::SpentInMempool, tip).await,
                Err(Error::LockupSpent)
            ));
        }
        assert_script_path_claim(
            &claim(Outputs::SpentInMempool, TIMEOUT - 1).await.unwrap(),
            LOCKUP_SAT,
        );
    }

    #[macros::async_test_all]
    async fn late_liquid_claim_is_refused_once_a_refund_is_in_the_mempool() {
        let fixture = LiquidFixture::lbtc();
        let zero_conf = ZeroConfGuard {
            bitcoin: false,
            liquid: true,
        };
        let late = TransactionOptions::default().with_claim_after_timeout(true);
        let destination = fixture.destination.to_string();

        for (options, spent_before_timeout_claimable) in [
            (late.clone(), true),
            (late.with_zero_conf(zero_conf), false),
        ] {
            for (tip, spent_in_mempool, claimable) in [
                (TIMEOUT, false, true),
                (TIMEOUT, true, false),
                (TIMEOUT + 50, true, false),
                (TIMEOUT - 1, true, spent_before_timeout_claimable),
            ] {
                let chain_client = ChainClient::new().with_liquid(MockLiquid {
                    utxo: Some(fixture.utxo.clone()),
                    status: LockupStatus::Confirmed,
                    tip,
                    tx: None,
                    spent_in_mempool,
                });
                let claim = async {
                    let lockup = fixture
                        .swap
                        .verify_server_lockup(&chain_client, liquid_fixtures::FUNDING_SAT, &options)
                        .await?;
                    fixture
                        .swap
                        .claim(
                            &lockup,
                            ClaimParams {
                                keys: &fixture.keys,
                                preimage: &fixture.preimage,
                                destination: &destination,
                                fee: Fee::Absolute(FEE_SAT),
                                options: &options,
                            },
                            &chain_client,
                            &unreachable_boltz(),
                        )
                        .await
                }
                .await;
                match claim {
                    Ok(_) => assert!(claimable),
                    Err(error) => {
                        assert!(
                            !claimable && matches!(error, Error::LockupSpent),
                            "{error:?}"
                        )
                    }
                }
            }
        }
    }

    #[macros::async_test_all]
    async fn liquid_lockup_not_paying_the_script_is_rejected() {
        let fixture = LiquidFixture::lbtc();
        let other = LiquidFixture::lbtc();
        let chain_client = other.client(LockupStatus::Confirmed, 100);

        let err = fixture
            .swap
            .verify_server_lockup(&chain_client, 1, &TransactionOptions::default())
            .await
            .unwrap_err();
        assert_eq!(err.message(), "No Liquid UTXO detected for this script");
    }

    #[macros::async_test_all]
    async fn liquid_script_path_claim_pays_the_destination() {
        let fixture = LiquidFixture::lbtc();
        let chain_client = fixture.client(LockupStatus::Confirmed, 100);
        let options = script_path();
        let destination = fixture.destination.to_string();

        let lockup = fixture
            .swap
            .verify_server_lockup(
                &chain_client,
                liquid_fixtures::FUNDING_SAT - 1_000,
                &options,
            )
            .await
            .unwrap();
        let tx = fixture
            .swap
            .claim(
                &lockup,
                ClaimParams {
                    keys: &fixture.keys,
                    preimage: &fixture.preimage,
                    destination: &destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap();

        let tx = tx.as_liquid().unwrap();
        assert_eq!(tx.input.len(), 1);
        assert_eq!(tx.input[0].previous_output, fixture.utxo.0);
        assert_eq!(tx.input[0].witness.script_witness.len(), 4);
        assert_eq!(
            tx.output[0].script_pubkey,
            fixture.destination.script_pubkey()
        );
        assert_eq!(
            tx.output
                .iter()
                .find(|output| output.is_fee())
                .and_then(|output| output.value.explicit()),
            Some(FEE_SAT)
        );
    }

    fn restore_entry(
        swap_type: SwapRestoreType,
        claim_details: Option<ClaimDetails>,
        refund_details: Option<RefundDetails>,
    ) -> SwapRestoreResponse {
        SwapRestoreResponse {
            id: "restored".to_string(),
            swap_type,
            status: "transaction.confirmed".to_string(),
            created_at: 0,
            from: "BTC".to_string(),
            to: "BTC".to_string(),
            invoice: None,
            claim_details,
            refund_details,
        }
    }

    fn bitcoin_claim_details(fixture: &BitcoinFixture) -> ClaimDetails {
        ClaimDetails {
            tree: swap_tree(&fixture.script),
            amount: None,
            key_index: 0,
            transaction: None,
            lockup_address: fixture
                .script
                .to_address(BitcoinChain::BitcoinRegtest)
                .unwrap()
                .to_string(),
            server_public_key: fixture.script.sender_pubkey.to_string(),
            timeout_block_height: TIMEOUT,
            blinding_key: None,
            preimage_hash: fixture.preimage.sha256.to_string(),
        }
    }

    fn bitcoin_refund_details(fixture: &BitcoinFixture) -> RefundDetails {
        RefundDetails {
            tree: swap_tree(&fixture.script),
            amount: None,
            key_index: 0,
            transaction: None,
            lockup_address: fixture
                .script
                .to_address(BitcoinChain::BitcoinRegtest)
                .unwrap()
                .to_string(),
            server_public_key: fixture.script.receiver_pubkey.to_string(),
            timeout_block_height: TIMEOUT,
            blinding_key: None,
        }
    }

    #[macros::async_test_all]
    async fn server_lockup_is_refused_on_a_swap_that_was_not_restored() {
        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
        let options = TransactionOptions::default();

        let (reverse, _) = reverse_swap();
        let err = reverse
            .server_lockup(&chain_client, &options)
            .await
            .unwrap_err();
        assert!(err
            .message()
            .starts_with("server_lockup is only for a swap restored through Boltz"));

        let (chain, ..) = chain_swap();
        let err = chain
            .server_lockup(&chain_client, &options)
            .await
            .unwrap_err();
        assert!(err
            .message()
            .starts_with("server_lockup is only for a swap restored through Boltz"));
    }

    #[macros::async_test_all]
    async fn restored_reverse_swap_claims_without_an_amount() {
        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let entry = restore_entry(
            SwapRestoreType::Reverse,
            Some(bitcoin_claim_details(&fixture)),
            None,
        );
        let swap =
            ReverseSwap::from_restore(&entry, public_key(&fixture.receiver_keys), REGTEST).unwrap();
        assert_eq!(swap.id(), "restored");
        assert_eq!(swap.restored_amount_sat(), None);
        let mut with_amount = bitcoin_claim_details(&fixture);
        with_amount.amount = Some(77_000);
        let entry_with_amount = restore_entry(SwapRestoreType::Reverse, Some(with_amount), None);
        let swap_with_amount = ReverseSwap::from_restore(
            &entry_with_amount,
            public_key(&fixture.receiver_keys),
            REGTEST,
        )
        .unwrap();
        assert_eq!(swap_with_amount.restored_amount_sat(), Some(77_000));
        let (smaller, _) = bitcoin_client(&[1_000], &[], 100);
        assert_eq!(
            swap_with_amount
                .server_lockup(&smaller, &script_path())
                .await
                .unwrap()
                .amount_sat(),
            1_000
        );
        let err = swap_with_amount
            .verify_server_lockup(&smaller, 77_000, &script_path())
            .await
            .unwrap_err();
        assert!(matches!(
            &err,
            Error::LockupUnderfunded { swap_id, vout: 0, amount_sat: 1_000, expected_sat: 77_000, .. }
                if swap_id == "restored"
        ));
        assert!(err
            .message()
            .starts_with("Lockup amount is below the expected amount: swap restored, output "));
        let options = script_path();

        let (chain_client, _) = bitcoin_client(&[30_000, 77_000], &[], 100);
        let lockup = swap.server_lockup(&chain_client, &options).await.unwrap();
        assert_eq!(lockup.amount_sat(), 77_000);
        let tx = swap
            .claim(
                &lockup,
                claim_params(&fixture, &options),
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, 77_000);

        let (unconfirmed, _) = bitcoin_client(&[], &[77_000], 100);
        assert!(matches!(
            swap.server_lockup(&unconfirmed, &options).await,
            Err(Error::LockupNotConfirmed)
        ));
        let (timed_out, _) = bitcoin_client(&[77_000], &[], TIMEOUT);
        assert!(matches!(
            swap.server_lockup(&timed_out, &options).await,
            Err(Error::LockupTimeoutReached)
        ));
    }

    /// A restored swap has no amount to tell Boltz's lockup from a small
    /// output sent to its address, which can confirm first.
    #[macros::async_test_all]
    async fn confirmed_dust_does_not_pass_for_a_restored_bitcoin_lockup_still_confirming() {
        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let entry = restore_entry(
            SwapRestoreType::Reverse,
            Some(bitcoin_claim_details(&fixture)),
            None,
        );
        let swap =
            ReverseSwap::from_restore(&entry, public_key(&fixture.receiver_keys), REGTEST).unwrap();
        let confirmed_only = TransactionOptions::default();
        let zero_conf = TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: false,
        });
        let read = |confirmed: &[u64], unconfirmed: &[u64], options: &TransactionOptions| {
            let (chain_client, _) = bitcoin_client(confirmed, unconfirmed, 100);
            let (swap, options) = (&swap, options.clone());
            async move {
                swap.server_lockup(&chain_client, &options)
                    .await
                    .map(|lockup| lockup.amount_sat())
            }
        };

        assert!(matches!(
            read(&[1_000], &[77_000], &confirmed_only).await,
            Err(Error::LockupNotConfirmed)
        ));
        assert_eq!(read(&[1_000], &[77_000], &zero_conf).await.unwrap(), 77_000);
        assert_eq!(
            read(&[1_000, 77_000], &[], &confirmed_only).await.unwrap(),
            77_000
        );
        assert_eq!(
            read(&[77_000], &[1_000], &confirmed_only).await.unwrap(),
            77_000
        );
        assert_eq!(
            read(&[77_000], &[77_000], &confirmed_only).await.unwrap(),
            77_000
        );
    }

    /// With the amount of Boltz's restore entry, a restored swap takes the
    /// confirmed output that holds it, and a larger output that never
    /// confirms, which anyone can send, does not hold the claim back. The
    /// amount refuses nothing: while no confirmed output holds it, the swap
    /// reads its lockup as one restored without an amount.
    #[macros::async_test_all]
    async fn a_restored_lockup_of_the_stated_amount_does_not_wait_for_a_larger_output() {
        use LockupStatus::{Confirmed, Unconfirmed};

        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let restored = |amount: Option<u64>| {
            let mut details = bitcoin_claim_details(&fixture);
            details.amount = amount;
            let entry = restore_entry(SwapRestoreType::Reverse, Some(details), None);
            ReverseSwap::from_restore(&entry, public_key(&fixture.receiver_keys), REGTEST).unwrap()
        };
        let options = TransactionOptions::default();
        let read = |swap: ReverseSwap, confirmed: &[u64], unconfirmed: &[u64]| {
            let (chain_client, _) = bitcoin_client(confirmed, unconfirmed, 100);
            let options = options.clone();
            async move {
                swap.server_lockup(&chain_client, &options)
                    .await
                    .map(|lockup| lockup.amount_sat())
            }
        };

        assert_eq!(
            read(restored(Some(77_000)), &[77_000], &[900_000])
                .await
                .unwrap(),
            77_000
        );
        assert_eq!(
            read(restored(Some(77_000)), &[1_000, 78_000], &[900_000])
                .await
                .unwrap(),
            78_000
        );
        assert!(matches!(
            read(restored(Some(77_000)), &[1_000], &[77_000]).await,
            Err(Error::LockupNotConfirmed)
        ));
        assert!(matches!(
            read(restored(Some(77_000)), &[1_000], &[76_999]).await,
            Err(Error::LockupNotConfirmed)
        ));
        assert_eq!(
            read(restored(Some(77_000)), &[76_999], &[]).await.unwrap(),
            76_999
        );
        assert_eq!(
            read(restored(Some(77_000)), &[76_999], &[5_000])
                .await
                .unwrap(),
            76_999
        );
        assert!(matches!(
            read(restored(Some(77_000)), &[76_999], &[900_000]).await,
            Err(Error::LockupNotConfirmed)
        ));
        for no_amount in [None, Some(0)] {
            assert!(matches!(
                read(restored(no_amount), &[77_000], &[900_000]).await,
                Err(Error::LockupNotConfirmed)
            ));
        }

        let zero_conf = TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: true,
        });
        let (baited, _) = bitcoin_client(&[77_000], &[900_000], 100);
        assert_eq!(
            restored(Some(77_000))
                .server_lockup(&baited, &zero_conf)
                .await
                .unwrap()
                .amount_sat(),
            77_000
        );
        assert_eq!(
            restored(None)
                .server_lockup(&baited, &zero_conf)
                .await
                .unwrap()
                .amount_sat(),
            900_000
        );
        let own = script_pubkey(&fixture.script);
        let elsewhere = ChainClient::new().with_bitcoin(MockBitcoin {
            outputs: Outputs::At {
                address: fixture
                    .script
                    .to_address(BitcoinChain::BitcoinRegtest)
                    .unwrap(),
                confirmed: vec![
                    output_paying(bitcoin::ScriptBuf::new(), 1, 77_000),
                    output_paying(own.clone(), 2, 1_000),
                ],
                unconfirmed: vec![output_paying(own, 3, 77_000)],
            },
            tip: Arc::new(AtomicU32::new(100)),
        });
        assert_eq!(
            restored(Some(77_000))
                .server_lockup(&elsewhere, &zero_conf)
                .await
                .unwrap()
                .amount_sat(),
            77_000
        );

        let liquid = LiquidFixture::lbtc();
        let locked = liquid_fixtures::FUNDING_SAT;
        let entry = restore_entry(
            SwapRestoreType::Reverse,
            Some(ClaimDetails {
                tree: liquid_fixtures::swap_tree(&liquid.script),
                amount: Some(locked),
                key_index: 0,
                transaction: None,
                lockup_address: liquid
                    .script
                    .to_address(LiquidChain::Liquid)
                    .unwrap()
                    .to_string(),
                server_public_key: liquid.script.sender_pubkey.to_string(),
                timeout_block_height: TIMEOUT,
                blinding_key: Some(liquid.script.blinding_key.display_secret().to_string()),
                preimage_hash: liquid.preimage.sha256.to_string(),
            }),
            None,
        );
        let swap =
            ReverseSwap::from_restore(&entry, liquid.script.receiver_pubkey, LIQUID).unwrap();
        assert_eq!(swap.restored_amount_sat(), Some(locked));
        let output = |vout: u32, value: u64| {
            (
                elements::OutPoint::new(elements::Txid::from_byte_array([0; 32]), vout),
                liquid_fixtures::blinded_output(
                    &liquid.utxo.1.script_pubkey,
                    LiquidChain::Liquid.bitcoin(),
                    value,
                    liquid.script.blinding_key.public_key(),
                ),
            )
        };
        let read_with = |outputs: &[(u32, u64, LockupStatus)], options: &TransactionOptions| {
            let utxos = outputs
                .iter()
                .map(|&(vout, value, status)| (output(vout, value), status))
                .collect();
            let chain_client = ChainClient::new().with_liquid(BaitedLiquid { utxos });
            let (swap, options) = (&swap, options.clone());
            async move {
                swap.server_lockup(&chain_client, &options)
                    .await
                    .map(|lockup| (lockup.vout(), lockup.amount_sat()))
            }
        };
        let read = |outputs: &[(u32, u64, LockupStatus)]| read_with(outputs, &options);
        assert_eq!(
            read(&[(0, locked, Confirmed), (1, locked * 9, Unconfirmed)])
                .await
                .unwrap(),
            (0, locked)
        );
        assert_eq!(
            read(&[(0, locked * 9, Unconfirmed), (1, locked, Confirmed)])
                .await
                .unwrap(),
            (1, locked)
        );
        assert_eq!(
            read_with(
                &[(0, locked * 9, Unconfirmed), (1, locked, Confirmed)],
                &zero_conf
            )
            .await
            .unwrap(),
            (1, locked)
        );
        assert!(matches!(
            read(&[(0, 2_000, Confirmed), (1, locked, Unconfirmed)]).await,
            Err(Error::LockupNotConfirmed)
        ));
        assert_eq!(read(&[(0, 2_000, Confirmed)]).await.unwrap(), (0, 2_000));
        assert!(matches!(
            read(&[(0, locked * 9, Unconfirmed), (1, 2_000, Confirmed)]).await,
            Err(Error::LockupNotConfirmed)
        ));
    }

    /// A client that lists `unconfirmed` as the only unspent outputs at
    /// `address` and `spent` as spent there, and refuses to be asked about
    /// any other address.
    struct SpentBitcoin {
        address: bitcoin::Address,
        spent: Vec<SpentBitcoinOutput>,
        unconfirmed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
    }

    #[macros::async_trait]
    impl BitcoinClient for SpentBitcoin {
        async fn get_address_balance(
            &self,
            _address: &bitcoin::Address,
        ) -> Result<(u64, i64), Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            assert_eq!(address, &self.address);
            Ok(self.unconfirmed.clone())
        }

        async fn get_confirmed_address_utxos(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            assert_eq!(address, &self.address);
            Ok(Vec::new())
        }

        async fn get_spent_address_outputs(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<SpentBitcoinOutput>, Error> {
            assert_eq!(address, &self.address);
            Ok(self.spent.clone())
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: bitcoin::Txid) -> Result<bitcoin::Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(
            &self,
            signed_tx: &bitcoin::Transaction,
        ) -> Result<bitcoin::Txid, Error> {
            Ok(signed_tx.compute_txid())
        }

        fn network(&self) -> BitcoinChain {
            BitcoinChain::BitcoinRegtest
        }
    }

    const SPEND_HEIGHT: u32 = 90;

    fn spend(confirmed: bool) -> Spend {
        match confirmed {
            true => Spend::InBlock(SPEND_HEIGHT),
            false => Spend::Unconfirmed,
        }
    }

    /// A client at which the output of `sat` at the address of `script` is
    /// spent by a transaction that is in a block when `confirmed`.
    fn bitcoin_client_spent(script: &BtcSwapScript, sat: u64, confirmed: bool) -> ChainClient {
        bitcoin_client_spent_with(script, sat, confirmed, Vec::new())
    }

    /// Like [`bitcoin_client_spent`], with `unconfirmed` listed as unspent
    /// outputs that are not in a block yet.
    fn bitcoin_client_spent_with(
        script: &BtcSwapScript,
        sat: u64,
        confirmed: bool,
        unconfirmed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
    ) -> ChainClient {
        let (outpoint, output) = output_paying(script_pubkey(script), 7, sat);
        bitcoin_client_listing_spent(
            script,
            vec![SpentBitcoinOutput::new(
                outpoint,
                output,
                bitcoin::Txid::from_byte_array([9; 32]),
                spend(confirmed),
            )],
            unconfirmed,
        )
    }

    fn bitcoin_client_listing_spent(
        script: &BtcSwapScript,
        spent: Vec<SpentBitcoinOutput>,
        unconfirmed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
    ) -> ChainClient {
        ChainClient::new().with_bitcoin(SpentBitcoin {
            address: script.to_address(BitcoinChain::BitcoinRegtest).unwrap(),
            spent,
            unconfirmed,
        })
    }

    fn zero_conf_options() -> TransactionOptions {
        TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: true,
        })
    }

    #[macros::async_test_all]
    async fn bitcoin_lockup_spent_in_a_block_is_reported_spent() {
        let (swap, fixture) = reverse_swap();

        for sat in [LOCKUP_SAT, LOCKUP_SAT + 1] {
            let chain_client = bitcoin_client_spent(&fixture.script, sat, true);
            for options in [TransactionOptions::default(), zero_conf_options()] {
                let err = swap
                    .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::LockupSpent), "{err:?}");
            }
        }

        let (chain, _, claim) = chain_swap();
        let err = chain
            .verify_server_lockup(
                &bitcoin_client_spent(&claim.script, LOCKUP_SAT, true),
                LOCKUP_SAT,
                &TransactionOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");
    }

    #[macros::async_test_all]
    async fn bitcoin_lockup_stays_retryable_until_a_confirmed_spend_of_it_is_known() {
        let (swap, fixture) = reverse_swap();
        let (lists_nothing_spent, _) = bitcoin_client(&[], &[], 100);
        let confirming = bitcoin_client_spent_with(
            &fixture.script,
            LOCKUP_SAT,
            true,
            vec![output_paying(script_pubkey(&fixture.script), 8, LOCKUP_SAT)],
        );
        let err = swap
            .verify_server_lockup(&confirming, LOCKUP_SAT, &TransactionOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
        let too_small_to_be_confirming = bitcoin_client_spent_with(
            &fixture.script,
            LOCKUP_SAT,
            true,
            vec![output_paying(
                script_pubkey(&fixture.script),
                8,
                LOCKUP_SAT - 1,
            )],
        );
        let err = swap
            .verify_server_lockup(
                &too_small_to_be_confirming,
                LOCKUP_SAT,
                &TransactionOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");

        let other_script = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let (outpoint, output) = output_paying(script_pubkey(&other_script.script), 7, LOCKUP_SAT);
        let lists_a_foreign_output = bitcoin_client_listing_spent(
            &fixture.script,
            vec![SpentBitcoinOutput::new(
                outpoint,
                output,
                bitcoin::Txid::from_byte_array([9; 32]),
                spend(true),
            )],
            Vec::new(),
        );

        for chain_client in [
            bitcoin_client_spent(&fixture.script, LOCKUP_SAT, false),
            bitcoin_client_spent(&fixture.script, LOCKUP_SAT - 1, true),
            lists_a_foreign_output,
            lists_nothing_spent,
        ] {
            let err = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &TransactionOptions::default())
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
            let err = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &zero_conf_options())
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
        }
    }

    #[macros::async_test_all]
    async fn named_bitcoin_lockup_spent_in_a_block_is_reported_spent() {
        let (swap, fixture) = reverse_swap();
        let given = lockup_tx(output_paying(script_pubkey(&fixture.script), 0, LOCKUP_SAT).1);
        let named = bitcoin::OutPoint::new(given.compute_txid(), 0);
        let another = bitcoin::OutPoint::new(bitcoin::Txid::from_byte_array([7; 32]), 0);
        let spent_at = |outpoint, confirmed| {
            bitcoin_client_listing_spent(
                &fixture.script,
                vec![SpentBitcoinOutput::new(
                    outpoint,
                    given.output[0].clone(),
                    bitcoin::Txid::from_byte_array([9; 32]),
                    spend(confirmed),
                )],
                Vec::new(),
            )
        };

        for zero_conf in [false, true] {
            let options = match zero_conf {
                true => zero_conf_options(),
                false => TransactionOptions::default(),
            }
            .with_lockup_tx(BtcLikeTransaction::bitcoin(given.clone()));

            let err = swap
                .verify_server_lockup(&spent_at(named, true), LOCKUP_SAT, &options)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupSpent), "{err:?}");

            for chain_client in [spent_at(named, false), spent_at(another, true)] {
                let err = swap
                    .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                    .await
                    .unwrap_err();
                match zero_conf {
                    true => assert!(matches!(err, Error::LockupNotVisible), "{err:?}"),
                    false => assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}"),
                }
            }
        }
    }

    #[macros::async_test_all]
    async fn verified_bitcoin_lockup_spent_in_a_block_before_the_claim_is_reported_spent() {
        let (swap, fixture) = reverse_swap();
        let options = script_path();
        let utxo = output_paying(script_pubkey(&fixture.script), 7, LOCKUP_SAT);
        let lockup = swap
            .verify_server_lockup(
                &bitcoin_client_at(&fixture.script, std::slice::from_ref(&utxo), 100),
                LOCKUP_SAT,
                &options,
            )
            .await
            .unwrap();

        for (confirmed, spent) in [(true, true), (false, false)] {
            let err = swap
                .claim(
                    &lockup,
                    claim_params(&fixture, &options),
                    &bitcoin_client_spent(&fixture.script, LOCKUP_SAT, confirmed),
                    &unreachable_boltz(),
                )
                .await
                .unwrap_err();
            match spent {
                true => assert!(matches!(err, Error::LockupSpent), "{err:?}"),
                false => assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}"),
            }
        }
    }

    #[macros::async_test_all]
    async fn restored_bitcoin_lockup_spent_in_a_block_is_reported_spent() {
        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let restored = |amount: Option<u64>| {
            let mut details = bitcoin_claim_details(&fixture);
            details.amount = amount;
            ReverseSwap::from_restore(
                &restore_entry(SwapRestoreType::Reverse, Some(details), None),
                public_key(&fixture.receiver_keys),
                REGTEST,
            )
            .unwrap()
        };
        let options = TransactionOptions::default();
        let small = || vec![output_paying(script_pubkey(&fixture.script), 8, 1_000)];

        for (amount, spent_sat, unconfirmed, expect_spent) in [
            (Some(77_000), 77_000, Vec::new(), true),
            (Some(77_000), 76_999, Vec::new(), false),
            (Some(77_000), 77_000, small(), false),
            (None, 1_000, Vec::new(), true),
            (None, 77_000, small(), false),
        ] {
            let chain_client =
                bitcoin_client_spent_with(&fixture.script, spent_sat, true, unconfirmed);
            let err = restored(amount)
                .server_lockup(&chain_client, &options)
                .await
                .unwrap_err();
            match expect_spent {
                true => assert!(matches!(err, Error::LockupSpent), "{amount:?}: {err:?}"),
                false => assert!(
                    matches!(err, Error::LockupNotConfirmed),
                    "{amount:?}: {err:?}"
                ),
            }
        }
    }

    #[macros::async_test_all]
    async fn spent_outputs_lists_what_was_spent_at_the_swap_address() {
        let spent = |output: &SpentOutput| {
            (
                output.txid().to_string(),
                output.vout(),
                output.amount_sat(),
                output.spending_txid().to_string(),
                output.spend_confirmed(),
                output.spend_height(),
            )
        };
        let expected = |confirmed: bool| {
            (
                bitcoin::Txid::from_byte_array([7; 32]).to_string(),
                0,
                Some(LOCKUP_SAT),
                bitcoin::Txid::from_byte_array([9; 32]).to_string(),
                confirmed,
                confirmed.then_some(SPEND_HEIGHT),
            )
        };

        let (reverse, fixture) = reverse_swap();
        for confirmed in [true, false] {
            let chain_client = bitcoin_client_spent(&fixture.script, LOCKUP_SAT, confirmed);
            let outputs = reverse.spent_outputs(&chain_client).await.unwrap();
            assert_eq!(
                outputs.iter().map(spent).collect::<Vec<_>>(),
                [expected(confirmed)]
            );
        }
        let (cannot_list, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
        assert!(reverse
            .spent_outputs(&cannot_list)
            .await
            .unwrap_err()
            .message()
            .contains("cannot list spent outputs"));

        let other_script = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let (outpoint, output) = output_paying(script_pubkey(&other_script.script), 7, LOCKUP_SAT);
        let lists_a_foreign_output = bitcoin_client_listing_spent(
            &fixture.script,
            vec![SpentBitcoinOutput::new(
                outpoint,
                output,
                bitcoin::Txid::from_byte_array([9; 32]),
                spend(true),
            )],
            Vec::new(),
        );
        assert!(reverse
            .spent_outputs(&lists_a_foreign_output)
            .await
            .unwrap()
            .is_empty());

        let submarine = bitcoin_fixture(SwapType::Submarine, None);
        let chain_client = bitcoin_client_spent(&submarine.script, LOCKUP_SAT, true);
        let submarine =
            SubmarineSwap::from_script(SwapScript::from_bitcoin(submarine.script.clone()), "swap")
                .unwrap();
        assert_eq!(
            submarine
                .spent_outputs(&chain_client)
                .await
                .unwrap()
                .iter()
                .map(spent)
                .collect::<Vec<_>>(),
            [expected(true)]
        );

        let (chain, lockup, claim) = chain_swap();
        let claim_side = bitcoin_client_spent(&claim.script, LOCKUP_SAT, true);
        let lockup_side = bitcoin_client_spent(&lockup.script, LOCKUP_SAT, false);
        assert_eq!(
            chain
                .spent_claim_outputs(&claim_side)
                .await
                .unwrap()
                .iter()
                .map(spent)
                .collect::<Vec<_>>(),
            [expected(true)]
        );
        assert_eq!(
            chain
                .spent_lockup_outputs(&lockup_side)
                .await
                .unwrap()
                .iter()
                .map(spent)
                .collect::<Vec<_>>(),
            [expected(false)]
        );
    }

    /// A client that lists `unspent` as the only unspent outputs, none of
    /// them in a block, and `spent` as spent.
    struct SpentLiquid {
        spent: Vec<SpentLiquidOutput>,
        unspent: Vec<(elements::OutPoint, elements::TxOut)>,
    }

    #[macros::async_trait]
    impl LiquidClient for SpentLiquid {
        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error> {
            Ok(self.unspent.last().cloned())
        }

        async fn get_address_utxos(
            &self,
            _address: &elements::Address,
        ) -> Result<Vec<(elements::OutPoint, elements::TxOut)>, Error> {
            Ok(self.unspent.clone())
        }

        async fn get_lockup_status(
            &self,
            _address: &elements::Address,
            _outpoint: elements::OutPoint,
        ) -> Result<LockupStatus, Error> {
            Ok(LockupStatus::Unconfirmed)
        }

        async fn get_spent_address_outputs(
            &self,
            _address: &elements::Address,
        ) -> Result<Vec<SpentLiquidOutput>, Error> {
            Ok(self.spent.clone())
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            Ok(elements::BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<elements::Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &elements::Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    fn liquid_client_spent(fixture: &LiquidFixture, confirmed: bool) -> ChainClient {
        ChainClient::new().with_liquid(SpentLiquid {
            spent: vec![SpentLiquidOutput::new(
                fixture.utxo.0,
                fixture.utxo.1.clone(),
                elements::Txid::from_byte_array([9; 32]),
                spend(confirmed),
            )],
            unspent: Vec::new(),
        })
    }

    #[macros::async_test_all]
    async fn liquid_lockup_spent_in_a_block_is_reported_spent() {
        let fixture = LiquidFixture::lbtc();
        let locked = liquid_fixtures::FUNDING_SAT;
        let chain_client = liquid_client_spent(&fixture, true);

        for options in [TransactionOptions::default(), zero_conf_options()] {
            let err = fixture
                .swap
                .verify_server_lockup(&chain_client, locked, &options)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupSpent), "{err:?}");
        }

        let outputs = fixture.swap.spent_outputs(&chain_client).await.unwrap();
        assert_eq!(outputs.len(), 1);
        assert_eq!(outputs[0].txid(), fixture.utxo.0.txid.to_string());
        assert_eq!(outputs[0].vout(), fixture.utxo.0.vout);
        assert_eq!(outputs[0].amount_sat(), Some(locked));
        assert_eq!(
            outputs[0].spending_txid(),
            elements::Txid::from_byte_array([9; 32]).to_string()
        );
        assert!(outputs[0].spend_confirmed());
        assert_eq!(outputs[0].spend_height(), Some(SPEND_HEIGHT));
    }

    #[macros::async_test_all]
    async fn liquid_lockup_stays_retryable_until_a_confirmed_spend_of_it_is_known() {
        let fixture = LiquidFixture::lbtc();
        let locked = liquid_fixtures::FUNDING_SAT;
        let other_asset = LiquidFixture::new(elements::AssetId::from_byte_array([0x11; 32]));
        let cannot_list = ChainClient::new().with_liquid(MockLiquid {
            utxo: None,
            status: LockupStatus::Unconfirmed,
            tip: 100,
            tx: None,
            spent_in_mempool: false,
        });

        for (swap, chain_client, expected) in [
            (&fixture.swap, liquid_client_spent(&fixture, false), locked),
            (
                &fixture.swap,
                liquid_client_spent(&fixture, true),
                locked + 1,
            ),
            (
                &other_asset.swap,
                liquid_client_spent(&other_asset, true),
                locked,
            ),
            (
                &fixture.swap,
                ChainClient::new().with_liquid(SpentLiquid {
                    spent: Vec::new(),
                    unspent: Vec::new(),
                }),
                locked,
            ),
            (&fixture.swap, cannot_list, locked),
        ] {
            for options in [TransactionOptions::default(), zero_conf_options()] {
                let err = swap
                    .verify_server_lockup(&chain_client, expected, &options)
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
            }
        }
        assert_eq!(
            other_asset
                .swap
                .spent_outputs(&liquid_client_spent(&other_asset, true))
                .await
                .unwrap()[0]
                .amount_sat(),
            None
        );

        let mut confirming = fixture.utxo.clone();
        confirming.0.txid = elements::Txid::from_byte_array([8; 32]);
        let spent_with_one_confirming = ChainClient::new().with_liquid(SpentLiquid {
            spent: vec![SpentLiquidOutput::new(
                fixture.utxo.0,
                fixture.utxo.1.clone(),
                elements::Txid::from_byte_array([9; 32]),
                spend(true),
            )],
            unspent: vec![confirming],
        });
        let err = fixture
            .swap
            .verify_server_lockup(
                &spent_with_one_confirming,
                locked,
                &TransactionOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
    }

    #[macros::async_test_all]
    async fn unspent_outputs_lists_what_is_at_the_swap_address() {
        use LockupStatus::{Confirmed, Spent, Unconfirmed};

        let (reverse, _) = reverse_swap();
        let (chain_client, _) = bitcoin_client(&[1_000, 77_000], &[5_000], 100);
        let mut outputs = reverse.unspent_outputs(&chain_client).await.unwrap();
        outputs.sort_by_key(|output| output.amount_sat());
        let seen: Vec<_> = outputs
            .iter()
            .map(|output| (output.amount_sat(), output.confirmed()))
            .collect();
        assert_eq!(
            seen,
            [
                (Some(1_000), true),
                (Some(5_000), false),
                (Some(77_000), true)
            ]
        );
        assert!(outputs.iter().all(|output| output.txid().len() == 64));
        let mut vouts: Vec<_> = outputs.iter().map(|output| output.vout()).collect();
        vouts.sort_unstable();
        vouts.dedup();
        assert_eq!(vouts.len(), 3);

        let (empty, _) = bitcoin_client(&[], &[], 100);
        assert!(reverse.unspent_outputs(&empty).await.unwrap().is_empty());
        let spent_in_mempool = ChainClient::new().with_bitcoin(MockBitcoin {
            outputs: Outputs::SpentInMempool,
            tip: Arc::new(AtomicU32::new(100)),
        });
        assert!(reverse
            .unspent_outputs(&spent_in_mempool)
            .await
            .unwrap()
            .is_empty());

        let submarine = bitcoin_fixture(SwapType::Submarine, None);
        let submarine =
            SubmarineSwap::from_script(SwapScript::from_bitcoin(submarine.script.clone()), "swap")
                .unwrap();
        assert_eq!(
            submarine
                .unspent_outputs(&chain_client)
                .await
                .unwrap()
                .len(),
            3
        );

        let (chain, ..) = chain_swap();
        assert_eq!(
            chain
                .unspent_claim_outputs(&chain_client)
                .await
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            chain
                .unspent_lockup_outputs(&chain_client)
                .await
                .unwrap()
                .len(),
            3
        );

        let liquid = LiquidFixture::lbtc();
        let output = |vout: u32, asset: elements::AssetId, value: u64| {
            (
                elements::OutPoint::new(elements::Txid::from_byte_array([0; 32]), vout),
                liquid_fixtures::blinded_output(
                    &liquid.utxo.1.script_pubkey,
                    asset,
                    value,
                    liquid.script.blinding_key.public_key(),
                ),
            )
        };
        let lbtc = LiquidChain::Liquid.bitcoin();
        let other = elements::AssetId::from_byte_array([0x11; 32]);
        let chain_client = ChainClient::new().with_liquid(BaitedLiquid {
            utxos: vec![
                (output(0, lbtc, 40_000), Confirmed),
                (output(1, lbtc, 2_000), Unconfirmed),
                (output(2, lbtc, 9_000), Spent),
                (output(3, other, 7_000), Confirmed),
            ],
        });
        let seen: Vec<_> = liquid
            .swap
            .unspent_outputs(&chain_client)
            .await
            .unwrap()
            .iter()
            .map(|output| (output.vout(), output.amount_sat(), output.confirmed()))
            .collect();
        assert_eq!(
            seen,
            [
                (0, Some(40_000), true),
                (1, Some(2_000), false),
                (3, None, true)
            ]
        );
    }

    #[macros::async_test_all]
    async fn confirmed_dust_does_not_pass_for_a_restored_liquid_lockup_still_confirming() {
        use LockupStatus::{Confirmed, Unconfirmed};

        let fixture = LiquidFixture::lbtc();
        let swap = ReverseSwap {
            origin: Origin::Restored,
            ..fixture.swap.clone()
        };
        let locked = liquid_fixtures::FUNDING_SAT;
        let output = |vout: u32, value: u64| {
            (
                elements::OutPoint::new(elements::Txid::from_byte_array([0; 32]), vout),
                liquid_fixtures::blinded_output(
                    &fixture.utxo.1.script_pubkey,
                    LiquidChain::Liquid.bitcoin(),
                    value,
                    fixture.script.blinding_key.public_key(),
                ),
            )
        };
        let confirmed_only = TransactionOptions::default();
        let zero_conf = TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: false,
            liquid: true,
        });
        let read = |outputs: &[(u32, u64, LockupStatus)], options: &TransactionOptions| {
            let utxos = outputs
                .iter()
                .map(|&(vout, value, status)| (output(vout, value), status))
                .collect();
            let chain_client = ChainClient::new().with_liquid(BaitedLiquid { utxos });
            let (swap, options) = (&swap, options.clone());
            async move {
                swap.server_lockup(&chain_client, &options)
                    .await
                    .map(|lockup| (lockup.vout(), lockup.amount_sat()))
            }
        };

        let dust_first = [(0, 2_000, Confirmed), (1, locked, Unconfirmed)];
        assert!(matches!(
            read(&dust_first, &confirmed_only).await,
            Err(Error::LockupNotConfirmed)
        ));
        assert_eq!(read(&dust_first, &zero_conf).await.unwrap(), (1, locked));
        assert_eq!(
            read(
                &[(0, 2_000, Confirmed), (1, locked, Confirmed)],
                &confirmed_only
            )
            .await
            .unwrap(),
            (1, locked)
        );
        assert_eq!(
            read(
                &[(0, locked, Confirmed), (1, 2_000, Unconfirmed)],
                &confirmed_only
            )
            .await
            .unwrap(),
            (0, locked)
        );
        assert_eq!(
            read(
                &[(0, locked, Unconfirmed), (1, locked, Confirmed)],
                &confirmed_only
            )
            .await
            .unwrap(),
            (1, locked)
        );
    }

    #[macros::async_test_all]
    async fn restored_liquid_swap_reads_the_lockup_without_an_amount() {
        let fixture = LiquidFixture::lbtc();
        let entry = restore_entry(
            SwapRestoreType::Reverse,
            Some(ClaimDetails {
                tree: liquid_fixtures::swap_tree(&fixture.script),
                amount: None,
                key_index: 0,
                transaction: None,
                lockup_address: fixture
                    .script
                    .to_address(LiquidChain::Liquid)
                    .unwrap()
                    .to_string(),
                server_public_key: fixture.script.sender_pubkey.to_string(),
                timeout_block_height: TIMEOUT,
                blinding_key: Some(fixture.script.blinding_key.display_secret().to_string()),
                preimage_hash: fixture.preimage.sha256.to_string(),
            }),
            None,
        );
        let swap =
            ReverseSwap::from_restore(&entry, fixture.script.receiver_pubkey, LIQUID).unwrap();
        let options = TransactionOptions::default();

        let lockup = swap
            .server_lockup(&fixture.client(LockupStatus::Confirmed, 100), &options)
            .await
            .unwrap();
        assert_eq!(lockup.amount_sat(), liquid_fixtures::FUNDING_SAT);

        assert!(matches!(
            swap.server_lockup(&fixture.client(LockupStatus::Spent, 100), &options)
                .await,
            Err(Error::LockupSpent)
        ));
        let other_asset = LiquidFixture::new(elements::AssetId::from_byte_array([0x11; 32]));
        let other_swap = ReverseSwap {
            origin: Origin::Restored,
            ..other_asset.swap.clone()
        };
        let err = other_swap
            .server_lockup(&other_asset.client(LockupStatus::Confirmed, 100), &options)
            .await
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::test_all]
    fn restore_binds_the_script_to_the_entry() {
        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let claim_key = public_key(&fixture.receiver_keys);
        let details = bitcoin_claim_details(&fixture);

        let entry = restore_entry(SwapRestoreType::Reverse, Some(details.clone()), None);
        let other_key = public_key(&fixture.sender_keys);
        let err = ReverseSwap::from_restore(&entry, other_key, REGTEST).unwrap_err();
        assert!(err.message().starts_with("Taproot construction Failed"));

        let mut other_hash = details.clone();
        other_hash.preimage_hash = Preimage::random().sha256.to_string();
        let entry = restore_entry(SwapRestoreType::Reverse, Some(other_hash), None);
        let err = ReverseSwap::from_restore(&entry, claim_key, REGTEST).unwrap_err();
        assert!(err.message().starts_with("Hash160 mismatch"));

        let entry = restore_entry(SwapRestoreType::Chain, Some(details.clone()), None);
        assert!(ReverseSwap::from_restore(&entry, claim_key, REGTEST).is_err());
        let entry = restore_entry(SwapRestoreType::Reverse, None, None);
        assert!(ReverseSwap::from_restore(&entry, claim_key, REGTEST).is_err());
    }

    #[macros::async_test_all]
    async fn restored_chain_and_submarine_swaps_refund() {
        let claim = bitcoin_fixture(SwapType::Chain, Some(Side::Claim));
        let lockup = bitcoin_fixture_with_preimage(
            SwapType::Chain,
            Some(Side::Lockup),
            claim.preimage.clone(),
        );
        let entry = restore_entry(
            SwapRestoreType::Chain,
            Some(bitcoin_claim_details(&claim)),
            Some(bitcoin_refund_details(&lockup)),
        );
        let swap = ChainSwap::from_restore(
            &entry,
            Some(public_key(&claim.receiver_keys)),
            Some(public_key(&lockup.sender_keys)),
            REGTEST,
            REGTEST,
        )
        .unwrap();
        let options = TransactionOptions::default();
        let (chain_client, _) = bitcoin_client(&[55_000], &[], TIMEOUT - 50);
        let boltz = unreachable_boltz();

        let server_lockup = swap.server_lockup(&chain_client, &options).await.unwrap();
        assert_eq!(server_lockup.amount_sat(), 55_000);

        let (expired, _) = bitcoin_client(&[55_000], &[], TIMEOUT);
        let tx = swap
            .refund(
                RefundParams {
                    keys: &lockup.sender_keys,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &expired,
                &boltz,
            )
            .await
            .unwrap();
        assert_script_path_refund(&tx, 55_000);

        let submarine = bitcoin_fixture(SwapType::Submarine, None);
        let entry = restore_entry(
            SwapRestoreType::Submarine,
            None,
            Some(bitcoin_refund_details(&submarine)),
        );
        let swap = SubmarineSwap::from_restore(&entry, public_key(&submarine.sender_keys), REGTEST)
            .unwrap();
        assert_eq!(swap.address(), None);
        let tx = swap
            .refund(
                RefundParams {
                    keys: &submarine.sender_keys,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &expired,
                &boltz,
            )
            .await
            .unwrap();
        assert_script_path_refund(&tx, 55_000);
    }

    fn one_sided_chain_fixtures() -> (BitcoinFixture, BitcoinFixture) {
        let claim = bitcoin_fixture(SwapType::Chain, Some(Side::Claim));
        let lockup = bitcoin_fixture_with_preimage(
            SwapType::Chain,
            Some(Side::Lockup),
            claim.preimage.clone(),
        );
        (claim, lockup)
    }

    #[macros::async_test_all]
    async fn chain_swap_restored_with_the_claim_side_only_claims() {
        let (claim, lockup) = one_sided_chain_fixtures();
        let mut details = bitcoin_claim_details(&claim);
        details.amount = Some(55_000);
        let entry = restore_entry(SwapRestoreType::Chain, Some(details), None);
        let swap = ChainSwap::from_restore(
            &entry,
            Some(public_key(&claim.receiver_keys)),
            Some(public_key(&lockup.sender_keys)),
            REGTEST,
            REGTEST,
        )
        .unwrap();
        assert!(swap.claim_script().is_some());
        assert!(swap.lockup_script().is_none());
        assert_eq!(swap.restored_claim_amount_sat(), Some(55_000));
        assert_eq!(swap.restored_lockup_amount_sat(), None);

        let options = TransactionOptions::default();
        let boltz = unreachable_boltz();
        let (chain_client, _) = bitcoin_client(&[54_000], &[], TIMEOUT - 50);
        let (larger_confirming, _) = bitcoin_client(&[55_000], &[900_000], TIMEOUT - 50);
        assert_eq!(
            swap.server_lockup(&larger_confirming, &options)
                .await
                .unwrap()
                .amount_sat(),
            55_000
        );
        let server_lockup = swap.server_lockup(&chain_client, &options).await.unwrap();
        assert_eq!(server_lockup.amount_sat(), 54_000);

        let tx = swap
            .claim(
                &server_lockup,
                ChainClaimParams {
                    claim_keys: &claim.receiver_keys,
                    refund_keys: None,
                    preimage: &claim.preimage,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &chain_client,
                &boltz,
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, 54_000);

        let err = swap
            .refund(
                RefundParams {
                    keys: &lockup.sender_keys,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &chain_client,
                &boltz,
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), "This restored chain swap has no refund side");
        assert_eq!(
            swap.unspent_lockup_outputs(&chain_client)
                .await
                .unwrap_err()
                .message(),
            "This restored chain swap has no refund side"
        );
        assert_eq!(
            swap.unspent_claim_outputs(&chain_client)
                .await
                .unwrap()
                .len(),
            1
        );
    }

    #[macros::async_test_all]
    async fn chain_swap_restored_with_the_refund_side_only_refunds() {
        let (claim, lockup) = one_sided_chain_fixtures();
        let mut details = bitcoin_refund_details(&lockup);
        details.amount = Some(60_000);
        let entry = restore_entry(SwapRestoreType::Chain, None, Some(details));
        let swap = ChainSwap::from_restore(
            &entry,
            None,
            Some(public_key(&lockup.sender_keys)),
            REGTEST,
            REGTEST,
        )
        .unwrap();
        assert!(swap.claim_script().is_none());
        assert!(swap.lockup_script().is_some());
        assert_eq!(swap.restored_claim_amount_sat(), None);
        assert_eq!(swap.restored_lockup_amount_sat(), Some(60_000));

        let options = TransactionOptions::default();
        let boltz = unreachable_boltz();
        let (expired, _) = bitcoin_client(&[60_000], &[], TIMEOUT);
        let tx = swap
            .refund(
                RefundParams {
                    keys: &lockup.sender_keys,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &expired,
                &boltz,
            )
            .await
            .unwrap();
        assert_script_path_refund(&tx, 60_000);

        const NO_CLAIM_SIDE: &str = "This restored chain swap has no claim side";
        let (chain_client, _) = bitcoin_client(&[60_000], &[], 100);
        let err = swap
            .server_lockup(&chain_client, &options)
            .await
            .unwrap_err();
        assert_eq!(err.message(), NO_CLAIM_SIDE);
        let err = swap
            .verify_server_lockup(&chain_client, 60_000, &options)
            .await
            .unwrap_err();
        assert_eq!(err.message(), NO_CLAIM_SIDE);

        let (reverse, _) = reverse_swap();
        let foreign = reverse
            .verify_server_lockup(&chain_client, 60_000, &options)
            .await
            .unwrap();
        let err = swap
            .claim(
                &foreign,
                ChainClaimParams {
                    claim_keys: &claim.receiver_keys,
                    refund_keys: Some(&lockup.sender_keys),
                    preimage: &claim.preimage,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &chain_client,
                &boltz,
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), NO_CLAIM_SIDE);
    }

    #[macros::test_all]
    fn chain_swap_restore_needs_a_side_and_its_key() {
        let (claim, lockup) = one_sided_chain_fixtures();
        let claim_key = Some(public_key(&claim.receiver_keys));
        let refund_key = Some(public_key(&lockup.sender_keys));

        let neither = restore_entry(SwapRestoreType::Chain, None, None);
        let err =
            ChainSwap::from_restore(&neither, claim_key, refund_key, REGTEST, REGTEST).unwrap_err();
        assert_eq!(
            err.message(),
            "Restored chain swap has neither a claim side nor a refund side"
        );

        let both = restore_entry(
            SwapRestoreType::Chain,
            Some(bitcoin_claim_details(&claim)),
            Some(bitcoin_refund_details(&lockup)),
        );
        let err = ChainSwap::from_restore(&both, claim_key, None, REGTEST, REGTEST).unwrap_err();
        assert_eq!(
            err.message(),
            "Restored chain swap has refund details: the refund public key is needed"
        );
        let err = ChainSwap::from_restore(&both, None, refund_key, REGTEST, REGTEST).unwrap_err();
        assert_eq!(
            err.message(),
            "Restored chain swap has claim details: the claim public key is needed"
        );
        let swap = ChainSwap::from_restore(&both, claim_key, refund_key, REGTEST, REGTEST).unwrap();
        assert!(swap.claim_script().is_some() && swap.lockup_script().is_some());

        let unrelated = bitcoin_fixture(SwapType::Chain, Some(Side::Lockup));
        let mismatched = restore_entry(
            SwapRestoreType::Chain,
            Some(bitcoin_claim_details(&claim)),
            Some(bitcoin_refund_details(&unrelated)),
        );
        let err = ChainSwap::from_restore(
            &mismatched,
            claim_key,
            Some(public_key(&unrelated.sender_keys)),
            REGTEST,
            REGTEST,
        )
        .unwrap_err();
        assert!(err.message().starts_with("Hash160 mismatch"));
    }

    #[macros::test_all]
    fn restored_chain_swap_binds_both_sides_to_the_preimage_hash() {
        let (claim, lockup) = one_sided_chain_fixtures();
        let (other_claim, other_lockup) = one_sided_chain_fixtures();
        let restore = |claim_side: &BitcoinFixture, lockup_side: &BitcoinFixture| {
            let mut claim_details = bitcoin_claim_details(claim_side);
            claim_details.preimage_hash = claim.preimage.sha256.to_string();
            ChainSwap::from_restore(
                &restore_entry(
                    SwapRestoreType::Chain,
                    Some(claim_details),
                    Some(bitcoin_refund_details(lockup_side)),
                ),
                Some(public_key(&claim_side.receiver_keys)),
                Some(public_key(&lockup_side.sender_keys)),
                REGTEST,
                REGTEST,
            )
        };

        restore(&claim, &lockup).unwrap();
        for mismatched in [
            restore(&other_claim, &lockup),
            restore(&claim, &other_lockup),
        ] {
            assert_eq!(
                mismatched.unwrap_err().message(),
                format!(
                    "Hash160 mismatch: {},{}",
                    other_claim.preimage.hash160, claim.preimage.hash160
                )
            );
        }
    }

    #[macros::async_test_all]
    async fn chain_claim_without_refund_keys_takes_the_script_path_only() {
        let (swap, _, claim_side) = chain_swap();
        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], TIMEOUT - 50);
        let boltz = unreachable_boltz();
        let cooperative = TransactionOptions::default();
        let not_cooperative = script_path();
        let params = ChainClaimParams {
            claim_keys: &claim_side.receiver_keys,
            refund_keys: None,
            preimage: &claim_side.preimage,
            destination: DESTINATION,
            fee: Fee::Absolute(FEE_SAT),
            options: &cooperative,
        };
        let lockup = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &cooperative)
            .await
            .unwrap();

        let err = swap
            .claim(&lockup, params, &chain_client, &boltz)
            .await
            .unwrap_err();
        assert_eq!(
            err.message(),
            "Refund keys are needed to claim this chain swap cooperatively"
        );
        let tx = swap
            .claim(
                &lockup,
                ChainClaimParams {
                    options: &not_cooperative,
                    ..params
                },
                &chain_client,
                &boltz,
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, LOCKUP_SAT);
    }

    #[macros::async_test_all]
    async fn claim_refuses_a_bitcoin_lockup_gone_since_verification() {
        let (swap, fixture) = reverse_swap();
        let options = TransactionOptions::default();
        let boltz = unreachable_boltz();
        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
        let lockup = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap();

        let (reorged_out, _) = bitcoin_client(&[], &[LOCKUP_SAT], 100);
        let (spent, _) = bitcoin_client(&[], &[], 100);
        let (other_output, _) = bitcoin_client(&[1, LOCKUP_SAT], &[], 100);
        for stale in [&reorged_out, &spent] {
            let err = swap
                .claim(&lockup, claim_params(&fixture, &options), stale, &boltz)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
        }

        let err = swap
            .claim(
                &lockup,
                claim_params(&fixture, &options),
                &other_output,
                &boltz,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err.preimage_sent_cause(), Error::HTTP(_)),
            "{err:?}"
        );
    }

    #[macros::async_test_all]
    async fn claim_is_pinned_to_the_verified_bitcoin_outpoint() {
        let (swap, fixture) = reverse_swap();
        let options = script_path();
        let boltz = unreachable_boltz();
        let verified = output_paying(script_pubkey(&fixture.script), 1, LOCKUP_SAT);
        let other = output_paying(script_pubkey(&fixture.script), 2, LOCKUP_SAT);
        let lockup = swap
            .verify_server_lockup(
                &bitcoin_client_at(&fixture.script, std::slice::from_ref(&verified), 100),
                LOCKUP_SAT,
                &options,
            )
            .await
            .unwrap();
        assert_eq!(lockup.txid(), verified.0.txid.to_string());

        let replaced = bitcoin_client_at(&fixture.script, std::slice::from_ref(&other), 100);
        let err = swap
            .claim(&lockup, claim_params(&fixture, &options), &replaced, &boltz)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");

        let joined = bitcoin_client_at(&fixture.script, &[other, verified.clone()], 100);
        let tx = swap
            .claim(&lockup, claim_params(&fixture, &options), &joined, &boltz)
            .await
            .unwrap();
        assert_script_path_claim(&tx, LOCKUP_SAT);
        assert_eq!(
            tx.as_bitcoin().unwrap().input[0].previous_output,
            verified.0
        );
    }

    #[macros::async_test_all]
    async fn bitcoin_lockup_of_another_script_is_not_a_lockup() {
        let (swap, fixture) = reverse_swap();
        let (_, foreign) = reverse_swap();
        let foreign_output = output_paying(script_pubkey(&foreign.script), 1, LOCKUP_SAT * 2);
        let own_output = output_paying(script_pubkey(&fixture.script), 2, LOCKUP_SAT);
        let options = TransactionOptions::default();

        let err = swap
            .verify_server_lockup(
                &bitcoin_client_at(&fixture.script, std::slice::from_ref(&foreign_output), 100),
                LOCKUP_SAT,
                &options,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");

        let lockup = swap
            .verify_server_lockup(
                &bitcoin_client_at(&fixture.script, &[foreign_output, own_output.clone()], 100),
                LOCKUP_SAT,
                &options,
            )
            .await
            .unwrap();
        assert_eq!(lockup.txid(), own_output.0.txid.to_string());
    }

    #[macros::async_test_all]
    async fn given_bitcoin_lockup_tx_is_the_one_verified() {
        let (swap, fixture) = reverse_swap();
        let given = lockup_tx(output_paying(script_pubkey(&fixture.script), 0, LOCKUP_SAT).1);
        let given_output = (
            bitcoin::OutPoint {
                txid: given.compute_txid(),
                vout: 0,
            },
            given.output[0].clone(),
        );
        let larger = output_paying(script_pubkey(&fixture.script), 1, LOCKUP_SAT * 2);
        let options = TransactionOptions::default()
            .with_lockup_tx(BtcLikeTransaction::bitcoin(given.clone()));

        let err = swap
            .verify_server_lockup(
                &bitcoin_client_at(&fixture.script, std::slice::from_ref(&larger), 100),
                LOCKUP_SAT,
                &options,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");

        let lockup = swap
            .verify_server_lockup(
                &bitcoin_client_at(&fixture.script, &[larger, given_output], 100),
                LOCKUP_SAT,
                &options,
            )
            .await
            .unwrap();
        assert_eq!(lockup.txid(), given.compute_txid().to_string());
        assert_eq!(lockup.amount_sat(), LOCKUP_SAT);
    }

    #[macros::async_test_all]
    async fn liquid_claim_checks_the_preimage_and_the_lockup() {
        let fixture = LiquidFixture::lbtc();
        let foreign = LiquidFixture::lbtc();
        let options = script_path();
        let destination = fixture.destination.to_string();
        let chain_client = fixture.client(LockupStatus::Confirmed, 100);
        let params = ClaimParams {
            keys: &fixture.keys,
            preimage: &fixture.preimage,
            destination: &destination,
            fee: Fee::Absolute(FEE_SAT),
            options: &options,
        };

        let foreign_lockup = foreign
            .swap
            .verify_server_lockup(
                &foreign.client(LockupStatus::Confirmed, 100),
                liquid_fixtures::FUNDING_SAT,
                &options,
            )
            .await
            .unwrap();
        let err = fixture
            .swap
            .claim(&foreign_lockup, params, &chain_client, &unreachable_boltz())
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Lockup does not belong to this swap");

        let lockup = fixture
            .swap
            .verify_server_lockup(&chain_client, liquid_fixtures::FUNDING_SAT, &options)
            .await
            .unwrap();
        let other = Preimage::random();
        let err = fixture
            .swap
            .claim(
                &lockup,
                ClaimParams {
                    preimage: &other,
                    ..params
                },
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.message(),
            format!(
                "Preimage hashlock mismatch: {},{}",
                other.hash160, fixture.preimage.hash160
            )
        );
    }

    #[macros::async_test_all]
    async fn claim_refuses_a_liquid_lockup_gone_since_verification() {
        let fixture = LiquidFixture::lbtc();
        let options = TransactionOptions::default();
        let boltz = unreachable_boltz();
        let destination = fixture.destination.to_string();
        let params = ClaimParams {
            keys: &fixture.keys,
            preimage: &fixture.preimage,
            destination: &destination,
            fee: Fee::Absolute(FEE_SAT),
            options: &options,
        };
        let lockup = fixture
            .swap
            .verify_server_lockup(
                &fixture.client(LockupStatus::Confirmed, 100),
                liquid_fixtures::FUNDING_SAT,
                &options,
            )
            .await
            .unwrap();

        let err = fixture
            .swap
            .claim(
                &lockup,
                params,
                &fixture.client(LockupStatus::Spent, 100),
                &boltz,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");
        let err = fixture
            .swap
            .claim(
                &lockup,
                params,
                &fixture.client(LockupStatus::Unconfirmed, 100),
                &boltz,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");

        let err = fixture
            .swap
            .claim(
                &lockup,
                params,
                &fixture.client(LockupStatus::Confirmed, 100),
                &boltz,
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err.preimage_sent_cause(), Error::HTTP(_)),
            "{err:?}"
        );
    }

    /// What a Bitcoin chain client sees at the swap address: the outputs it
    /// lists, mempool included, those of them in a block, and whether a
    /// transaction it knows spends the lockup.
    struct SeenBitcoin {
        listed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
        confirmed: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>,
        spent: bool,
    }

    #[macros::async_trait]
    impl BitcoinClient for SeenBitcoin {
        async fn get_address_balance(
            &self,
            _address: &bitcoin::Address,
        ) -> Result<(u64, i64), Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            _address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            Ok(self.listed.clone())
        }

        async fn get_confirmed_address_utxos(
            &self,
            _address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            Ok(self.confirmed.clone())
        }

        async fn is_unspent(
            &self,
            _address: &bitcoin::Address,
            outpoint: bitcoin::OutPoint,
        ) -> Result<bool, Error> {
            assert!(self.listed.iter().any(|utxo| utxo.0 == outpoint));
            Ok(!self.spent)
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: bitcoin::Txid) -> Result<bitcoin::Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(
            &self,
            signed_tx: &bitcoin::Transaction,
        ) -> Result<bitcoin::Txid, Error> {
            Ok(signed_tx.compute_txid())
        }

        fn network(&self) -> BitcoinChain {
            BitcoinChain::BitcoinRegtest
        }
    }

    fn seen_bitcoin(
        listed: &[(bitcoin::OutPoint, bitcoin::TxOut)],
        confirmed: &[(bitcoin::OutPoint, bitcoin::TxOut)],
        spent: bool,
    ) -> ChainClient {
        ChainClient::new().with_bitcoin(SeenBitcoin {
            listed: listed.to_vec(),
            confirmed: confirmed.to_vec(),
            spent,
        })
    }

    /// What a Liquid chain client sees at the swap address: the unspent
    /// outputs it lists, the state it reports for any of them, and whether
    /// a transaction it knows spends the lockup.
    struct SeenLiquid {
        listed: Vec<(elements::OutPoint, elements::TxOut)>,
        status: LockupStatus,
        spent: bool,
    }

    #[macros::async_trait]
    impl LiquidClient for SeenLiquid {
        async fn get_lockup_status(
            &self,
            _address: &elements::Address,
            _outpoint: elements::OutPoint,
        ) -> Result<LockupStatus, Error> {
            Ok(self.status)
        }

        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            _address: &elements::Address,
        ) -> Result<Vec<(elements::OutPoint, elements::TxOut)>, Error> {
            Ok(self.listed.clone())
        }

        async fn is_unspent(
            &self,
            _address: &elements::Address,
            outpoint: elements::OutPoint,
        ) -> Result<bool, Error> {
            assert!(self.listed.iter().any(|utxo| utxo.0 == outpoint));
            Ok(!self.spent)
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            Ok(elements::BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<elements::Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, signed_tx: &elements::Transaction) -> Result<String, Error> {
            Ok(signed_tx.txid().to_string())
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    fn seen_liquid(
        listed: &[(elements::OutPoint, elements::TxOut)],
        status: LockupStatus,
        spent: bool,
    ) -> ChainClient {
        ChainClient::new().with_liquid(SeenLiquid {
            listed: listed.to_vec(),
            status,
            spent,
        })
    }

    fn bitcoin_zero_conf() -> TransactionOptions {
        script_path().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: false,
        })
    }

    fn liquid_zero_conf() -> TransactionOptions {
        script_path().with_zero_conf(ZeroConfGuard {
            bitcoin: false,
            liquid: true,
        })
    }

    /// Between the read under zero-conf and the claim, Boltz can replace its
    /// unconfirmed lockup, the chain client can lose sight of it, or a
    /// transaction can spend it: the claim reads it again first.
    #[macros::async_test_all]
    async fn zero_conf_claim_reads_the_bitcoin_lockup_again() {
        let (swap, fixture) = reverse_swap();
        let boltz = unreachable_boltz();
        let zero_conf = bitcoin_zero_conf();
        let lockup_output = output_paying(script_pubkey(&fixture.script), 1, LOCKUP_SAT);
        let replacement = output_paying(script_pubkey(&fixture.script), 2, LOCKUP_SAT);
        let claim = |lockup: VerifiedLockup, options: TransactionOptions, seen: ChainClient| {
            let (swap, fixture, boltz) = (&swap, &fixture, &boltz);
            async move {
                swap.claim(&lockup, claim_params(fixture, &options), &seen, boltz)
                    .await
            }
        };

        let lockup = swap
            .verify_server_lockup(
                &seen_bitcoin(std::slice::from_ref(&lockup_output), &[], false),
                LOCKUP_SAT,
                &zero_conf,
            )
            .await
            .unwrap();
        assert!(!lockup.confirmed());

        for seen in [
            seen_bitcoin(&[], &[], false),
            seen_bitcoin(std::slice::from_ref(&replacement), &[], false),
        ] {
            let err = claim(lockup.clone(), zero_conf.clone(), seen)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
        }
        let spent = seen_bitcoin(std::slice::from_ref(&lockup_output), &[], true);
        let err = claim(lockup.clone(), zero_conf.clone(), spent)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");

        let still_there = seen_bitcoin(std::slice::from_ref(&lockup_output), &[], false);
        let tx = claim(lockup, zero_conf.clone(), still_there).await.unwrap();
        assert_script_path_claim(&tx, LOCKUP_SAT);

        let confirmed = swap
            .verify_server_lockup(
                &seen_bitcoin(
                    std::slice::from_ref(&lockup_output),
                    std::slice::from_ref(&lockup_output),
                    false,
                ),
                LOCKUP_SAT,
                &script_path(),
            )
            .await
            .unwrap();
        assert!(confirmed.confirmed());
        let reorged = seen_bitcoin(std::slice::from_ref(&lockup_output), &[], false);
        let err = claim(confirmed, zero_conf, reorged).await.unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
    }

    #[macros::async_test_all]
    async fn zero_conf_claim_reads_the_liquid_lockup_again() {
        use LockupStatus::{Confirmed, Spent, Unconfirmed};

        let fixture = LiquidFixture::lbtc();
        let boltz = unreachable_boltz();
        let zero_conf = liquid_zero_conf();
        let destination = fixture.destination.to_string();
        let locked = liquid_fixtures::FUNDING_SAT;
        let lockup_output = fixture.utxo.clone();
        let replacement = (
            elements::OutPoint::new(elements::Txid::from_byte_array([9; 32]), 0),
            lockup_output.1.clone(),
        );
        let claim = |lockup: VerifiedLockup, options: TransactionOptions, seen: ChainClient| {
            let (fixture, boltz, destination) = (&fixture, &boltz, &destination);
            async move {
                fixture
                    .swap
                    .claim(
                        &lockup,
                        ClaimParams {
                            keys: &fixture.keys,
                            preimage: &fixture.preimage,
                            destination,
                            fee: Fee::Absolute(FEE_SAT),
                            options: &options,
                        },
                        &seen,
                        boltz,
                    )
                    .await
            }
        };

        let lockup = fixture
            .swap
            .verify_server_lockup(
                &seen_liquid(std::slice::from_ref(&lockup_output), Unconfirmed, false),
                locked,
                &zero_conf,
            )
            .await
            .unwrap();
        assert!(!lockup.confirmed());

        for seen in [
            seen_liquid(&[], Unconfirmed, false),
            seen_liquid(std::slice::from_ref(&replacement), Unconfirmed, false),
        ] {
            let err = claim(lockup.clone(), zero_conf.clone(), seen)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
        }
        for seen in [
            seen_liquid(std::slice::from_ref(&lockup_output), Unconfirmed, true),
            seen_liquid(&[], Spent, false),
        ] {
            let err = claim(lockup.clone(), zero_conf.clone(), seen)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::LockupSpent), "{err:?}");
        }

        let still_there = seen_liquid(std::slice::from_ref(&lockup_output), Unconfirmed, false);
        let tx = claim(lockup, zero_conf.clone(), still_there).await.unwrap();
        assert_eq!(
            tx.as_liquid().unwrap().input[0].previous_output,
            lockup_output.0
        );

        let confirmed = fixture
            .swap
            .verify_server_lockup(
                &seen_liquid(std::slice::from_ref(&lockup_output), Confirmed, false),
                locked,
                &script_path(),
            )
            .await
            .unwrap();
        assert!(confirmed.confirmed());
        let reorged = seen_liquid(std::slice::from_ref(&lockup_output), Unconfirmed, false);
        let err = claim(confirmed, zero_conf, reorged).await.unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
    }

    /// A lockup transaction given to a zero-conf claim is broadcast first;
    /// the chain client may not list it yet, or may know it spent.
    #[macros::async_test_all]
    async fn zero_conf_lockup_tx_has_to_be_listed_and_unspent() {
        let (swap, fixture) = reverse_swap();
        let given = lockup_tx(output_paying(script_pubkey(&fixture.script), 0, LOCKUP_SAT).1);
        let given_output = (
            bitcoin::OutPoint {
                txid: given.compute_txid(),
                vout: 0,
            },
            given.output[0].clone(),
        );
        let options = bitcoin_zero_conf().with_lockup_tx(BtcLikeTransaction::bitcoin(given));
        let verify = |seen: ChainClient| {
            let (swap, options) = (&swap, &options);
            async move { swap.verify_server_lockup(&seen, LOCKUP_SAT, options).await }
        };

        let err = verify(seen_bitcoin(&[], &[], false)).await.unwrap_err();
        assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
        let err = verify(seen_bitcoin(std::slice::from_ref(&given_output), &[], true))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");
        let listed = seen_bitcoin(std::slice::from_ref(&given_output), &[], false);
        let lockup = verify(listed).await.unwrap();
        assert_eq!(lockup.txid(), given_output.0.txid.to_string());

        let liquid = LiquidFixture::lbtc();
        let given = elements::Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![],
            output: vec![liquid.utxo.1.clone()],
        };
        let given_output = (
            elements::OutPoint::new(given.txid(), 0),
            liquid.utxo.1.clone(),
        );
        let options = liquid_zero_conf().with_lockup_tx(BtcLikeTransaction::liquid(given));
        let verify = |seen: ChainClient| {
            let (liquid, options) = (&liquid, &options);
            async move {
                liquid
                    .swap
                    .verify_server_lockup(&seen, liquid_fixtures::FUNDING_SAT, options)
                    .await
            }
        };
        let err = verify(seen_liquid(&[], LockupStatus::Unconfirmed, false))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
        let err = verify(seen_liquid(&[], LockupStatus::Spent, false))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");
        let err = verify(seen_liquid(
            std::slice::from_ref(&given_output),
            LockupStatus::Unconfirmed,
            true,
        ))
        .await
        .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");
        let lockup = verify(seen_liquid(
            std::slice::from_ref(&given_output),
            LockupStatus::Unconfirmed,
            false,
        ))
        .await
        .unwrap();
        assert_eq!(lockup.txid(), given_output.0.txid.to_string());
    }

    /// Anyone can send a small output to the swap address, and it can
    /// confirm before the lockup does.
    #[macros::async_test_all]
    #[allow(deprecated)]
    async fn confirmed_dust_does_not_hide_a_bitcoin_lockup_still_confirming() {
        let (swap, fixture) = reverse_swap();
        let options = TransactionOptions::default();
        let verify = |confirmed: &[u64], unconfirmed: &[u64]| {
            let (chain_client, _) = bitcoin_client(confirmed, unconfirmed, 100);
            let (swap, options) = (&swap, &options);
            async move {
                swap.verify_server_lockup(&chain_client, LOCKUP_SAT, options)
                    .await
            }
        };

        let err = verify(&[2_000], &[LOCKUP_SAT]).await.unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
        let err = verify(&[2_000], &[LOCKUP_SAT - 1]).await.unwrap_err();
        assert!(err
            .message()
            .starts_with("Lockup amount is below the expected amount"));
        let lockup = verify(&[2_000, LOCKUP_SAT], &[]).await.unwrap();
        assert_eq!(lockup.amount_sat(), LOCKUP_SAT);

        let client = |confirmed: Vec<u64>| MockBitcoin {
            outputs: Outputs::Anywhere {
                confirmed,
                unconfirmed: vec![],
            },
            tip: Arc::new(AtomicU32::new(100)),
        };
        let tx = crate::swaps::bitcoin::BtcSwapTx::new_claim_confirmed(
            fixture.script.clone(),
            DESTINATION.to_string(),
            &client(vec![2_000, LOCKUP_SAT]),
        )
        .await
        .unwrap();
        assert_eq!(tx.utxos.len(), 1);
        assert_eq!(tx.utxos[0].1.value.to_sat(), LOCKUP_SAT);
        let err = crate::swaps::bitcoin::BtcSwapTx::new_claim_confirmed(
            fixture.script.clone(),
            DESTINATION.to_string(),
            &client(vec![]),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");
    }

    #[macros::async_test_all]
    async fn claim_rejects_a_lockup_of_another_swap() {
        let (swap, fixture) = reverse_swap();
        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
        let options = script_path();
        let boltz = unreachable_boltz();

        let (same_id, _) = reverse_swap();
        let foreign = same_id
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap();
        let err = swap
            .claim(
                &foreign,
                claim_params(&fixture, &options),
                &chain_client,
                &boltz,
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Lockup does not belong to this swap");

        let other_id =
            ReverseSwap::from_script(SwapScript::from_bitcoin(fixture.script.clone()), "other")
                .unwrap();
        let foreign = other_id
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap();
        let err = swap
            .claim(
                &foreign,
                claim_params(&fixture, &options),
                &chain_client,
                &boltz,
            )
            .await
            .unwrap_err();
        assert_eq!(
            err.message(),
            "Lockup was verified for swap other, not for swap swap"
        );

        let liquid = LiquidFixture::lbtc();
        let foreign = liquid
            .swap
            .verify_server_lockup(
                &liquid.client(LockupStatus::Confirmed, 100),
                1,
                &TransactionOptions::default(),
            )
            .await
            .unwrap();
        let err = swap
            .claim(
                &foreign,
                claim_params(&fixture, &options),
                &chain_client,
                &boltz,
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Lockup does not belong to this swap");
    }

    #[macros::async_test_all]
    async fn claim_applies_the_timeout_margin_at_the_current_tip() {
        let (swap, fixture) = reverse_swap();
        let (chain_client, tip) = bitcoin_client(&[LOCKUP_SAT], &[], TIMEOUT - 50);
        let options = TransactionOptions::default();
        let boltz = unreachable_boltz();
        let lockup = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap();
        assert_eq!(lockup.tip_height(), TIMEOUT - 50);

        for before_margin in [TIMEOUT - 50, TIMEOUT - 4] {
            tip.store(before_margin, Ordering::SeqCst);
            let err = swap
                .claim(
                    &lockup,
                    claim_params(&fixture, &options),
                    &chain_client,
                    &boltz,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err.preimage_sent_cause(), Error::HTTP(_)),
                "{err:?}"
            );
        }

        for inside_margin in [TIMEOUT - 3, TIMEOUT - 1] {
            tip.store(inside_margin, Ordering::SeqCst);
            let tx = swap
                .claim(
                    &lockup,
                    claim_params(&fixture, &options),
                    &chain_client,
                    &boltz,
                )
                .await
                .unwrap();
            assert_script_path_claim(&tx, LOCKUP_SAT);
        }

        let wide_margin = TransactionOptions::default()
            .with_timeout_margin(60)
            .unwrap();
        tip.store(TIMEOUT - 50, Ordering::SeqCst);
        let tx = swap
            .claim(
                &lockup,
                claim_params(&fixture, &wide_margin),
                &chain_client,
                &boltz,
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, LOCKUP_SAT);

        for after_timeout in [TIMEOUT, TIMEOUT + 50] {
            tip.store(after_timeout, Ordering::SeqCst);
            for options in [TransactionOptions::default(), script_path()] {
                let err = swap
                    .claim(
                        &lockup,
                        claim_params(&fixture, &options),
                        &chain_client,
                        &boltz,
                    )
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::LockupTimeoutReached));
            }
            let opted_in = TransactionOptions::default().with_claim_after_timeout(true);
            let tx = swap
                .claim(
                    &lockup,
                    claim_params(&fixture, &opted_in),
                    &chain_client,
                    &boltz,
                )
                .await
                .unwrap();
            assert_script_path_claim(&tx, LOCKUP_SAT);
        }
    }

    #[macros::async_test_all]
    async fn claim_checks_the_preimage() {
        let (swap, fixture) = reverse_swap();
        let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
        let options = script_path();
        let lockup = swap
            .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
            .await
            .unwrap();

        let err = swap
            .claim(
                &lockup,
                ClaimParams {
                    preimage: &Preimage::random(),
                    ..claim_params(&fixture, &options)
                },
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap_err();
        assert!(err.message().starts_with("Preimage hashlock mismatch"));
    }

    #[macros::async_test_all]
    async fn refund_takes_no_amount_and_follows_the_timeout_margin() {
        let boltz = unreachable_boltz();
        let options = TransactionOptions::default();

        let submarine = bitcoin_fixture(SwapType::Submarine, None);
        let swap =
            SubmarineSwap::from_script(SwapScript::from_bitcoin(submarine.script.clone()), "swap")
                .unwrap();
        let (chain_swap, lockup_side, _) = chain_swap();

        for (keys, tx) in [
            (&submarine.sender_keys, None),
            (&lockup_side.sender_keys, Some(&chain_swap)),
        ] {
            let params = RefundParams {
                keys,
                destination: DESTINATION,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };
            let (chain_client, tip) = bitcoin_client(&[LOCKUP_SAT], &[], TIMEOUT - 4);
            let before_margin = match tx {
                None => swap.refund(params, &chain_client, &boltz).await,
                Some(chain_swap) => chain_swap.refund(params, &chain_client, &boltz).await,
            };
            assert!(matches!(before_margin, Err(Error::HTTP(_))));

            for near_or_after in [TIMEOUT - 3, TIMEOUT, TIMEOUT + 50] {
                tip.store(near_or_after, Ordering::SeqCst);
                let refund = match tx {
                    None => swap.refund(params, &chain_client, &boltz).await,
                    Some(chain_swap) => chain_swap.refund(params, &chain_client, &boltz).await,
                }
                .unwrap();
                assert_script_path_refund(&refund, LOCKUP_SAT);
            }
        }
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    pub(crate) mod mock_boltz {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        use crate::swaps::boltz::BoltzApiClientV2;

        /// A Boltz served over HTTP that records the requests it was sent.
        pub(crate) struct MockBoltz {
            pub(crate) client: BoltzApiClientV2,
            requests: Arc<Mutex<Vec<String>>>,
        }

        impl MockBoltz {
            /// Answers every request with what `answer` returns for its
            /// method, path and body.
            pub(crate) fn answering(
                answer: impl Fn(&str, &str, &str) -> String + Send + 'static,
            ) -> Self {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let url = format!("http://{}", listener.local_addr().unwrap());
                let requests = Arc::new(Mutex::new(Vec::new()));
                let seen = requests.clone();
                std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        let mut stream = stream.unwrap();
                        let mut request = Vec::new();
                        let mut buffer = [0u8; 1024];
                        let (head, body) = loop {
                            let read = stream.read(&mut buffer).unwrap();
                            request.extend_from_slice(&buffer[..read]);
                            let text = String::from_utf8_lossy(&request).to_string();
                            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                                let length = head
                                    .lines()
                                    .find_map(|line| {
                                        line.to_ascii_lowercase()
                                            .strip_prefix("content-length:")
                                            .map(|length| length.trim().parse::<usize>().unwrap())
                                    })
                                    .unwrap_or(0);
                                if body.len() >= length || read == 0 {
                                    break (head.to_string(), body.to_string());
                                }
                            }
                        };
                        let request_line = head.lines().next().unwrap();
                        let mut parts = request_line.split(' ');
                        let (method, path) = (parts.next().unwrap(), parts.next().unwrap());
                        seen.lock().unwrap().push(format!("{method} {path} {body}"));
                        let answer = answer(method, path, &body);
                        write!(
                            stream,
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}",
                            answer.len()
                        )
                        .unwrap();
                    }
                });
                Self {
                    client: BoltzApiClientV2::new(url, Some(std::time::Duration::from_secs(5))),
                    requests,
                }
            }

            /// The requests so far, each as method, path and body.
            pub(crate) fn requests(&self) -> Vec<String> {
                self.requests.lock().unwrap().clone()
            }
        }
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod refused_before_boltz_is_contacted {
        use super::mock_boltz::MockBoltz;
        use super::*;
        use crate::network::Network;
        use crate::swaps::bitcoin::tests::TestInvoice;
        use crate::util::bolt12::tests as bolt12;

        fn boltz() -> MockBoltz {
            MockBoltz::answering(|_, _, _| "{}".to_string())
        }

        fn chain_client() -> ChainClient {
            bitcoin_client(&[], &[], 100).0
        }

        async fn create_submarine(invoice: String) -> Error {
            let boltz = boltz();
            let request = CreateSubmarineRequest {
                from: "BTC".to_string(),
                to: "BTC".to_string(),
                invoice,
                refund_public_key: public_key(&Keypair::new(&Secp256k1::new(), &mut thread_rng())),
                pair_hash: None,
                referral_id: None,
                webhook: None,
            };
            let fees = SubmarineFees {
                percentage: 0.0,
                miner_fees: 0,
            };
            let err = SubmarineSwap::create(&boltz.client, &chain_client(), request, &fees)
                .await
                .unwrap_err();
            assert!(boltz.requests().is_empty(), "{:?}", boltz.requests());
            err
        }

        #[macros::async_test]
        async fn submarine_swap_with_an_expired_invoice() {
            let preimage = Preimage::random();
            let hour = std::time::Duration::from_secs(3_600);
            let now = crate::util::invoice::unix_time();
            let bolt11 = TestInvoice {
                amount_msat: Some(LOCKUP_SAT * 1_000),
                created_at: now - 2 * hour,
                ..TestInvoice::of(&preimage)
            }
            .signed();
            let keys = bolt12::new_keys();
            let bolt12 = bolt12::invoice_for(
                &bolt12::offer_of(&keys, Network::Regtest),
                &keys,
                Network::Regtest,
                LOCKUP_SAT * 1_000,
                preimage.sha256.to_byte_array(),
                now - 3 * hour,
            );
            for invoice in [bolt11, bolt12] {
                assert_eq!(
                    create_submarine(invoice).await.message(),
                    "Invoice is expired"
                );
            }
        }

        #[macros::async_test]
        async fn submarine_swap_with_an_invoice_of_another_network() {
            let invoice = TestInvoice {
                currency: lightning_invoice::Currency::Bitcoin,
                amount_msat: Some(LOCKUP_SAT * 1_000),
                ..TestInvoice::of(&Preimage::random())
            }
            .signed();
            assert!(create_submarine(invoice)
                .await
                .message()
                .starts_with("Invoice is not for the network of the swap"));
        }

        #[macros::async_test]
        async fn reverse_swap_with_another_preimage() {
            let boltz = boltz();
            let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
            let fees = ReverseFees {
                percentage: 0.0,
                miner_fees: PairMinerFees {
                    lockup: 0,
                    claim: 0,
                },
            };
            let err = ReverseSwap::create(
                &boltz.client,
                &chain_client(),
                reverse_request(&fixture),
                &fees,
                &Preimage::random(),
            )
            .await
            .unwrap_err();
            assert_eq!(
                err.message(),
                "Preimage is not the one the swap was requested with"
            );
            assert!(boltz.requests().is_empty(), "{:?}", boltz.requests());
        }

        #[macros::async_test]
        async fn chain_swap_without_both_keys() {
            let key = public_key(&Keypair::new(&Secp256k1::new(), &mut thread_rng()));
            let fees = ChainFees {
                percentage: 0.0,
                miner_fees: ChainMinerFees {
                    server: 0,
                    user: PairMinerFees {
                        lockup: 0,
                        claim: 0,
                    },
                },
            };
            for (claim, refund, missing) in
                [(None, Some(key), "claim"), (Some(key), None, "refund")]
            {
                let boltz = boltz();
                let request = CreateChainRequest {
                    from: "BTC".to_string(),
                    to: "BTC".to_string(),
                    preimage_hash: Preimage::random().sha256,
                    claim_public_key: claim,
                    refund_public_key: refund,
                    user_lock_amount: Some(LOCKUP_SAT),
                    server_lock_amount: None,
                    pair_hash: None,
                    referral_id: None,
                    webhook: None,
                };
                let err = ChainSwap::create(&boltz.client, &chain_client(), request, &fees)
                    .await
                    .unwrap_err();
                assert_eq!(
                    err.message(),
                    format!("Chain swap request carries no {missing} public key")
                );
                assert!(boltz.requests().is_empty(), "{:?}", boltz.requests());
            }
        }
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod cooperative {
        use bitcoin::hex::DisplayHex;
        use secp256k1_musig::musig;
        use serde_json::json;

        use super::mock_boltz::MockBoltz;
        use super::*;
        use crate::swaps::bitcoin::tests::key_path_aggregate;
        use crate::util::secrets::rng_32b;

        /// The hash Boltz asks us to sign for its own claim.
        const BOLTZ_CLAIM_HASH: [u8; 32] = [0x42; 32];

        /// A chain swap restored with its claim side only, its lockup of
        /// `LOCKUP_SAT` seen confirmed, and a Boltz that holds the cooperative
        /// claim request until the chain reaches the timeout and then fails.
        async fn restored_claim_with_a_stalling_boltz(
            outputs: Outputs,
            options: TransactionOptions,
            preimage: Option<Preimage>,
            destination: &str,
        ) -> (Result<BtcLikeTransaction, Error>, Vec<String>) {
            let (claim, lockup) = one_sided_chain_fixtures();
            let entry = restore_entry(
                SwapRestoreType::Chain,
                Some(bitcoin_claim_details(&claim)),
                None,
            );
            let swap = ChainSwap::from_restore(
                &entry,
                Some(public_key(&claim.receiver_keys)),
                Some(public_key(&lockup.sender_keys)),
                REGTEST,
                REGTEST,
            )
            .unwrap();
            let tip = Arc::new(AtomicU32::new(100));
            let chain_client = ChainClient::new().with_bitcoin(MockBitcoin {
                outputs,
                tip: tip.clone(),
            });
            let server_lockup = swap.server_lockup(&chain_client, &options).await.unwrap();
            let boltz = MockBoltz::answering(move |_, _, _| {
                tip.store(TIMEOUT, Ordering::SeqCst);
                "{}".to_string()
            });
            let preimage = preimage.unwrap_or(claim.preimage.clone());
            let claimed = swap
                .claim(
                    &server_lockup,
                    ChainClaimParams {
                        claim_keys: &claim.receiver_keys,
                        refund_keys: None,
                        preimage: &preimage,
                        destination,
                        fee: Fee::Absolute(FEE_SAT),
                        options: &options,
                    },
                    &chain_client,
                    &boltz.client,
                )
                .await;
            (claimed, boltz.requests())
        }

        /// The script-path fallback of a restored chain swap reads the tip
        /// and the lockup again: Boltz can hold the cooperative request
        /// until the timeout passes.
        #[macros::async_test]
        async fn restored_chain_claim_falls_back_on_a_fresh_tip() {
            let unspent = || Outputs::Anywhere {
                confirmed: vec![LOCKUP_SAT],
                unconfirmed: vec![],
            };
            let default = TransactionOptions::default();

            let (claimed, requests) =
                restored_claim_with_a_stalling_boltz(unspent(), default.clone(), None, DESTINATION)
                    .await;
            let err = claimed.unwrap_err();
            assert!(
                matches!(err.preimage_sent_cause(), Error::LockupTimeoutReached),
                "{err:?}"
            );
            assert_eq!(requests.len(), 1);
            assert!(requests[0].starts_with("POST /swap/chain/restored/claim"));

            let late = default.clone().with_claim_after_timeout(true);
            let (claimed, _) =
                restored_claim_with_a_stalling_boltz(unspent(), late.clone(), None, DESTINATION)
                    .await;
            assert_script_path_claim(&claimed.unwrap(), LOCKUP_SAT);

            let (claimed, _) = restored_claim_with_a_stalling_boltz(
                Outputs::SpentInMempool,
                late,
                None,
                DESTINATION,
            )
            .await;
            let err = claimed.unwrap_err();
            assert!(
                matches!(err.preimage_sent_cause(), Error::LockupSpent),
                "{err:?}"
            );
        }

        /// A claim that fails on its own inputs fails before Boltz is
        /// contacted, and is not retried on the script path.
        #[macros::async_test]
        async fn restored_chain_claim_checks_its_inputs_before_boltz() {
            let unspent = || Outputs::Anywhere {
                confirmed: vec![LOCKUP_SAT],
                unconfirmed: vec![],
            };
            let default = TransactionOptions::default();

            let (claimed, requests) = restored_claim_with_a_stalling_boltz(
                unspent(),
                default.clone(),
                Some(Preimage::random()),
                DESTINATION,
            )
            .await;
            assert!(claimed
                .unwrap_err()
                .message()
                .starts_with("Preimage hashlock mismatch"));
            assert!(requests.is_empty());

            let mainnet = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
            for destination in ["not an address", mainnet] {
                let (claimed, requests) = restored_claim_with_a_stalling_boltz(
                    unspent(),
                    default.clone(),
                    None,
                    destination,
                )
                .await;
                assert!(claimed.is_err());
                assert!(requests.is_empty());
            }
        }

        fn new_keys() -> Keypair {
            Keypair::new(&Secp256k1::new(), &mut thread_rng())
        }

        fn musig_keys(keys: &Keypair) -> secp256k1_musig::Keypair {
            secp256k1_musig::Keypair::from_secret_bytes(keys.secret_bytes()).unwrap()
        }

        fn nonce_pair(
            aggregate: &musig::KeyAggCache,
            keys: &Keypair,
            message: &[u8; 32],
        ) -> (musig::SecretNonce, musig::PublicNonce) {
            let keys = musig_keys(keys);
            musig::new_nonce_pair(
                musig::SessionSecretRand::assume_uniformly_random(rng_32b()),
                Some(aggregate),
                Some(keys.secret_key()),
                keys.public_key(),
                Some(message),
                None,
            )
        }

        /// What is wrong with a partial signature Boltz returns.
        #[derive(Clone, Copy, Debug)]
        enum Flaw {
            OtherKey,
            OtherMessage,
        }

        /// Boltz's answer to a request to co-sign `message`: a well-formed
        /// nonce and partial signature over our nonce in `to_sign`.
        fn co_sign(
            aggregate: &musig::KeyAggCache,
            boltz_keys: &Keypair,
            to_sign: &Value,
            message: [u8; 32],
            flaw: Option<Flaw>,
        ) -> String {
            let keys = match flaw {
                Some(Flaw::OtherKey) => new_keys(),
                _ => *boltz_keys,
            };
            let message = match flaw {
                Some(Flaw::OtherMessage) => [1; 32],
                _ => message,
            };
            let our_nonce =
                musig::PublicNonce::from_str(to_sign["pubNonce"].as_str().unwrap()).unwrap();
            let (secret_nonce, nonce) = nonce_pair(aggregate, &keys, &message);
            let nonces = musig::AggregatedNonce::new(&[&nonce, &our_nonce]);
            let signature = musig::Session::new(aggregate, nonces, &message).partial_sign(
                secret_nonce,
                &musig_keys(&keys),
                aggregate,
            );
            json!({
                "pubNonce": nonce.serialize().to_lower_hex_string(),
                "partialSignature": signature.serialize().to_lower_hex_string(),
            })
            .to_string()
        }

        /// The key path sighash of the single input of the transaction in
        /// `to_sign`, which spends `lockup`.
        fn bitcoin_sighash(to_sign: &Value, lockup: &bitcoin::TxOut) -> [u8; 32] {
            let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(
                to_sign["transaction"].as_str().unwrap(),
            )
            .unwrap();
            bitcoin::sighash::SighashCache::new(tx)
                .taproot_key_spend_signature_hash(
                    0,
                    &bitcoin::sighash::Prevouts::All(&[lockup]),
                    bitcoin::TapSighashType::Default,
                )
                .unwrap()
                .to_byte_array()
        }

        /// Liquid counterpart of [`bitcoin_sighash`].
        fn liquid_sighash(to_sign: &Value, lockup: &elements::TxOut) -> [u8; 32] {
            let tx = hex::decode(to_sign["transaction"].as_str().unwrap()).unwrap();
            let tx: elements::Transaction = elements::encode::deserialize(&tx).unwrap();
            elements::sighash::SighashCache::new(&tx)
                .taproot_key_spend_signature_hash(
                    0,
                    &elements::sighash::Prevouts::All(&[lockup]),
                    elements::SchnorrSighashType::Default,
                    elements::BlockHash::from_byte_array([0; 32]),
                )
                .unwrap()
                .to_byte_array()
        }

        fn bitcoin_lockup(script: &BtcSwapScript) -> bitcoin::TxOut {
            output_paying(script_pubkey(script), 0, LOCKUP_SAT).1
        }

        struct LiquidParties {
            script: LBtcSwapScript,
            receiver_keys: Keypair,
            sender_keys: Keypair,
            preimage: Preimage,
            lockup: elements::TxOut,
            destination: String,
        }

        impl LiquidParties {
            fn new(swap_type: SwapType) -> Self {
                let secp = elements::secp256k1_zkp::Secp256k1::new();
                let (receiver_keys, sender_keys) = (new_keys(), new_keys());
                let preimage = Preimage::random();
                let script = LBtcSwapScript {
                    swap_type,
                    side: None,
                    funding_addrs: None,
                    hashlock: preimage.hash160,
                    receiver_pubkey: public_key(&receiver_keys),
                    locktime: elements::LockTime::from_consensus(TIMEOUT),
                    sender_pubkey: public_key(&sender_keys),
                    blinding_key: elements::secp256k1_zkp::Keypair::new(&secp, &mut thread_rng()),
                };
                let lockup = liquid_fixtures::blinded_output(
                    &script
                        .to_address(LiquidChain::Liquid)
                        .unwrap()
                        .script_pubkey(),
                    LiquidChain::Liquid.bitcoin(),
                    LOCKUP_SAT,
                    script.blinding_key.public_key(),
                );
                Self {
                    script,
                    receiver_keys,
                    sender_keys,
                    preimage,
                    lockup,
                    destination: liquid_fixtures::confidential_address(&secp).0.to_string(),
                }
            }

            fn client(&self) -> ChainClient {
                ChainClient::new().with_liquid(MockLiquid {
                    utxo: Some((elements::OutPoint::default(), self.lockup.clone())),
                    status: LockupStatus::Confirmed,
                    tip: 100,
                    tx: None,
                    spent_in_mempool: false,
                })
            }

            /// A Boltz with `boltz_keys` that co-signs spends of the lockup.
            fn boltz(&self, boltz_keys: Keypair, flaw: Option<Flaw>) -> MockBoltz {
                let aggregate = liquid_fixtures::key_path_aggregate(&self.script);
                let lockup = self.lockup.clone();
                MockBoltz::answering(move |_, _, body| {
                    let to_sign = serde_json::from_str(body).unwrap();
                    let message = liquid_sighash(&to_sign, &lockup);
                    co_sign(&aggregate, &boltz_keys, &to_sign, message, flaw)
                })
            }
        }

        /// A Boltz with `boltz_keys` that co-signs spends of the lockup of
        /// `script`.
        fn bitcoin_boltz(
            script: &BtcSwapScript,
            boltz_keys: Keypair,
            flaw: Option<Flaw>,
        ) -> MockBoltz {
            let aggregate = key_path_aggregate(script);
            let lockup = bitcoin_lockup(script);
            MockBoltz::answering(move |_, _, body| {
                let to_sign = serde_json::from_str(body).unwrap();
                let message = bitcoin_sighash(&to_sign, &lockup);
                co_sign(&aggregate, &boltz_keys, &to_sign, message, flaw)
            })
        }

        fn assert_one_post(boltz: &MockBoltz, path: &str) {
            let requests = boltz.requests();
            assert_eq!(requests.len(), 1, "{requests:?}");
            assert!(
                requests[0].starts_with(&format!("POST {path} ")),
                "{requests:?}"
            );
        }

        const FLAWS: [Flaw; 2] = [Flaw::OtherKey, Flaw::OtherMessage];
        const BITCOIN_REFUSAL: &str = "Invalid partial-sig received from Boltz";
        const LIQUID_REFUSAL: &str = "Unable to verify Partial Signature";

        #[macros::async_test]
        async fn bitcoin_claim_needs_a_valid_partial_signature_of_boltz() {
            let (swap, fixture) = reverse_swap();
            let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
            let options = TransactionOptions::default();
            let lockup = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await
                .unwrap();
            let params = claim_params(&fixture, &options);

            for flaw in FLAWS {
                let boltz = bitcoin_boltz(&fixture.script, fixture.sender_keys, Some(flaw));
                let error = swap
                    .claim(&lockup, params, &chain_client, &boltz.client)
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.preimage_sent_cause().message(),
                    BITCOIN_REFUSAL,
                    "{flaw:?}"
                );
                assert_one_post(&boltz, "/swap/reverse/swap/claim");
            }

            let boltz = bitcoin_boltz(&fixture.script, fixture.sender_keys, None);
            let tx = swap
                .claim(&lockup, params, &chain_client, &boltz.client)
                .await
                .unwrap();
            assert_eq!(tx.as_bitcoin().unwrap().input[0].witness.len(), 1);
            assert_one_post(&boltz, "/swap/reverse/swap/claim");
        }

        #[macros::async_test]
        async fn bitcoin_refund_needs_a_valid_partial_signature_of_boltz() {
            let fixture = bitcoin_fixture(SwapType::Submarine, None);
            let swap = SubmarineSwap::from_script(
                SwapScript::from_bitcoin(fixture.script.clone()),
                "swap",
            )
            .unwrap();
            let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
            let options = TransactionOptions::default();
            let params = RefundParams {
                keys: &fixture.sender_keys,
                destination: DESTINATION,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };

            for flaw in FLAWS {
                let boltz = bitcoin_boltz(&fixture.script, fixture.receiver_keys, Some(flaw));
                let error = swap
                    .refund(params, &chain_client, &boltz.client)
                    .await
                    .unwrap_err();
                assert_eq!(error.message(), BITCOIN_REFUSAL, "{flaw:?}");
                assert_one_post(&boltz, "/swap/submarine/swap/refund");
            }

            let boltz = bitcoin_boltz(&fixture.script, fixture.receiver_keys, None);
            let tx = swap
                .refund(params, &chain_client, &boltz.client)
                .await
                .unwrap();
            assert_eq!(tx.as_bitcoin().unwrap().input[0].witness.len(), 1);
            assert_one_post(&boltz, "/swap/submarine/swap/refund");
        }

        #[macros::async_test]
        async fn liquid_claim_needs_a_valid_partial_signature_of_boltz() {
            let parties = LiquidParties::new(SwapType::ReverseSubmarine);
            let swap =
                ReverseSwap::from_script(SwapScript::from_liquid(parties.script.clone()), "swap")
                    .unwrap();
            let chain_client = parties.client();
            let options = TransactionOptions::default();
            let lockup = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await
                .unwrap();
            let params = ClaimParams {
                keys: &parties.receiver_keys,
                preimage: &parties.preimage,
                destination: &parties.destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };

            for flaw in FLAWS {
                let boltz = parties.boltz(parties.sender_keys, Some(flaw));
                let error = swap
                    .claim(&lockup, params, &chain_client, &boltz.client)
                    .await
                    .unwrap_err();
                assert_eq!(
                    error.preimage_sent_cause().message(),
                    LIQUID_REFUSAL,
                    "{flaw:?}"
                );
                assert_one_post(&boltz, "/swap/reverse/swap/claim");
            }

            let boltz = parties.boltz(parties.sender_keys, None);
            let tx = swap
                .claim(&lockup, params, &chain_client, &boltz.client)
                .await
                .unwrap();
            let witness = &tx.as_liquid().unwrap().input[0].witness.script_witness;
            assert_eq!(witness.len(), 1);
            assert_one_post(&boltz, "/swap/reverse/swap/claim");
        }

        #[macros::async_test]
        async fn liquid_refund_needs_a_valid_partial_signature_of_boltz() {
            let parties = LiquidParties::new(SwapType::Submarine);
            let swap =
                SubmarineSwap::from_script(SwapScript::from_liquid(parties.script.clone()), "swap")
                    .unwrap();
            let chain_client = parties.client();
            let options = TransactionOptions::default();
            let params = RefundParams {
                keys: &parties.sender_keys,
                destination: &parties.destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };

            for flaw in FLAWS {
                let boltz = parties.boltz(parties.receiver_keys, Some(flaw));
                let error = swap
                    .refund(params, &chain_client, &boltz.client)
                    .await
                    .unwrap_err();
                assert_eq!(error.message(), LIQUID_REFUSAL, "{flaw:?}");
                assert_one_post(&boltz, "/swap/submarine/swap/refund");
            }

            let boltz = parties.boltz(parties.receiver_keys, None);
            let tx = swap
                .refund(params, &chain_client, &boltz.client)
                .await
                .unwrap();
            let witness = &tx.as_liquid().unwrap().input[0].witness.script_witness;
            assert_eq!(witness.len(), 1);
            assert_one_post(&boltz, "/swap/submarine/swap/refund");
        }

        /// What Boltz presents to have its own claim co-signed, and the nonce
        /// in it.
        fn boltz_claim(
            aggregate: &musig::KeyAggCache,
            boltz_keys: &Keypair,
            presented_key: PublicKey,
            preimage: &Preimage,
        ) -> (Value, musig::PublicNonce) {
            let (_, nonce) = nonce_pair(aggregate, boltz_keys, &BOLTZ_CLAIM_HASH);
            let details = json!({
                "preimage": preimage.bytes.unwrap().to_lower_hex_string(),
                "pubNonce": nonce.serialize().to_lower_hex_string(),
                "publicKey": presented_key.to_string(),
                "transactionHash": BOLTZ_CLAIM_HASH.to_lower_hex_string(),
            });
            (details, nonce)
        }

        /// Asserts that `signature`, as sent to Boltz, is the half of `keys`
        /// in the signature of Boltz's claim.
        fn assert_signs_the_boltz_claim(
            signature: &Value,
            aggregate: &musig::KeyAggCache,
            keys: &Keypair,
            boltz_nonce: musig::PublicNonce,
        ) {
            let nonce =
                musig::PublicNonce::from_str(signature["pubNonce"].as_str().unwrap()).unwrap();
            let partial_signature =
                musig::PartialSignature::from_str(signature["partialSignature"].as_str().unwrap())
                    .unwrap();
            let nonces = musig::AggregatedNonce::new(&[&boltz_nonce, &nonce]);
            assert!(
                musig::Session::new(aggregate, nonces, &BOLTZ_CLAIM_HASH).partial_verify(
                    aggregate,
                    &partial_signature,
                    &nonce,
                    musig_keys(keys).public_key(),
                )
            );
        }

        #[macros::async_test]
        async fn submarine_claim_is_signed_only_against_proof_of_payment() {
            const GET_CLAIM: &str = "GET /swap/submarine/swap/claim ";
            const POST_CLAIM: &str = "POST /swap/submarine/swap/claim ";

            let bitcoin = bitcoin_fixture(SwapType::Submarine, None);
            let liquid = LiquidParties::new(SwapType::Submarine);
            for (script, aggregate, preimage, keys, boltz_keys) in [
                (
                    SwapScript::from_bitcoin(bitcoin.script.clone()),
                    key_path_aggregate(&bitcoin.script),
                    &bitcoin.preimage,
                    &bitcoin.sender_keys,
                    &bitcoin.receiver_keys,
                ),
                (
                    SwapScript::from_liquid(liquid.script.clone()),
                    liquid_fixtures::key_path_aggregate(&liquid.script),
                    &liquid.preimage,
                    &liquid.sender_keys,
                    &liquid.receiver_keys,
                ),
            ] {
                let swap = SubmarineSwap::from_script(script, "swap").unwrap();
                let other = Preimage::random();
                let other_key = public_key(&new_keys());
                let boltz_key = public_key(boltz_keys);
                let amount = Some(LOCKUP_SAT * 1_000);
                let invoice = test_invoice(preimage, amount);
                let other_invoice = test_invoice(&other, amount);
                let not_paid = "Preimage does not match invoice payment hash".to_string();

                for (invoice, presented, presented_key, message) in [
                    (&invoice, &other, boltz_key, not_paid.clone()),
                    (&other_invoice, preimage, boltz_key, not_paid),
                    (
                        &other_invoice,
                        &other,
                        boltz_key,
                        format!(
                            "Preimage hashlock mismatch: {},{}",
                            other.hash160, preimage.hash160
                        ),
                    ),
                    (
                        &invoice,
                        preimage,
                        other_key,
                        format!(
                            "Cooperative counterparty public key mismatch: {other_key},{boltz_key}"
                        ),
                    ),
                ] {
                    let (details, _) =
                        boltz_claim(&aggregate, boltz_keys, presented_key, presented);
                    let boltz = MockBoltz::answering(move |_, _, _| details.to_string());
                    let error = swap
                        .cooperative_claim(keys, invoice, &boltz.client)
                        .await
                        .unwrap_err();
                    assert_eq!(error.message(), message);
                    assert_eq!(boltz.requests(), [GET_CLAIM]);
                }

                let (details, nonce) = boltz_claim(&aggregate, boltz_keys, boltz_key, preimage);
                let boltz = MockBoltz::answering(move |method, _, _| match method {
                    "GET" => details.to_string(),
                    _ => "{}".to_string(),
                });
                swap.cooperative_claim(keys, &invoice, &boltz.client)
                    .await
                    .unwrap();
                let requests = boltz.requests();
                assert_eq!(requests.len(), 2, "{requests:?}");
                assert_eq!(requests[0], GET_CLAIM);
                let signature =
                    serde_json::from_str(requests[1].strip_prefix(POST_CLAIM).unwrap()).unwrap();
                assert_signs_the_boltz_claim(&signature, &aggregate, keys, nonce);
            }
        }

        const GET_CHAIN_CLAIM: &str = "GET /swap/chain/swap/claim ";
        const POST_CHAIN_CLAIM: &str = "POST /swap/chain/swap/claim ";

        #[macros::async_test]
        async fn chain_claim_wires_the_refund_keys() {
            let (swap, lockup_side, claim_side) = chain_swap();
            let (chain_client, tip) = bitcoin_client(&[LOCKUP_SAT], &[], TIMEOUT - 50);
            let options = TransactionOptions::default();
            let params = ChainClaimParams {
                claim_keys: &claim_side.receiver_keys,
                refund_keys: Some(&lockup_side.sender_keys),
                preimage: &claim_side.preimage,
                destination: DESTINATION,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };
            let lockup = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await
                .unwrap();

            let lockup_aggregate = key_path_aggregate(&lockup_side.script);
            let (details, boltz_nonce) = boltz_claim(
                &lockup_aggregate,
                &lockup_side.receiver_keys,
                public_key(&lockup_side.receiver_keys),
                &claim_side.preimage,
            );
            let claim_aggregate = key_path_aggregate(&claim_side.script);
            let boltz_keys = claim_side.sender_keys;
            let server_lockup = bitcoin_lockup(&claim_side.script);
            let boltz = MockBoltz::answering(move |method, _, body| match method {
                "GET" => details.to_string(),
                _ => {
                    let to_sign = &serde_json::from_str::<Value>(body).unwrap()["toSign"];
                    let message = bitcoin_sighash(to_sign, &server_lockup);
                    co_sign(&claim_aggregate, &boltz_keys, to_sign, message, None)
                }
            });

            let tx = swap
                .claim(&lockup, params, &chain_client, &boltz.client)
                .await
                .unwrap();
            assert_eq!(tx.as_bitcoin().unwrap().input[0].witness.len(), 1);
            let requests = boltz.requests();
            assert_eq!(requests.len(), 2, "{requests:?}");
            assert_eq!(requests[0], GET_CHAIN_CLAIM);
            let posted: Value =
                serde_json::from_str(requests[1].strip_prefix(POST_CHAIN_CLAIM).unwrap()).unwrap();
            assert_eq!(
                posted["preimage"],
                claim_side.preimage.bytes.unwrap().to_lower_hex_string()
            );
            assert_signs_the_boltz_claim(
                &posted["signature"],
                &lockup_aggregate,
                &lockup_side.sender_keys,
                boltz_nonce,
            );

            tip.store(TIMEOUT - 3, Ordering::SeqCst);
            let tx = swap
                .claim(&lockup, params, &chain_client, &boltz.client)
                .await
                .unwrap();
            assert_script_path_claim(&tx, LOCKUP_SAT);

            tip.store(TIMEOUT - 50, Ordering::SeqCst);
            let not_cooperative = script_path();
            let params = ChainClaimParams {
                options: &not_cooperative,
                ..params
            };
            let tx = swap
                .claim(&lockup, params, &chain_client, &boltz.client)
                .await
                .unwrap();
            assert_script_path_claim(&tx, LOCKUP_SAT);
            assert_eq!(boltz.requests().len(), 2);
        }

        #[macros::async_test]
        async fn chain_claim_failing_after_the_preimage_went_out_says_so() {
            let (swap, lockup_side, claim_side) = chain_swap();
            let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
            let options = TransactionOptions::default();
            let lockup = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await
                .unwrap();
            let (details, _) = boltz_claim(
                &key_path_aggregate(&lockup_side.script),
                &lockup_side.receiver_keys,
                public_key(&lockup_side.receiver_keys),
                &claim_side.preimage,
            );
            let boltz = MockBoltz::answering(move |method, _, _| match method {
                "GET" => details.to_string(),
                _ => "{}".to_string(),
            });
            let error = swap
                .claim(
                    &lockup,
                    ChainClaimParams {
                        claim_keys: &claim_side.receiver_keys,
                        refund_keys: Some(&lockup_side.sender_keys),
                        preimage: &claim_side.preimage,
                        destination: DESTINATION,
                        fee: Fee::Absolute(FEE_SAT),
                        options: &options,
                    },
                    &chain_client,
                    &boltz.client,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(error.preimage_sent_cause(), Error::JSON(_)),
                "{error:?}"
            );
            let requests = boltz.requests();
            assert_eq!(requests.len(), 2, "{requests:?}");
            assert!(requests[1].starts_with(POST_CHAIN_CLAIM));
        }

        #[macros::async_test]
        async fn chain_claim_reveals_nothing_to_an_unexpected_counterparty() {
            let (swap, lockup_side, claim_side) = chain_swap();
            let (chain_client, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
            let options = TransactionOptions::default();
            let lockup = swap
                .verify_server_lockup(&chain_client, LOCKUP_SAT, &options)
                .await
                .unwrap();

            let presented_key = public_key(&new_keys());
            let (details, _) = boltz_claim(
                &key_path_aggregate(&lockup_side.script),
                &lockup_side.receiver_keys,
                presented_key,
                &claim_side.preimage,
            );
            let boltz = MockBoltz::answering(move |_, _, _| details.to_string());
            let error = swap
                .claim(
                    &lockup,
                    ChainClaimParams {
                        claim_keys: &claim_side.receiver_keys,
                        refund_keys: Some(&lockup_side.sender_keys),
                        preimage: &claim_side.preimage,
                        destination: DESTINATION,
                        fee: Fee::Absolute(FEE_SAT),
                        options: &options,
                    },
                    &chain_client,
                    &boltz.client,
                )
                .await
                .unwrap_err();
            assert_eq!(
                error.message(),
                format!(
                    "Cooperative counterparty public key mismatch: {presented_key},{}",
                    lockup_side.script.receiver_pubkey
                )
            );
            assert_eq!(boltz.requests(), [GET_CHAIN_CLAIM]);
        }

        fn serving_lockup_tx(id: String, hex: String) -> MockBoltz {
            MockBoltz::answering(move |_, _, _| json!({ "id": id, "hex": hex }).to_string())
        }

        #[macros::async_test]
        async fn bitcoin_refund_needs_the_lockup_boltz_names() {
            let fixture = bitcoin_fixture(SwapType::Submarine, None);
            let swap = SubmarineSwap::from_script(
                SwapScript::from_bitcoin(fixture.script.clone()),
                "swap",
            )
            .unwrap();
            let tx = lockup_tx(bitcoin_lockup(&fixture.script));
            let txid = tx.compute_txid();
            let hex = bitcoin::consensus::encode::serialize_hex(&tx);
            let chain_client = ChainClient::new().with_bitcoin(MockBitcoin {
                outputs: Outputs::OnlyTx(tx),
                tip: Arc::new(AtomicU32::new(100)),
            });
            let options = script_path();
            let params = RefundParams {
                keys: &fixture.sender_keys,
                destination: DESTINATION,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };

            let named = bitcoin::Txid::from_byte_array([9; 32]);
            let boltz = serving_lockup_tx(named.to_string(), hex.clone());
            let error = swap
                .refund(params, &chain_client, &boltz.client)
                .await
                .unwrap_err();
            assert_eq!(
                error.message(),
                format!("Lockup transaction ID mismatch: {txid},{named}")
            );

            let boltz = serving_lockup_tx(txid.to_string(), hex);
            let refund = swap
                .refund(params, &chain_client, &boltz.client)
                .await
                .unwrap();
            assert_script_path_refund(&refund, LOCKUP_SAT);
            assert_eq!(
                refund.as_bitcoin().unwrap().input[0].previous_output.txid,
                txid
            );
        }

        #[macros::async_test]
        async fn liquid_refund_needs_the_lockup_boltz_names() {
            let parties = LiquidParties::new(SwapType::Submarine);
            let swap =
                SubmarineSwap::from_script(SwapScript::from_liquid(parties.script.clone()), "swap")
                    .unwrap();
            let tx = elements::Transaction {
                version: 2,
                lock_time: elements::LockTime::ZERO,
                input: vec![elements::TxIn::default()],
                output: vec![parties.lockup.clone()],
            };
            let txid = tx.txid();
            let hex = elements::encode::serialize_hex(&tx);
            let chain_client = ChainClient::new().with_liquid(MockLiquid {
                utxo: None,
                status: LockupStatus::Confirmed,
                tip: 100,
                tx: Some(tx),
                spent_in_mempool: false,
            });
            let options = script_path();
            let params = RefundParams {
                keys: &parties.sender_keys,
                destination: &parties.destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            };

            let named = elements::Txid::from_byte_array([9; 32]);
            let boltz = serving_lockup_tx(named.to_string(), hex.clone());
            let error = swap
                .refund(params, &chain_client, &boltz.client)
                .await
                .unwrap_err();
            assert_eq!(
                error.message(),
                format!("Lockup transaction ID mismatch: {txid},{named}")
            );

            let boltz = serving_lockup_tx(txid.to_string(), hex);
            let refund = swap
                .refund(params, &chain_client, &boltz.client)
                .await
                .unwrap();
            let refund = refund.as_liquid().unwrap();
            assert_eq!(refund.input[0].previous_output.txid, txid);
            assert_eq!(refund.input[0].witness.script_witness.len(), 3);
        }
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod quote {
        use super::mock_boltz::MockBoltz;
        use super::*;

        /// A Boltz that answers every `GET` with `quote` and every `POST`
        /// with an empty object.
        fn quoting(quote: u64) -> MockBoltz {
            MockBoltz::answering(move |method, _, _| match method {
                "GET" => format!("{{\"amount\":{quote}}}"),
                _ => "{}".to_string(),
            })
        }

        const LOCKED_SAT: u64 = 60_000;
        const GET_QUOTE: &str = "GET /swap/chain/swap/quote ";

        fn fees() -> ChainFees {
            ChainFees {
                percentage: 0.25,
                miner_fees: ChainMinerFees {
                    server: 178,
                    user: PairMinerFees {
                        lockup: 0,
                        claim: 0,
                    },
                },
            }
        }

        fn fair_quote() -> u64 {
            fees().server_lock_amount(LOCKED_SAT).unwrap()
        }

        #[macros::async_test]
        async fn quote_at_the_bound_is_accepted() {
            let (swap, ..) = chain_swap();
            let (chain_client, _) = bitcoin_client(&[], &[LOCKED_SAT], 100);

            for quote in [fair_quote(), fair_quote() - 1, fair_quote() + 500] {
                let boltz = quoting(quote);
                let accepted = swap
                    .accept_quote(&boltz.client, &chain_client, &fees())
                    .await
                    .unwrap();
                assert_eq!(accepted, quote);
                assert_eq!(
                    boltz.requests(),
                    [
                        GET_QUOTE.to_string(),
                        format!("POST /swap/chain/swap/quote {{\"amount\":{quote}}}"),
                    ]
                );
            }
        }

        #[macros::async_test]
        async fn quote_below_the_bound_is_refused_and_not_posted() {
            let (swap, ..) = chain_swap();
            let (chain_client, _) = bitcoin_client(&[LOCKED_SAT], &[], 100);

            for (quote, message) in [
                (
                    fair_quote() - 2,
                    "Quote is below the locked amount minus fees",
                ),
                (1, "Quote is below the locked amount minus fees"),
                (0, "Quote is zero"),
            ] {
                let boltz = quoting(quote);
                let error = swap
                    .accept_quote(&boltz.client, &chain_client, &fees())
                    .await
                    .unwrap_err();
                assert!(error.message().starts_with(message), "{error:?}");
                assert_eq!(boltz.requests(), [GET_QUOTE.to_string()]);
            }
        }

        #[macros::async_test]
        async fn quote_is_measured_against_the_largest_own_lockup_output() {
            let (swap, ..) = chain_swap();
            let (chain_client, _) = bitcoin_client(&[10_000], &[LOCKED_SAT], 100);

            let boltz = quoting(fees().server_lock_amount(10_000).unwrap());
            let error = swap
                .accept_quote(&boltz.client, &chain_client, &fees())
                .await
                .unwrap_err();
            assert!(error
                .message()
                .starts_with("Quote is below the locked amount minus fees"));
            assert_eq!(boltz.requests(), [GET_QUOTE.to_string()]);
        }

        #[macros::async_test]
        async fn quote_needs_a_visible_lockup_and_sane_fees() {
            let (swap, ..) = chain_swap();
            let boltz = quoting(fair_quote());

            let (no_lockup, _) = bitcoin_client(&[], &[], 100);
            let error = swap
                .accept_quote(&boltz.client, &no_lockup, &fees())
                .await
                .unwrap_err();
            assert!(matches!(error, Error::LockupNotVisible), "{error:?}");
            assert!(boltz.requests().is_empty());

            let (chain_client, _) = bitcoin_client(&[LOCKED_SAT], &[], 100);
            let mut overflowing = fees();
            overflowing.miner_fees.server = u64::MAX;
            let mut not_a_number = fees();
            not_a_number.percentage = f64::NAN;
            for fees in [overflowing, not_a_number] {
                let boltz = quoting(fair_quote());
                assert!(swap
                    .accept_quote(&boltz.client, &chain_client, &fees)
                    .await
                    .is_err());
                assert_eq!(boltz.requests(), [GET_QUOTE.to_string()]);
            }
        }
    }

    #[macros::async_test_all]
    async fn direct_payment_is_bound_to_the_requested_address_and_an_amount() {
        let (swap, _) = reverse_swap();
        let swap = ReverseSwap {
            requested_address: Some("el1requested".to_string()),
            ..swap
        };
        let chain_client = ChainClient::new();
        let options = TransactionOptions::default();
        let txid = bitcoin::Txid::all_zeros().to_string();

        let error = swap
            .verify_direct_payment(&chain_client, &txid, "el1other", None, 1_000, &options)
            .await
            .unwrap_err();
        assert_eq!(
            error.message(),
            "Address is not the address this swap was requested with"
        );
        let error = swap
            .verify_direct_payment(&chain_client, &txid, "el1requested", None, 0, &options)
            .await
            .unwrap_err();
        assert_eq!(
            error.message(),
            "Expected direct payment amount has to be above zero"
        );
        let error = swap
            .verify_direct_payment(&chain_client, &txid, "el1requested", None, 1_000, &options)
            .await
            .unwrap_err();
        assert_eq!(error.message(), "Expected Liquid client");
    }

    #[macros::test_all]
    fn from_script_checks_the_swap_type() {
        let reverse = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let submarine = bitcoin_fixture(SwapType::Submarine, None);
        let (_, lockup_side, claim_side) = chain_swap();
        let script = |fixture: &BitcoinFixture| SwapScript::from_bitcoin(fixture.script.clone());

        assert!(ReverseSwap::from_script(script(&submarine), "swap").is_err());
        assert!(ReverseSwap::from_script(script(&claim_side), "swap").is_err());
        assert!(SubmarineSwap::from_script(script(&reverse), "swap").is_err());
        assert!(ChainSwap::from_script(script(&claim_side), script(&lockup_side), "swap").is_err());
        let sided_reverse = |side| {
            bitcoin_fixture_with_preimage(
                SwapType::ReverseSubmarine,
                Some(side),
                claim_side.preimage.clone(),
            )
        };
        for (lockup, claim) in [
            (&sided_reverse(Side::Lockup), &claim_side),
            (&lockup_side, &sided_reverse(Side::Claim)),
        ] {
            let err = ChainSwap::from_script(script(lockup), script(claim), "swap").unwrap_err();
            assert_eq!(
                err.message(),
                "Swap script is of a ReverseSubmarine swap, not of a Chain swap"
            );
        }
        let unrelated = bitcoin_fixture(SwapType::Chain, Some(Side::Claim));
        assert!(ChainSwap::from_script(script(&lockup_side), script(&unrelated), "swap").is_err());
    }

    fn reverse_request(fixture: &BitcoinFixture) -> CreateReverseRequest {
        CreateReverseRequest {
            from: "BTC".to_string(),
            to: "BTC".to_string(),
            claim_public_key: public_key(&fixture.receiver_keys),
            invoice: None,
            invoice_amount: Some(LOCKUP_SAT),
            preimage_hash: Some(fixture.preimage.sha256),
            description: None,
            description_hash: None,
            address: None,
            address_signature: None,
            referral_id: None,
            webhook: None,
        }
    }

    fn reverse_response(fixture: &BitcoinFixture, onchain_amount: u64) -> CreateReverseResponse {
        CreateReverseResponse {
            id: "created".to_string(),
            invoice: Some(test_invoice(&fixture.preimage, Some(LOCKUP_SAT * 1_000))),
            swap_tree: swap_tree(&fixture.script),
            lockup_address: fixture
                .script
                .to_address(BitcoinChain::BitcoinRegtest)
                .unwrap()
                .to_string(),
            refund_public_key: public_key(&fixture.sender_keys),
            timeout_block_height: TIMEOUT,
            onchain_amount,
            blinding_key: None,
        }
    }

    #[macros::async_test_all]
    async fn created_reverse_swap_checks_amounts_timeout_keys_and_routing_hint() {
        let fixture = bitcoin_fixture(SwapType::ReverseSubmarine, None);
        let request = reverse_request(&fixture);
        let fees = ReverseFees {
            percentage: 0.5,
            miner_fees: PairMinerFees {
                lockup: 500,
                claim: 0,
            },
        };
        let create = |request: &CreateReverseRequest,
                      response: CreateReverseResponse,
                      preimage: &Preimage,
                      tip: u32| {
            ReverseSwap::from_response(request, response, &fees, preimage, REGTEST, tip)
        };

        let swap = create(
            &request,
            reverse_response(&fixture, 99_000),
            &fixture.preimage,
            100,
        )
        .unwrap();
        assert_eq!(swap.id(), "created");
        assert!(swap.invoice().is_some());
        assert_eq!(swap.response().unwrap().onchain_amount, 99_000);

        let (chain_client, _) = bitcoin_client(&[99_000], &[], 100);
        let options = script_path();
        assert!(swap.server_lockup(&chain_client, &options).await.is_err());
        let lockup = swap
            .verify_server_lockup(&chain_client, 99_000, &options)
            .await
            .unwrap();
        let tx = swap
            .claim(
                &lockup,
                claim_params(&fixture, &options),
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, 99_000);

        let err = create(
            &request,
            reverse_response(&fixture, 98_998),
            &fixture.preimage,
            100,
        )
        .unwrap_err();
        assert!(err.message().starts_with("Onchain amount is below"));

        let err = create(
            &request,
            reverse_response(&fixture, 99_000),
            &fixture.preimage,
            TIMEOUT - 35,
        )
        .unwrap_err();
        assert!(err.message().starts_with("Timeout too close"));

        let mut without_invoice = reverse_response(&fixture, 99_000);
        without_invoice.invoice = None;
        let err = create(&request, without_invoice, &fixture.preimage, 100).unwrap_err();
        assert_eq!(err.message(), "Reverse swap response carries no invoice");

        let other = bitcoin_fixture_with_preimage(
            SwapType::ReverseSubmarine,
            None,
            fixture.preimage.clone(),
        );
        let err = create(
            &request,
            reverse_response(&other, 99_000),
            &fixture.preimage,
            100,
        )
        .unwrap_err();
        assert!(err.message().starts_with("Taproot construction Failed"));

        let mut with_signature = request.clone();
        with_signature.address_signature = Some("00".to_string());
        let err = create(
            &with_signature,
            reverse_response(&fixture, 99_000),
            &fixture.preimage,
            100,
        )
        .unwrap_err();
        assert_eq!(err.message(), "Invoice is missing the magic routing hint");

        let ours = fixture.receiver_keys.public_key();
        let boltz = fixture.sender_keys.public_key();
        let with_hints = |hint_keys: &[bitcoin::secp256k1::PublicKey]| {
            let mut response = reverse_response(&fixture, 99_000);
            response.invoice = Some(test_invoice_with_hints(
                &fixture.preimage,
                Some(LOCKUP_SAT * 1_000),
                hint_keys,
            ));
            response
        };

        create(&with_signature, with_hints(&[ours]), &fixture.preimage, 100).unwrap();
        for foreign in [vec![boltz], vec![ours, boltz], vec![boltz, ours]] {
            let err = create(
                &with_signature,
                with_hints(&foreign),
                &fixture.preimage,
                100,
            )
            .unwrap_err();
            assert!(
                err.message().starts_with("Magic routing hint key mismatch"),
                "{err:?}"
            );
        }

        for unrequested in [vec![boltz], vec![ours]] {
            let err =
                create(&request, with_hints(&unrequested), &fixture.preimage, 100).unwrap_err();
            assert_eq!(
                err.message(),
                "Invoice carries a magic routing hint that was not requested"
            );
        }
    }

    #[macros::async_test_all]
    async fn created_chain_swap_checks_amounts_timeouts_and_keys() {
        let secp = Secp256k1::new();
        let claim_keys = Keypair::new(&secp, &mut thread_rng());
        let refund_keys = Keypair::new(&secp, &mut thread_rng());
        let server_keys = Keypair::new(&secp, &mut thread_rng());
        let preimage = Preimage::random();
        let fees = ChainFees {
            percentage: 0.0,
            miner_fees: ChainMinerFees {
                server: 0,
                user: PairMinerFees {
                    lockup: 0,
                    claim: 0,
                },
            },
        };
        let request = |amount: Option<u64>| CreateChainRequest {
            from: "BTC".to_string(),
            to: "BTC".to_string(),
            preimage_hash: preimage.sha256,
            claim_public_key: Some(public_key(&claim_keys)),
            refund_public_key: Some(public_key(&refund_keys)),
            user_lock_amount: amount,
            server_lock_amount: None,
            pair_hash: None,
            referral_id: None,
            webhook: None,
        };
        let response = |amount: u64| {
            let mut lockup_details =
                chain_details(Side::Lockup, &preimage, &refund_keys, &server_keys, 200);
            lockup_details.amount = amount;
            let mut claim_details =
                chain_details(Side::Claim, &preimage, &claim_keys, &server_keys, 300);
            claim_details.amount = amount;
            CreateChainResponse {
                id: "created".to_string(),
                lockup_details,
                claim_details,
            }
        };
        let create = |request: &CreateChainRequest, amount: u64, from_tip: u32, to_tip: u32| {
            ChainSwap::from_response(
                request,
                response(amount),
                &fees,
                (REGTEST, from_tip),
                (REGTEST, to_tip),
            )
        };

        let swap = create(&request(Some(10_000)), 10_000, 100, 100).unwrap();
        assert_eq!(swap.id(), "created");
        assert_eq!(swap.lockup_script().unwrap().side(), Some(Side::Lockup));
        assert_eq!(swap.claim_script().unwrap().side(), Some(Side::Claim));

        let err = create(&request(Some(10_000)), 10_000, 200, 100).unwrap_err();
        assert!(err.message().starts_with("Timeout already passed"));
        let err = create(&request(Some(10_000)), 10_000, 100, 265).unwrap_err();
        assert!(err.message().starts_with("Timeout too close"));
        let err = create(&request(Some(10_000)), 9_999, 100, 100).unwrap_err();
        assert!(err.message().starts_with("User lock amount mismatch"));

        let mut without_key = request(Some(10_000));
        without_key.refund_public_key = None;
        let err = create(&without_key, 10_000, 100, 100).unwrap_err();
        assert_eq!(
            err.message(),
            "Chain swap request carries no refund public key"
        );

        let amountless = create(&request(None), 0, 100, 100).unwrap();
        let options = script_path();
        let (chain_client, _) = bitcoin_client(&[42_000], &[], 100);
        let lockup = amountless
            .verify_server_lockup(&chain_client, 42_000, &options)
            .await
            .unwrap();
        assert!(amountless
            .verify_server_lockup(&chain_client, 42_001, &options)
            .await
            .is_err());
        assert!(amountless
            .server_lockup(&chain_client, &options)
            .await
            .is_err());
        let tx = amountless
            .claim(
                &lockup,
                ChainClaimParams {
                    claim_keys: &claim_keys,
                    refund_keys: Some(&refund_keys),
                    preimage: &preimage,
                    destination: DESTINATION,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &chain_client,
                &unreachable_boltz(),
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, 42_000);
    }

    #[macros::async_test_all]
    async fn created_submarine_swap_exposes_the_validated_payment() {
        let fixture = bitcoin_fixture(SwapType::Submarine, None);
        let invoice = test_invoice(&fixture.preimage, Some(100_000_000));
        let request = CreateSubmarineRequest {
            from: "BTC".to_string(),
            to: "BTC".to_string(),
            invoice: invoice.clone(),
            refund_public_key: public_key(&fixture.sender_keys),
            pair_hash: None,
            referral_id: None,
            webhook: None,
        };
        let fees = SubmarineFees {
            percentage: 0.5,
            miner_fees: 300,
        };
        let address = fixture
            .script
            .to_address(BitcoinChain::BitcoinRegtest)
            .unwrap()
            .to_string();
        let response = |expected_amount: u64, bip21: String| CreateSubmarineResponse {
            accept_zero_conf: false,
            address: address.clone(),
            bip21,
            claim_public_key: public_key(&fixture.receiver_keys),
            expected_amount,
            id: "created".to_string(),
            referral_id: None,
            swap_tree: swap_tree(&fixture.script),
            timeout_block_height: u64::from(TIMEOUT),
            blinding_key: None,
        };
        let bip21 = format!("bitcoin:{address}?amount=0.001008");

        let swap = SubmarineSwap::from_response(
            &request,
            response(100_800, bip21.clone()),
            &fees,
            REGTEST,
            100,
            unix_time(),
        )
        .unwrap();
        assert_eq!(swap.id(), "created");
        assert_eq!(swap.address(), Some(address.as_str()));
        assert_eq!(swap.expected_amount(), Some(100_800));
        assert_eq!(swap.bip21(), Some(bip21.as_str()));

        let other_invoice = test_invoice(&Preimage::random(), Some(100_000_000));
        let err = swap
            .cooperative_claim(&fixture.sender_keys, &other_invoice, &unreachable_boltz())
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Invoice is not the invoice of this swap");
        let err = swap
            .cooperative_claim(&fixture.sender_keys, &invoice, &unreachable_boltz())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::HTTP(_)), "{err:?}");

        for (expected_amount, bip21, tip, message) in [
            (
                100_802,
                format!("bitcoin:{address}?amount=0.00100802"),
                100,
                "Expected amount exceeds invoice amount plus fees",
            ),
            (
                100_800,
                format!("bitcoin:{address}?amount=0.002"),
                100,
                "BIP21 amount mismatch",
            ),
            (
                100_800,
                "bitcoin:bcrt1qother?amount=0.001008".to_string(),
                100,
                "BIP21 address mismatch",
            ),
            (100_800, bip21.clone(), TIMEOUT, "Timeout already passed"),
        ] {
            let err = SubmarineSwap::from_response(
                &request,
                response(expected_amount, bip21),
                &fees,
                REGTEST,
                tip,
                unix_time(),
            )
            .unwrap_err();
            assert!(err.message().starts_with(message), "{err:?}");
        }
    }

    /// What Boltz answers to create requests when it lies about the lockup.
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod bolt12_fetch {
        use serde_json::json;

        use super::mock_boltz::MockBoltz;
        use super::*;
        use crate::boltz::{GetBolt12FetchRequest, GetBolt12FetchResponse};
        use crate::network::Network;
        use crate::swaps::magic_routing::sign_address;
        use crate::util::bolt12::tests::{invoice_for, new_keys, offer_of};
        use crate::util::invoice::unix_time;

        const NETWORK: Network = Network::Regtest;
        const AMOUNT_SAT: u64 = 50_000;

        async fn fetch(
            offer: String,
            invoice: &str,
            hint: Option<(String, String)>,
        ) -> Result<GetBolt12FetchResponse, Error> {
            let hint =
                hint.map(|(bip21, signature)| json!({"bip21": bip21, "signature": signature}));
            let answer = json!({"invoice": invoice, "magicRoutingHint": hint}).to_string();
            let boltz = MockBoltz::answering(move |_, _, _| answer.clone());
            let request = GetBolt12FetchRequest {
                offer,
                amount: AMOUNT_SAT,
                note: None,
            };
            boltz.client.get_bolt12_invoice(request, NETWORK).await
        }

        #[macros::async_test]
        async fn fetched_invoice_has_to_come_from_the_offer() {
            let (payee, boltz) = (new_keys(), new_keys());
            let invoice_by = |keys: &Keypair, sat: u64| {
                let offer = offer_of(keys, NETWORK);
                invoice_for(&offer, keys, NETWORK, sat * 1_000, [1; 32], unix_time())
            };
            let offer = offer_of(&payee, NETWORK).to_string();

            let honest = invoice_by(&payee, AMOUNT_SAT);
            let fetched = fetch(offer.clone(), &honest, None).await.unwrap();
            assert_eq!(fetched.invoice, honest);

            let swapped = fetch(offer.clone(), &invoice_by(&boltz, AMOUNT_SAT), None).await;
            assert_eq!(
                swapped.unwrap_err().message(),
                "BOLT12 invoice is not for the offer"
            );
            let dearer = fetch(offer, &invoice_by(&payee, AMOUNT_SAT + 1), None).await;
            assert!(dearer
                .unwrap_err()
                .message()
                .starts_with("BOLT12 invoice amount mismatch"));
        }

        #[macros::async_test]
        async fn magic_routing_hint_is_kept_only_when_the_invoice_key_signed_it() {
            let (payee, boltz) = (new_keys(), new_keys());
            let offer = offer_of(&payee, NETWORK);
            let invoice = invoice_for(
                &offer,
                &payee,
                NETWORK,
                AMOUNT_SAT * 1_000,
                [1; 32],
                unix_time(),
            );
            let address = elements::Address::p2wpkh(
                &public_key(&payee),
                Some(new_blinding_key()),
                &elements::AddressParams::ELEMENTS,
            )
            .to_string();
            let asset = LiquidChain::LiquidRegtest.bitcoin();
            let bip21 =
                |amount: &str| format!("liquidnetwork:{address}?amount={amount}&assetid={asset}");
            let signed_by = |keys: &Keypair| sign_address(&address, keys).unwrap().to_string();

            for (bip21, signature, kept) in [
                (bip21("0.00049"), signed_by(&payee), true),
                (bip21("0.00049"), signed_by(&boltz), false),
                (
                    format!("{}&lightning=lnbcrt1boltz", bip21("0.00049")),
                    signed_by(&payee),
                    false,
                ),
                (bip21("0.00050001"), signed_by(&payee), false),
                (bip21("0.00049"), "00".to_string(), false),
            ] {
                let hint = Some((bip21.clone(), signature));
                let fetched = fetch(offer.to_string(), &invoice, hint).await.unwrap();
                assert_eq!(fetched.magic_routing_hint.is_some(), kept, "{bip21}");
            }
        }

        fn new_blinding_key() -> elements::secp256k1_zkp::PublicKey {
            let secp = elements::secp256k1_zkp::Secp256k1::new();
            elements::secp256k1_zkp::Keypair::new(&secp, &mut thread_rng()).public_key()
        }
    }

    mod creation {
        use bitcoin::hashes::{hash160, sha256};
        use lightning_invoice::Currency;

        use super::*;

        const TIP: u32 = 100;
        const ANNOUNCED_TIMEOUT: u32 = 1_000;
        const CHAINS: [Chain; 2] = [REGTEST, LIQUID];

        /// What is false about a lockup that is otherwise consistent: the
        /// address is always the one of the tree unless the address is the
        /// lie.
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Lie {
            /// The tree is locked to a hash of Boltz's choosing.
            Hashlock,
            /// The refund leaf expires one block after the announced timeout.
            Timelock,
            /// The address of a swap with the same keys and another hash.
            OtherSwapAddress,
            /// An address with the key of the script that is not the address
            /// of the script: P2WSH on Bitcoin, another blinding key on
            /// Liquid.
            OtherAddressOfTheKey,
        }

        /// The lockups a created swap is made of.
        #[derive(Clone, Copy, Debug)]
        enum Lockup {
            Submarine(Chain),
            Reverse(Chain),
            ChainOfUser(Chain),
            ChainOfBoltz(Chain),
        }

        fn lockups() -> Vec<Lockup> {
            CHAINS
                .into_iter()
                .flat_map(|chain| {
                    [
                        Lockup::Submarine(chain),
                        Lockup::Reverse(chain),
                        Lockup::ChainOfUser(chain),
                        Lockup::ChainOfBoltz(chain),
                    ]
                })
                .collect()
        }

        fn symbol(chain: Chain) -> String {
            match chain {
                Chain::Bitcoin(_) => "BTC",
                Chain::Liquid(_) => "L-BTC",
            }
            .to_string()
        }

        fn boltz_hashlock() -> hash160::Hash {
            hash160::Hash::hash(b"known to Boltz only")
        }

        fn invoice_of(chain: Chain, preimage: &Preimage) -> TestInvoice {
            TestInvoice {
                currency: match chain {
                    Chain::Bitcoin(_) => Currency::Regtest,
                    Chain::Liquid(_) => Currency::Bitcoin,
                },
                amount_msat: Some(LOCKUP_SAT * 1_000),
                ..TestInvoice::of(preimage)
            }
        }

        fn invoice_on(chain: Chain, preimage: &Preimage) -> String {
            invoice_of(chain, preimage).signed()
        }

        fn new_keys() -> Keypair {
            Keypair::new(&Secp256k1::new(), &mut thread_rng())
        }

        /// The part of a create response that describes one lockup.
        struct Announced {
            tree: SwapTree,
            address: String,
            blinding_key: Option<String>,
        }

        fn announce(
            chain: Chain,
            (swap_type, side): (SwapType, Option<Side>),
            hashlock: hash160::Hash,
            (receiver, sender): (&Keypair, &Keypair),
            timeout: u32,
            lie: Option<Lie>,
        ) -> Announced {
            let hashlock = match lie {
                Some(Lie::Hashlock) => boltz_hashlock(),
                _ => hashlock,
            };
            let locktime = match lie {
                Some(Lie::Timelock) => timeout + 1,
                _ => timeout,
            };
            match chain {
                Chain::Bitcoin(network) => {
                    let script = BtcSwapScript {
                        swap_type,
                        side,
                        funding_addrs: None,
                        hashlock,
                        receiver_pubkey: public_key(receiver),
                        locktime: LockTime::from_consensus(locktime),
                        sender_pubkey: public_key(sender),
                    };
                    let address = script.to_address(network).unwrap();
                    let address = match lie {
                        Some(Lie::OtherSwapAddress) => BtcSwapScript {
                            hashlock: boltz_hashlock(),
                            ..script.clone()
                        }
                        .to_address(network)
                        .unwrap(),
                        Some(Lie::OtherAddressOfTheKey) => {
                            let key = address.script_pubkey().as_bytes()[2..].try_into().unwrap();
                            let witness_script = bitcoin::WScriptHash::from_byte_array(key);
                            bitcoin::Address::from_script(
                                &bitcoin::ScriptBuf::new_p2wsh(&witness_script),
                                bitcoin::Network::from(network),
                            )
                            .unwrap()
                        }
                        _ => address,
                    };
                    Announced {
                        tree: swap_tree(&script),
                        address: address.to_string(),
                        blinding_key: None,
                    }
                }
                Chain::Liquid(network) => {
                    let secp = elements::secp256k1_zkp::Secp256k1::new();
                    let blinding_key =
                        elements::secp256k1_zkp::Keypair::new(&secp, &mut thread_rng());
                    let script = LBtcSwapScript {
                        swap_type,
                        side,
                        funding_addrs: None,
                        hashlock,
                        receiver_pubkey: public_key(receiver),
                        locktime: elements::LockTime::from_consensus(locktime),
                        sender_pubkey: public_key(sender),
                        blinding_key,
                    };
                    let address = match lie {
                        Some(Lie::OtherSwapAddress) => LBtcSwapScript {
                            hashlock: boltz_hashlock(),
                            ..script.clone()
                        },
                        Some(Lie::OtherAddressOfTheKey) => LBtcSwapScript {
                            blinding_key: elements::secp256k1_zkp::Keypair::new(
                                &secp,
                                &mut thread_rng(),
                            ),
                            ..script.clone()
                        },
                        _ => script.clone(),
                    }
                    .to_address(network)
                    .unwrap();
                    Announced {
                        tree: liquid_fixtures::swap_tree(&script),
                        address: address.to_string(),
                        blinding_key: Some(blinding_key.display_secret().to_string()),
                    }
                }
            }
        }

        fn create_submarine(
            chain: Chain,
            preimage: &Preimage,
            timeout: u32,
            tip: u32,
            lie: Option<Lie>,
        ) -> Result<SubmarineSwap, Error> {
            let invoice = invoice_on(chain, preimage);
            create_submarine_for(chain, preimage, invoice, timeout, tip, lie)
        }

        fn create_submarine_for(
            chain: Chain,
            preimage: &Preimage,
            invoice: String,
            timeout: u32,
            tip: u32,
            lie: Option<Lie>,
        ) -> Result<SubmarineSwap, Error> {
            let (ours, boltz) = (new_keys(), new_keys());
            let announced = announce(
                chain,
                (SwapType::Submarine, None),
                preimage.hash160,
                (&boltz, &ours),
                timeout,
                lie,
            );
            let (scheme, asset) = match chain {
                Chain::Bitcoin(_) => ("bitcoin", String::new()),
                Chain::Liquid(network) => {
                    ("liquidnetwork", format!("&assetid={}", network.bitcoin()))
                }
            };
            let request = CreateSubmarineRequest {
                from: symbol(chain),
                to: "BTC".to_string(),
                invoice,
                refund_public_key: public_key(&ours),
                pair_hash: None,
                referral_id: None,
                webhook: None,
            };
            let response = CreateSubmarineResponse {
                accept_zero_conf: false,
                bip21: format!("{scheme}:{}?amount=0.001{asset}", announced.address),
                address: announced.address,
                claim_public_key: public_key(&boltz),
                expected_amount: LOCKUP_SAT,
                id: "created".to_string(),
                referral_id: None,
                swap_tree: announced.tree,
                timeout_block_height: u64::from(timeout),
                blinding_key: announced.blinding_key,
            };
            let fees = SubmarineFees {
                percentage: 0.0,
                miner_fees: 0,
            };
            SubmarineSwap::from_response(&request, response, &fees, chain, tip, unix_time())
        }

        fn create_reverse(
            chain: Chain,
            preimage: &Preimage,
            invoice: String,
            lie: Option<Lie>,
        ) -> Result<ReverseSwap, Error> {
            create_described_reverse(chain, preimage, invoice, (None, None), lie)
        }

        fn create_described_reverse(
            chain: Chain,
            preimage: &Preimage,
            invoice: String,
            (description, description_hash): (Option<String>, Option<String>),
            lie: Option<Lie>,
        ) -> Result<ReverseSwap, Error> {
            let (ours, boltz) = (new_keys(), new_keys());
            let announced = announce(
                chain,
                (SwapType::ReverseSubmarine, None),
                preimage.hash160,
                (&ours, &boltz),
                ANNOUNCED_TIMEOUT,
                lie,
            );
            let request = CreateReverseRequest {
                from: "BTC".to_string(),
                to: symbol(chain),
                claim_public_key: public_key(&ours),
                invoice: None,
                invoice_amount: Some(LOCKUP_SAT),
                preimage_hash: Some(preimage.sha256),
                description,
                description_hash,
                address: None,
                address_signature: None,
                referral_id: None,
                webhook: None,
            };
            let response = CreateReverseResponse {
                id: "created".to_string(),
                invoice: Some(invoice),
                swap_tree: announced.tree,
                lockup_address: announced.address,
                refund_public_key: public_key(&boltz),
                timeout_block_height: ANNOUNCED_TIMEOUT,
                onchain_amount: LOCKUP_SAT,
                blinding_key: announced.blinding_key,
            };
            let fees = ReverseFees {
                percentage: 0.0,
                miner_fees: PairMinerFees {
                    lockup: 0,
                    claim: 0,
                },
            };
            ReverseSwap::from_response(&request, response, &fees, preimage, chain, TIP)
        }

        fn create_chain(
            (from, to): (Chain, Chain),
            preimage: &Preimage,
            lie_about_user: Option<Lie>,
            lie_about_boltz: Option<Lie>,
        ) -> Result<ChainSwap, Error> {
            let (claim_keys, refund_keys, boltz) = (new_keys(), new_keys(), new_keys());
            let details = |chain, side: Side, lie| {
                let keys = match side {
                    Side::Lockup => (&boltz, &refund_keys),
                    Side::Claim => (&claim_keys, &boltz),
                };
                let announced = announce(
                    chain,
                    (SwapType::Chain, Some(side)),
                    preimage.hash160,
                    keys,
                    ANNOUNCED_TIMEOUT,
                    lie,
                );
                ChainSwapDetails {
                    swap_tree: announced.tree,
                    lockup_address: announced.address,
                    server_public_key: public_key(&boltz),
                    timeout_block_height: ANNOUNCED_TIMEOUT,
                    amount: LOCKUP_SAT,
                    blinding_key: announced.blinding_key,
                    refund_address: None,
                    claim_address: None,
                    bip21: None,
                }
            };
            let request = CreateChainRequest {
                from: symbol(from),
                to: symbol(to),
                preimage_hash: preimage.sha256,
                claim_public_key: Some(public_key(&claim_keys)),
                refund_public_key: Some(public_key(&refund_keys)),
                user_lock_amount: Some(LOCKUP_SAT),
                server_lock_amount: None,
                pair_hash: None,
                referral_id: None,
                webhook: None,
            };
            let response = CreateChainResponse {
                id: "created".to_string(),
                lockup_details: details(from, Side::Lockup, lie_about_user),
                claim_details: details(to, Side::Claim, lie_about_boltz),
            };
            let fees = ChainFees {
                percentage: 0.0,
                miner_fees: ChainMinerFees {
                    server: 0,
                    user: PairMinerFees {
                        lockup: 0,
                        claim: 0,
                    },
                },
            };
            ChainSwap::from_response(&request, response, &fees, (from, TIP), (to, TIP))
        }

        fn other_chain(chain: Chain) -> Chain {
            match chain {
                Chain::Bitcoin(_) => LIQUID,
                Chain::Liquid(_) => REGTEST,
            }
        }

        /// Creates the swap `lockup` belongs to, with `lie` told about that
        /// lockup only, and returns the script of the lockup.
        fn create(
            lockup: Lockup,
            preimage: &Preimage,
            lie: Option<Lie>,
        ) -> Result<SwapScript, Error> {
            match lockup {
                Lockup::Submarine(chain) => {
                    create_submarine(chain, preimage, ANNOUNCED_TIMEOUT, TIP, lie)
                        .map(|swap| swap.script().clone())
                }
                Lockup::Reverse(chain) => {
                    let invoice = invoice_on(chain, preimage);
                    create_reverse(chain, preimage, invoice, lie).map(|swap| swap.script().clone())
                }
                Lockup::ChainOfUser(chain) => {
                    create_chain((chain, other_chain(chain)), preimage, lie, None)
                        .map(|swap| swap.lockup_script().unwrap().clone())
                }
                Lockup::ChainOfBoltz(chain) => {
                    create_chain((other_chain(chain), chain), preimage, None, lie)
                        .map(|swap| swap.claim_script().unwrap().clone())
                }
            }
        }

        fn assert_refused(lie: Lie, message: impl Fn(&Preimage) -> String) {
            for lockup in lockups() {
                let preimage = Preimage::random();
                let refused = create(lockup, &preimage, Some(lie))
                    .err()
                    .unwrap_or_else(|| panic!("{lockup:?} was accepted with a false {lie:?}"));
                assert!(
                    refused.message().starts_with(&message(&preimage)),
                    "{lockup:?}: {refused:?}"
                );
            }
        }

        #[macros::test_all]
        fn honest_responses_are_accepted_on_both_chains() {
            for lockup in lockups() {
                let preimage = Preimage::random();
                let script = create(lockup, &preimage, None)
                    .unwrap_or_else(|error| panic!("{lockup:?}: {error:?}"));
                assert_eq!(script.hashlock(), preimage.hash160, "{lockup:?}");
            }
        }

        #[macros::test_all]
        fn created_swaps_are_locked_to_the_payment_hash() {
            assert_refused(Lie::Hashlock, |preimage| {
                format!(
                    "Hash160 mismatch: {},{}",
                    boltz_hashlock(),
                    preimage.hash160
                )
            });
        }

        #[macros::test_all]
        fn created_swaps_expire_at_the_announced_timeout() {
            assert_refused(Lie::Timelock, |_| {
                "Timelock mismatch: 1001,1000".to_string()
            });
        }

        #[macros::test_all]
        fn created_swaps_lock_at_the_address_of_their_script() {
            assert_refused(Lie::OtherSwapAddress, |_| {
                "Taproot construction Failed. Lockup Pubkey: ".to_string()
            });
            assert_refused(Lie::OtherAddressOfTheKey, |_| {
                "Script/LockupAddress Mismatch".to_string()
            });
        }

        #[macros::test_all]
        fn created_reverse_swap_needs_an_invoice_for_our_preimage() {
            for chain in CHAINS {
                let (preimage, other) = (Preimage::random(), Preimage::random());
                let invoice = invoice_on(chain, &other);
                let error = create_reverse(chain, &preimage, invoice, None).unwrap_err();
                assert_eq!(
                    error.message(),
                    format!(
                        "Preimage hash mismatch : {},{}",
                        other.sha256, preimage.sha256
                    )
                );
            }
        }

        #[macros::test_all]
        fn created_swaps_need_an_invoice_for_their_own_network() {
            for chain in CHAINS {
                let preimage = Preimage::random();
                let network = match chain {
                    Chain::Bitcoin(_) => "regtest",
                    Chain::Liquid(_) => "bitcoin",
                };
                for currency in [
                    Currency::Bitcoin,
                    Currency::BitcoinTestnet,
                    Currency::Regtest,
                    Currency::Signet,
                ] {
                    let ours = invoice_of(chain, &preimage);
                    let right = currency == ours.currency;
                    let invoice = TestInvoice { currency, ..ours }.signed();
                    let reverse = create_reverse(chain, &preimage, invoice.clone(), None).err();
                    let submarine = create_submarine_for(
                        chain,
                        &preimage,
                        invoice,
                        ANNOUNCED_TIMEOUT,
                        TIP,
                        None,
                    )
                    .err();
                    for refused in [reverse, submarine] {
                        let message = refused.map(|error| error.message());
                        let expected =
                            format!("Invoice is not for the network of the swap: {network}");
                        assert_eq!(message, (!right).then_some(expected), "{chain:?}");
                    }
                }
            }
        }

        #[macros::test_all]
        fn created_reverse_swap_needs_an_invoice_that_can_still_be_paid() {
            let preimage = Preimage::random();
            let hour = std::time::Duration::from_secs(3_600);
            let now = crate::util::invoice::unix_time();
            let create = |expiry| {
                let invoice = TestInvoice {
                    created_at: now - hour,
                    expiry,
                    ..invoice_of(REGTEST, &preimage)
                };
                create_reverse(REGTEST, &preimage, invoice.signed(), None)
            };

            create(hour + std::time::Duration::from_secs(60)).unwrap();
            let expired = create(hour - std::time::Duration::from_secs(60)).unwrap_err();
            assert_eq!(expired.message(), "Invoice is expired");
        }

        #[test]
        fn created_submarine_swap_needs_an_invoice_that_can_still_be_paid() {
            use crate::network::Network;
            use crate::util::bolt12::tests as bolt12;

            let hour = std::time::Duration::from_secs(3_600);
            let now = crate::util::invoice::unix_time();
            for (chain, network) in [(REGTEST, Network::Regtest), (LIQUID, Network::Mainnet)] {
                let preimage = Preimage::random();
                let bolt11 = |expiry| {
                    TestInvoice {
                        created_at: now - hour,
                        expiry,
                        ..invoice_of(chain, &preimage)
                    }
                    .signed()
                };
                let bolt12 = |created_at| {
                    let keys = bolt12::new_keys();
                    bolt12::invoice_for(
                        &bolt12::offer_of(&keys, network),
                        &keys,
                        network,
                        LOCKUP_SAT * 1_000,
                        preimage.sha256.to_byte_array(),
                        created_at,
                    )
                };
                let create = |invoice| {
                    create_submarine_for(chain, &preimage, invoice, ANNOUNCED_TIMEOUT, TIP, None)
                };

                create(bolt11(hour + std::time::Duration::from_secs(60))).unwrap();
                create(bolt12(now - hour)).unwrap();
                for expired in [
                    bolt11(hour - std::time::Duration::from_secs(60)),
                    bolt12(now - 3 * hour),
                ] {
                    assert_eq!(
                        create(expired).unwrap_err().message(),
                        "Invoice is expired",
                        "{chain:?}"
                    );
                }
            }
        }

        #[macros::test_all]
        fn created_reverse_swap_needs_the_requested_description() {
            let (text, other) = ("order 17", "order 18");
            let hash_of = |text: &str| sha256::Hash::hash(text.as_bytes()).to_string();
            let says = TestInvoice::text;
            let commits_to = TestInvoice::hash_of;

            for (description, description_hash, invoice, accepted) in [
                (None, None, says(other), true),
                (Some(text), None, says(text), true),
                (Some(text), None, says(other), false),
                (Some(text), None, commits_to(text), false),
                (None, Some(hash_of(text)), commits_to(text), true),
                (
                    None,
                    Some(hash_of(text).to_uppercase()),
                    commits_to(text),
                    true,
                ),
                (None, Some(hash_of(text)), commits_to(other), false),
                (None, Some(hash_of(text)), says(text), false),
                (Some(text), Some(hash_of(text)), commits_to(text), true),
                (Some(text), Some(hash_of(text)), says(text), false),
            ] {
                let preimage = Preimage::random();
                let case = format!("{description:?} {description_hash:?} {invoice:?}");
                let invoice = TestInvoice {
                    description: invoice,
                    ..invoice_of(REGTEST, &preimage)
                };
                let refused = create_described_reverse(
                    REGTEST,
                    &preimage,
                    invoice.signed(),
                    (description.map(str::to_string), description_hash),
                    None,
                )
                .err()
                .map(|error| error.message());
                let expected = "Invoice does not carry the requested description".to_string();
                assert_eq!(refused, (!accepted).then_some(expected), "{case}");
            }
        }

        #[test]
        fn submarine_swap_pays_a_bolt12_invoice_of_its_network() {
            use crate::network::Network;
            use crate::util::bolt12::tests as bolt12;

            for (chain, network, other) in [
                (REGTEST, Network::Regtest, Network::Mainnet),
                (LIQUID, Network::Mainnet, Network::Regtest),
            ] {
                let preimage = Preimage::random();
                let create = |network, payment_hash: sha256::Hash| {
                    let keys = bolt12::new_keys();
                    let invoice = bolt12::invoice_for(
                        &bolt12::offer_of(&keys, network),
                        &keys,
                        network,
                        LOCKUP_SAT * 1_000,
                        payment_hash.to_byte_array(),
                        crate::util::invoice::unix_time(),
                    );
                    create_submarine_for(chain, &preimage, invoice, ANNOUNCED_TIMEOUT, TIP, None)
                };

                create(network, preimage.sha256).unwrap();
                assert!(create(other, preimage.sha256)
                    .unwrap_err()
                    .message()
                    .starts_with("Invoice is not for the network of the swap"));
                assert!(create(network, Preimage::random().sha256)
                    .unwrap_err()
                    .message()
                    .starts_with("Hash160 mismatch"));
            }
        }

        #[macros::test_all]
        fn created_submarine_swap_can_be_refunded_within_fourteen_days() {
            let timeout = 30_000;
            for (chain, max_blocks) in [(REGTEST, 2_016), (LIQUID, 20_160)] {
                let preimage = Preimage::random();
                let create = |tip| create_submarine(chain, &preimage, timeout, tip, None);

                for tip in [timeout - max_blocks, timeout - max_blocks + 1, timeout - 1] {
                    create(tip).unwrap_or_else(|error| panic!("{chain:?} at {tip}: {error:?}"));
                }
                assert_eq!(
                    create(timeout - max_blocks - 1).unwrap_err().message(),
                    format!(
                        "Timeout too far: {timeout} at tip {} is more than {max_blocks} blocks away",
                        timeout - max_blocks - 1
                    )
                );
                for tip in [timeout, timeout + 1] {
                    assert_eq!(
                        create(tip).unwrap_err().message(),
                        format!("Timeout already passed: {timeout} at tip {tip}")
                    );
                }
            }
        }
    }

    #[macros::test_all]
    fn handles_do_not_print_the_blinding_key() {
        let fixture = LiquidFixture::lbtc();
        let secret = fixture.script.blinding_key.display_secret().to_string();
        let response = CreateReverseResponse {
            id: "created".to_string(),
            invoice: None,
            swap_tree: liquid_fixtures::swap_tree(&fixture.script),
            lockup_address: String::new(),
            refund_public_key: fixture.script.sender_pubkey,
            timeout_block_height: TIMEOUT,
            onchain_amount: 0,
            blinding_key: Some(secret.clone()),
        };
        let swap = ReverseSwap {
            response: Some(response),
            ..fixture.swap.clone()
        };

        let printed = format!("{swap:?}");
        assert!(printed.contains("ReverseSwap"));
        assert!(!printed.contains(&secret));
    }
}
