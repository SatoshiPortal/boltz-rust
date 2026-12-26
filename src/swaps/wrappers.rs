use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::Keypair;
use bitcoin::{consensus, Amount, Transaction as BtcTransaction};
use elements::{confidential, Transaction as LbtcTransaction};
use secp256k1_musig::musig;
use serde_json::Value;

use super::boltz::{
    BoltzApiClientV2, ChainSwapDetails, Cooperative, CreateReverseResponse,
    CreateSubmarineResponse, Side, SwapTxKind, SwapType,
};
use crate::boltz::TransactionInfo;
use crate::error::Error;
use crate::network::{BitcoinClient, Chain, LiquidChain, LiquidClient, LockupStatus, Network};
use crate::swaps::bitcoin::{BtcSwapScript, BtcSwapTx};
use crate::swaps::fees::estimate_claim_fee;
use crate::swaps::liquid::{LBtcSwapScript, LBtcSwapTx};
use crate::swaps::swap::{SpentOutput, UnspentOutput};
use crate::swaps::validations::{self, LockupAmount, LockupChain, TimeoutGuard, ZeroConfGuard};

pub use crate::swaps::validations::verify_submarine_preimage;
use crate::util::fees::Fee;
use crate::util::secrets::Preimage;

#[derive(Clone)]
struct ChainClaim {
    refund_keys: Keypair,
    lockup_script: SwapScript,
}

#[derive(Clone, Default)]
pub struct DirectTxOptions {
    blinding_key: Option<bitcoin::secp256k1::SecretKey>,
}

impl fmt::Debug for DirectTxOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectTxOptions")
            .field("has_blinding_key", &self.blinding_key.is_some())
            .finish()
    }
}

impl DirectTxOptions {
    pub fn new() -> Self {
        Self { blinding_key: None }
    }

    pub fn with_blinding_key(mut self, blinding_key: bitcoin::secp256k1::SecretKey) -> Self {
        self.blinding_key = Some(blinding_key);
        self
    }
}

#[derive(Clone)]
pub struct TransactionOptions {
    zero_conf: ZeroConfGuard,
    cooperative: bool,
    chain_claim: Option<ChainClaim>,
    chain_claim_unsigned: bool,
    lockup_tx: Option<BtcLikeTransaction>,
    additional_outputs: Vec<(String, u64)>,
    timeout_guard: TimeoutGuard,
}

impl fmt::Debug for TransactionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransactionOptions")
            .field("zero_conf", &self.zero_conf)
            .field("cooperative", &self.cooperative)
            .field("has_chain_claim", &self.chain_claim.is_some())
            .field("lockup_tx", &self.lockup_tx)
            .field("timeout_margin", &self.timeout_guard.margin())
            .field(
                "claim_after_timeout",
                &self.timeout_guard.claim_after_timeout(),
            )
            .finish()
    }
}

impl Default for TransactionOptions {
    fn default() -> Self {
        Self {
            zero_conf: ZeroConfGuard::default(),
            cooperative: true,
            chain_claim: None,
            chain_claim_unsigned: false,
            lockup_tx: None,
            additional_outputs: Vec::new(),
            timeout_guard: TimeoutGuard::default(),
        }
    }
}

impl TransactionOptions {
    /// Timeout margin in blocks, 1 to 255 (default 3). Zero is rejected.
    /// Within the margin of the lockup timeout (`tip + margin >= timeout`)
    /// nothing is signed together with Boltz: claims and refunds are built on
    /// the script path instead, as with [`Self::with_cooperative`] `false`.
    pub fn with_timeout_margin(mut self, blocks: u8) -> Result<Self, Error> {
        self.timeout_guard = self.timeout_guard.with_margin(blocks)?;
        Ok(self)
    }

    /// Allow a claim at or after the lockup timeout, which otherwise fails
    /// with [`Error::LockupTimeoutReached`]. Off by default. Ignored for
    /// refunds.
    ///
    /// From the timeout on Boltz can refund its lockup, so the claim races
    /// that refund, and broadcasting it reveals the preimage. If the refund
    /// wins, Boltz has its lockup back and can take the user's side with the
    /// preimage: the Lightning payment of a reverse swap while it is still
    /// pending, or the user's lockup of a chain swap until that is refunded.
    ///
    /// Such a claim takes the script path, never contacts Boltz, and fails
    /// with [`Error::LockupSpent`] when the chain client knows any
    /// transaction that spends the lockup, an unconfirmed one included. That
    /// narrows the race and does not remove it: a refund sent afterwards can
    /// still win. Broadcast at once, with a fee for the next block.
    pub fn with_claim_after_timeout(mut self, claim_after_timeout: bool) -> Self {
        self.timeout_guard = self
            .timeout_guard
            .with_claim_after_timeout(claim_after_timeout);
        self
    }

    /// The chains on which an unconfirmed lockup may be claimed. Ignored for
    /// refunds. Neither chain is allowed by default.
    pub fn with_zero_conf(mut self, zero_conf: ZeroConfGuard) -> Self {
        self.zero_conf = zero_conf;
        self
    }

    /// Whether a cooperative claim with boltz should be attempted
    pub fn with_cooperative(mut self, cooperative: bool) -> Self {
        self.cooperative = cooperative;
        self
    }

    /// For a cooperative claim of a chain swap, the refund keys and lockup script of the swap have to be provided
    /// Calling this function will implicitly set cooperative to true
    pub fn with_chain_claim(mut self, refund_keys: Keypair, lockup_script: SwapScript) -> Self {
        self.cooperative = true;
        self.chain_claim = Some(ChainClaim {
            refund_keys,
            lockup_script,
        });
        self
    }

    pub(crate) fn chain_claim(mut self, refund_keys: Keypair, lockup_script: SwapScript) -> Self {
        self.chain_claim_unsigned = false;
        self.chain_claim = Some(ChainClaim {
            refund_keys,
            lockup_script,
        });
        self
    }

    pub(crate) fn chain_claim_without_signature(mut self) -> Self {
        self.chain_claim = None;
        self.chain_claim_unsigned = true;
        self
    }

    pub(crate) fn cooperative(&self) -> bool {
        self.cooperative
    }

    pub(crate) fn zero_conf_liquid(&self) -> bool {
        self.zero_conf.allows(LockupChain::Liquid)
    }

    pub(crate) fn zero_conf(&self, script: &SwapScript) -> bool {
        self.zero_conf.allows(script.lockup_chain())
    }

    /// The lockup transaction, for a claim to take its output instead of
    /// searching the swap address. It is broadcast through the chain client
    /// first. Without zero-conf its output has to be confirmed; under
    /// zero-conf the chain client has to list it and know no transaction
    /// that spends it, which right after the broadcast it may not yet:
    /// that fails with [`Error::LockupNotVisible`], for the caller to retry.
    pub fn with_lockup_tx(mut self, lockup_tx: BtcLikeTransaction) -> Self {
        self.lockup_tx = Some(lockup_tx);
        self
    }

    /// Extra fixed-amount outputs (in satoshis) paid in addition to the primary
    /// output address. The primary output receives the remainder
    /// (input - fee - sum of these) and remains the first payment output, with
    /// the additional outputs following in the given order. On Bitcoin the
    /// primary stays at output index 0; on Liquid claims order outputs
    /// [primary, additions.., fee] and refunds [fee, primary, additions..].
    ///
    /// Calling this again replaces the previously set list. Addresses must be
    /// valid for the chain client's network. On Liquid all addresses must be
    /// confidential and all amounts positive; on Bitcoin zero-valued outputs
    /// below the dust threshold for their script type are rejected at
    /// construction.
    /// Cooperative signing commits to every output, including the additional
    /// ones.
    pub fn with_additional_outputs(mut self, additional_outputs: Vec<(String, u64)>) -> Self {
        self.additional_outputs = additional_outputs;
        self
    }
}

/// A wrapper for transactions that can be either Bitcoin or Liquid
#[derive(Clone, Debug)]
pub enum BtcLikeTransaction {
    Bitcoin(BtcTransaction),
    Liquid(LbtcTransaction),
}

impl BtcLikeTransaction {
    pub fn from_hex(chain: Chain, hex: &str) -> Result<Self, Error> {
        match chain {
            Chain::Bitcoin(_) => Self::from_hex_bitcoin(hex),
            Chain::Liquid(_) => Self::from_hex_liquid(hex),
        }
    }

    pub fn from_hex_bitcoin(hex: &str) -> Result<Self, Error> {
        let decoded = hex::decode(hex)?;
        Ok(Self::bitcoin(consensus::deserialize(&decoded)?))
    }

    pub fn from_hex_liquid(hex: &str) -> Result<Self, Error> {
        let decoded = hex::decode(hex)?;
        Ok(Self::liquid(elements::encode::deserialize(&decoded)?))
    }

    pub fn bitcoin(tx: BtcTransaction) -> Self {
        Self::Bitcoin(tx)
    }

    pub fn liquid(tx: LbtcTransaction) -> Self {
        Self::Liquid(tx)
    }

    pub fn as_bitcoin(&self) -> Option<&BtcTransaction> {
        match self {
            Self::Bitcoin(tx) => Some(tx),
            Self::Liquid(_) => None,
        }
    }

    pub fn as_liquid(&self) -> Option<&LbtcTransaction> {
        match self {
            Self::Bitcoin(_) => None,
            Self::Liquid(tx) => Some(tx),
        }
    }
}

/// A wrapper for blockchain clients that can be either Bitcoin or Liquid
pub struct ChainClient {
    bitcoin: Option<Box<dyn BitcoinClient>>,
    liquid: Option<Box<dyn LiquidClient>>,
}

impl Default for ChainClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ChainClient {
    pub fn new() -> Self {
        Self {
            bitcoin: None,
            liquid: None,
        }
    }

    pub fn with_bitcoin(mut self, client: impl BitcoinClient + 'static) -> Self {
        self.bitcoin = Some(Box::new(client));
        self
    }

    pub fn with_liquid(mut self, client: impl LiquidClient + 'static) -> Self {
        self.liquid = Some(Box::new(client));
        self
    }

    pub fn bitcoin_client(&self) -> Option<&dyn BitcoinClient> {
        self.bitcoin.as_deref()
    }

    pub fn liquid_client(&self) -> Option<&dyn LiquidClient> {
        self.liquid.as_deref()
    }

    pub(crate) fn require_bitcoin_client(&self) -> Result<&dyn BitcoinClient, Error> {
        self.bitcoin_client()
            .ok_or_else(|| Error::Generic("Expected Bitcoin client".to_string()))
    }

    pub(crate) fn require_liquid_client(&self) -> Result<&dyn LiquidClient, Error> {
        self.liquid_client()
            .ok_or_else(|| Error::Generic("Expected Liquid client".to_string()))
    }

    pub async fn broadcast_tx(&self, tx: &BtcLikeTransaction) -> Result<String, Error> {
        match tx {
            BtcLikeTransaction::Bitcoin(tx) => {
                let id = self.require_bitcoin_client()?.broadcast_tx(tx).await?;
                Ok(id.to_string())
            }
            BtcLikeTransaction::Liquid(tx) => {
                let id = self.require_liquid_client()?.broadcast_tx(tx).await?;
                Ok(id)
            }
        }
    }

    pub async fn try_broadcast_tx(&self, tx: &BtcLikeTransaction) -> Result<(), Error> {
        match self.broadcast_tx(tx).await {
            Ok(_) => Ok(()),
            Err(e) => {
                if e.message().contains("already in block chain")
                    || e.message().contains("already in utxo set")
                {
                    Ok(())
                } else {
                    Err(e)
                }
            }
        }
    }
}

/// Trait for common functionality between Bitcoin and Liquid swap transactions
pub(crate) trait SwapScriptCommon {
    fn swap_type(&self) -> SwapType;

    fn receiver_pubkey(&self) -> bitcoin::PublicKey;

    fn partial_sign(
        &self,
        keys: &Keypair,
        pub_nonce: &str,
        transaction_hash: &str,
    ) -> Result<(musig::PartialSignature, musig::PublicNonce), Error>;
}

/// A wrapper for swap scripts that can be either Bitcoin or Liquid
#[derive(Clone, Debug)]
pub(crate) enum SwapScriptImpl {
    Bitcoin(Arc<BtcSwapScript>),
    Liquid(Arc<LBtcSwapScript>),
}

#[derive(Clone, Debug)]
pub struct SwapScript {
    script: SwapScriptImpl,
    boltz_lockup: Option<Amount>,
    mrh_amount: Option<Amount>,
}

/// The output of `tx` paying `address`, as (index, amount), after checking
/// that it is L-BTC of `chain`. A confidential output is unblinded with
/// `blinding_key`.
fn direct_liquid_output(
    tx: &LbtcTransaction,
    address: &elements::Address,
    chain: LiquidChain,
    blinding_key: Option<bitcoin::secp256k1::SecretKey>,
) -> Result<(u32, Amount), Error> {
    let (outpoint, utxo) = super::liquid::find_utxo(tx, &address.script_pubkey())
        .ok_or_else(validations::no_direct_output)?;
    let (value, asset) = match (utxo.value, utxo.asset) {
        (confidential::Value::Explicit(value), confidential::Asset::Explicit(asset)) => {
            (value, asset)
        }
        (confidential::Value::Confidential(_), confidential::Asset::Confidential(_)) => {
            let secrets = utxo.unblind(
                &Secp256k1::new(),
                blinding_key.ok_or(Error::Generic(
                    "Blinding key is required for confidential UTXO".to_string(),
                ))?,
            )?;
            (secrets.value, secrets.asset)
        }
        (_, _) => {
            return Err(Error::Generic("Inconsistent blinding".to_string()));
        }
    };
    validations::validate_lbtc_asset(asset, chain)?;
    Ok((outpoint.vout, Amount::from_sat(value)))
}

/// A direct payment as the chain client holds it: output index, amount and
/// whether it is confirmed.
pub(crate) struct SeenDirectPayment {
    pub(crate) txid: elements::Txid,
    pub(crate) vout: u32,
    pub(crate) amount: Amount,
    pub(crate) confirmed: bool,
}

/// Reads transaction `txid` through the Liquid chain client and checks that
/// it pays `claim_address` at least `expected` in L-BTC, confirmed unless
/// `zero_conf`.
pub(crate) async fn verify_direct_payment(
    chain_client: &ChainClient,
    txid: &str,
    claim_address: &str,
    blinding_key: Option<bitcoin::secp256k1::SecretKey>,
    expected: Amount,
    zero_conf: bool,
) -> Result<SeenDirectPayment, Error> {
    let liquid_client = chain_client.require_liquid_client()?;
    let chain = liquid_client.network();
    let address = elements::Address::parse_with_params(claim_address, chain.into())?;
    let txid = elements::Txid::from_str(txid)
        .map_err(|e| Error::Protocol(format!("Invalid transaction ID: {e}")))?;

    let tx = liquid_client.get_tx(txid).await?;
    validations::validate_chain_lockup_txid(&tx.txid(), &txid)?;
    let (vout, amount) = direct_liquid_output(&tx, &address, chain, blinding_key)?;
    validations::validate_direct_amount(amount, expected)?;
    let status = liquid_client
        .get_lockup_status(&address, elements::OutPoint::new(txid, vout))
        .await?;
    let confirmed = validations::validate_direct_confirmation(status, zero_conf)?;

    Ok(SeenDirectPayment {
        txid,
        vout,
        amount,
        confirmed,
    })
}

#[derive(Clone, Debug)]
pub(crate) enum LockupOutput {
    Bitcoin(bitcoin::OutPoint, bitcoin::TxOut),
    Liquid(elements::OutPoint, Box<elements::TxOut>),
}

/// A lockup output that passed [`SwapScript::check_lockup`].
#[derive(Clone, Debug)]
pub(crate) struct CheckedLockup {
    pub(crate) output: LockupOutput,
    pub(crate) amount: Amount,
    pub(crate) confirmed: bool,
}

#[derive(Clone)]
pub struct SwapTransactionParams<'a> {
    pub keys: Keypair,
    pub output_address: String,
    pub fee: Fee,
    pub swap_id: String,
    pub chain_client: &'a ChainClient,
    pub boltz_client: &'a BoltzApiClientV2,
    pub options: Option<TransactionOptions>,
}

impl SwapScriptImpl {
    pub fn bitcoin(script: BtcSwapScript) -> Self {
        Self::Bitcoin(Arc::new(script))
    }

    pub fn liquid(script: LBtcSwapScript) -> Self {
        Self::Liquid(Arc::new(script))
    }

    pub(crate) fn common(&self) -> &dyn SwapScriptCommon {
        match self {
            Self::Bitcoin(script) => script.as_ref(),
            Self::Liquid(script) => script.as_ref(),
        }
    }
}

impl SwapScript {
    fn new(
        script: SwapScriptImpl,
        boltz_lockup: Option<Amount>,
        mrh_amount: Option<Amount>,
    ) -> Self {
        Self {
            script,
            boltz_lockup,
            mrh_amount,
        }
    }

    /// Build from an already-reconstructed Bitcoin swap script (a swap
    /// restored from storage rather than freshly created), so the validated
    /// helpers — notably `submarine_cooperative_claim`, which verifies the
    /// preimage against the invoice before partial-signing — are reachable
    /// without the original swap response.
    pub fn from_bitcoin(script: BtcSwapScript) -> Self {
        Self::new(SwapScriptImpl::bitcoin(script), None, None)
    }

    /// Liquid counterpart of [`SwapScript::from_bitcoin`].
    pub fn from_liquid(script: LBtcSwapScript) -> Self {
        Self::new(SwapScriptImpl::liquid(script), None, None)
    }

    /// Set the amount the lockup must carry for [`SwapScript::construct_claim`]
    /// to sign a claim. Required before claiming with a script that has no
    /// amount of its own: one built with [`SwapScript::from_bitcoin`] or
    /// [`SwapScript::from_liquid`], or for a chain swap created without
    /// amounts, where it is the amount of the accepted quote. Replaces the
    /// amount taken from the swap response, for a chain swap renegotiated
    /// with a quote.
    pub fn with_expected_lockup_amount(mut self, amount: Amount) -> Self {
        self.boltz_lockup = Some(amount);
        self
    }

    pub fn submarine_from_swap_resp(
        chain: Chain,
        create_swap_response: &CreateSubmarineResponse,
        our_pubkey: bitcoin::PublicKey,
    ) -> Result<Self, Error> {
        let script: Result<SwapScriptImpl, Error> = match chain {
            Chain::Bitcoin(_) => {
                let script =
                    BtcSwapScript::submarine_from_swap_resp(create_swap_response, our_pubkey)?;
                Ok(SwapScriptImpl::bitcoin(script))
            }
            Chain::Liquid(_) => {
                let script =
                    LBtcSwapScript::submarine_from_swap_resp(create_swap_response, our_pubkey)?;
                Ok(SwapScriptImpl::liquid(script))
            }
        };
        // we dont have to validate our own lockup amounts
        Ok(Self::new(script?, None, None))
    }

    pub fn reverse_from_swap_resp(
        chain: Chain,
        reverse_response: &CreateReverseResponse,
        our_pubkey: bitcoin::PublicKey,
    ) -> Result<Self, Error> {
        let script: Result<SwapScriptImpl, Error> = match chain {
            Chain::Bitcoin(_) => {
                let script = BtcSwapScript::reverse_from_swap_resp(reverse_response, our_pubkey)?;
                Ok(SwapScriptImpl::bitcoin(script))
            }
            Chain::Liquid(_) => {
                let script = LBtcSwapScript::reverse_from_swap_resp(reverse_response, our_pubkey)?;
                Ok(SwapScriptImpl::liquid(script))
            }
        };

        let boltz_lockup = Amount::from_sat(reverse_response.onchain_amount);
        let mrh_amount = match chain {
            Chain::Bitcoin(_) => None,
            Chain::Liquid(_) => Some(
                boltz_lockup
                    .checked_sub(estimate_claim_fee(chain, 0.1))
                    .ok_or(Error::Protocol(format!(
                        "Onchain amount is below the claim fee: {boltz_lockup}"
                    )))?,
            ),
        };
        Ok(Self::new(script?, Some(boltz_lockup), mrh_amount))
    }

    pub fn chain_from_swap_resp(
        chain: Chain,
        side: Side,
        chain_swap_details: ChainSwapDetails,
        our_pubkey: bitcoin::PublicKey,
    ) -> Result<Self, Error> {
        let amount = chain_swap_details.amount;
        let script: Result<SwapScriptImpl, Error> = match chain {
            Chain::Bitcoin(_) => {
                let script =
                    BtcSwapScript::chain_from_swap_resp(side, chain_swap_details, our_pubkey)?;
                Ok(SwapScriptImpl::bitcoin(script))
            }
            Chain::Liquid(_) => {
                let script =
                    LBtcSwapScript::chain_from_swap_resp(side, chain_swap_details, our_pubkey)?;
                Ok(SwapScriptImpl::liquid(script))
            }
        };
        Ok(Self::new(
            script?,
            if amount > 0 {
                Some(Amount::from_sat(amount))
            } else {
                None
            },
            None,
        ))
    }

    /// Cooperatively claim a submarine swap with Boltz.
    ///
    /// This function should be called when the swap status is `transaction.claim.pending`, indicating
    /// that Boltz has detected the on-chain funding transaction and has paid the invoice.
    /// The function will verify that boltz indeed has paid the given `invoice` by checking the returned preimage
    /// before sending the partial signature for the claim transaction of boltz.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::cooperative_claim`](super::swap::SubmarineSwap::cooperative_claim),
    /// which also checks that `invoice` is the invoice of the swap.
    #[deprecated(note = "low-level, will become private; use SubmarineSwap::cooperative_claim")]
    pub async fn submarine_cooperative_claim(
        &self,
        swap_id: &String,
        keys: &Keypair,
        invoice: &str,
        boltz_api: &BoltzApiClientV2,
    ) -> Result<Value, Error> {
        if self.script.common().swap_type() != SwapType::Submarine {
            return Err(Error::Generic(
                "can only be called for submarine swaps".to_string(),
            ));
        }
        // Get claim tx details from Boltz
        let claim_tx_response = boltz_api.get_submarine_claim_tx_details(swap_id).await?;

        // Verify preimage matches invoice payment hash
        verify_submarine_preimage(invoice, &claim_tx_response.preimage)?;
        validations::validate_presented_preimage_hashlock(
            &claim_tx_response.preimage,
            &self.hashlock(),
        )?;

        self.validate_cooperative_counterparty(&claim_tx_response.public_key)?;

        // Generate partial signature
        let (partial_sig, pub_nonce) = self.script.common().partial_sign(
            keys,
            &claim_tx_response.pub_nonce.to_string(),
            &claim_tx_response.transaction_hash.to_string(),
        )?;

        boltz_api
            .post_submarine_claim_tx_details(swap_id, pub_nonce, partial_sig)
            .await
    }

    /// Initiates a cooperative claim for a chain swap with Boltz.
    ///
    /// This function should be called when the swap status is `transaction.server.confirmed`,
    /// It creates a partial signature for boltz's side of the transaction, and returns a Cooperative struct which
    /// can be passed to `sign_claim` where it is used in exchange for the signature for our own claim transaction.
    ///
    /// Deprecated: this will become private. Use
    /// [`ChainSwap::claim`](super::swap::ChainSwap::claim) with
    /// [`ChainClaimParams::refund_keys`](super::swap::ChainClaimParams::refund_keys)
    /// set, which signs Boltz's claim of the user's lockup in the same exchange.
    #[deprecated(
        note = "low-level, will become private; use ChainSwap::claim with ChainClaimParams::refund_keys"
    )]
    pub async fn cooperative_chain_claim<'a>(
        &self,
        our_refund_keys: &Keypair,
        swap_id: &String,
        boltz_api: &'a BoltzApiClientV2,
    ) -> Result<Cooperative<'a>, Error> {
        let signature: Option<(musig::PartialSignature, musig::PublicNonce)> = match boltz_api
            .get_chain_claim_tx_details(swap_id)
            .await
        {
            Ok(claim_tx_response) => {
                if let Some(claim_tx_response) = claim_tx_response {
                    self.validate_cooperative_counterparty(&claim_tx_response.public_key)?;
                    Some(self.script.common().partial_sign(
                        our_refund_keys,
                        &claim_tx_response.pub_nonce,
                        &claim_tx_response.transaction_hash,
                    )?)
                } else {
                    None
                }
            }
            Err(Error::JSON(e)) => {
                log::warn!("Failed to parse chain claim tx details: {e} - continuing without signature as we may have already sent it");
                None
            }
            Err(e) => {
                return Err(e);
            }
        };

        Ok(Cooperative {
            boltz_api,
            swap_id: swap_id.clone(),
            signature,
        })
    }

    fn validate_cooperative_counterparty(
        &self,
        public_key: &bitcoin::PublicKey,
    ) -> Result<(), Error> {
        validations::validate_cooperative_counterparty(
            public_key,
            &self.script.common().receiver_pubkey(),
        )
    }

    #[allow(deprecated)]
    async fn get_cooperative<'a>(
        &self,
        tx_kind: SwapTxKind,
        options: Option<TransactionOptions>,
        boltz_client: &'a BoltzApiClientV2,
        swap_id: String,
    ) -> Result<Option<Cooperative<'a>>, Error> {
        let o = options.unwrap_or_default();
        match o.cooperative {
            true => match (self.script.common().swap_type(), tx_kind) {
                (SwapType::Chain, SwapTxKind::Claim) if !o.chain_claim_unsigned => {
                    let claim = o.chain_claim.ok_or(Error::Generic(
                        "Chain claim options are missing".to_string(),
                    ))?;
                    claim
                        .lockup_script
                        .cooperative_chain_claim(&claim.refund_keys, &swap_id, boltz_client)
                        .await
                        .map(Option::Some)
                }
                _ => Ok(Some(Cooperative {
                    boltz_api: boltz_client,
                    swap_id,
                    signature: None,
                })),
            },
            false => Ok(None),
        }
    }

    fn check_direct_transaction_inner(
        mrh_amount: Amount,
        network: Network,
        direct_tx: &BtcLikeTransaction,
        claim_address: &str,
        options: DirectTxOptions,
    ) -> Result<(), Error> {
        let amount = match direct_tx {
            BtcLikeTransaction::Bitcoin(_) => {
                Err(Error::Generic("Not implemented for mainchain".to_string()))
            }
            BtcLikeTransaction::Liquid(tx) => {
                let chain = LiquidChain::from(network);
                let address = elements::Address::parse_with_params(claim_address, chain.into())?;
                direct_liquid_output(tx, &address, chain, options.blinding_key)
                    .map(|(_, amount)| amount)
            }
        }?;

        validations::validate_direct_amount(amount, mrh_amount)
    }

    /// Checks that `direct_tx` pays `claim_address` at least the amount the
    /// magic routing hint of this swap promised, in L-BTC, and broadcasts it
    /// once it passed. Fails for a script that has no such amount: one not
    /// built with [`SwapScript::reverse_from_swap_resp`] on Liquid.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::verify_direct_payment`](super::swap::ReverseSwap::verify_direct_payment),
    /// which reads the transaction through the caller's chain client and
    /// checks its confirmation; this checks only the transaction it is handed.
    #[deprecated(note = "low-level, will become private; use ReverseSwap::verify_direct_payment")]
    pub async fn check_direct_transaction(
        &self,
        chain_client: &ChainClient,
        network: Network,
        direct_tx: &BtcLikeTransaction,
        claim_address: &str,
        options: DirectTxOptions,
    ) -> Result<(), Error> {
        SwapScript::check_direct_transaction_inner(
            validations::require_direct_amount(self.mrh_amount)?,
            network,
            direct_tx,
            claim_address,
            options,
        )?;
        chain_client.try_broadcast_tx(direct_tx).await
    }

    /// Parses the lockup transaction Boltz sent with a status update, as a
    /// transaction of this script's chain.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::verify_server_lockup`](super::swap::ReverseSwap::verify_server_lockup)
    /// or [`ChainSwap::verify_server_lockup`](super::swap::ChainSwap::verify_server_lockup),
    /// which read Boltz's lockup through the caller's chain client instead.
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::verify_server_lockup or ChainSwap::verify_server_lockup"
    )]
    pub async fn parse_lockup_transaction(
        &self,
        lockup_info: &TransactionInfo,
    ) -> Result<BtcLikeTransaction, Error> {
        let hex = lockup_info
            .hex
            .as_ref()
            .ok_or(Error::Generic("Lockup info is missing".to_string()))?;
        match self.script.clone() {
            SwapScriptImpl::Bitcoin(_) => BtcLikeTransaction::from_hex_bitcoin(hex),
            SwapScriptImpl::Liquid(_) => BtcLikeTransaction::from_hex_liquid(hex),
        }
    }

    async fn timeout_guard(
        &self,
        chain_client: &ChainClient,
        options: Option<&TransactionOptions>,
    ) -> Result<TimeoutGuard, Error> {
        let tip_height = match &self.script {
            SwapScriptImpl::Bitcoin(_) => {
                chain_client
                    .require_bitcoin_client()?
                    .get_tip_height()
                    .await?
            }
            SwapScriptImpl::Liquid(_) => {
                chain_client
                    .require_liquid_client()?
                    .get_tip_height()
                    .await?
            }
        };
        Ok(options
            .map(|options| options.timeout_guard)
            .unwrap_or_default()
            .with_tip_height(tip_height))
    }

    fn lockup_chain(&self) -> LockupChain {
        match &self.script {
            SwapScriptImpl::Bitcoin(_) => LockupChain::Bitcoin,
            SwapScriptImpl::Liquid(_) => LockupChain::Liquid,
        }
    }

    pub(crate) fn swap_type(&self) -> SwapType {
        self.script.common().swap_type()
    }

    pub(crate) fn hashlock(&self) -> bitcoin::hashes::hash160::Hash {
        match &self.script {
            SwapScriptImpl::Bitcoin(script) => script.hashlock,
            SwapScriptImpl::Liquid(script) => script.hashlock,
        }
    }

    pub(crate) fn validate_address(&self, chain: Chain, address: &str) -> Result<(), Error> {
        match (&self.script, chain) {
            (SwapScriptImpl::Bitcoin(script), Chain::Bitcoin(chain)) => {
                script.validate_address(chain, address.to_string())
            }
            (SwapScriptImpl::Liquid(script), Chain::Liquid(chain)) => {
                script.validate_address(chain, address.to_string())
            }
            _ => Err(Error::Protocol(
                "Swap script is not of the given chain".to_string(),
            )),
        }
    }

    pub(crate) fn side(&self) -> Option<Side> {
        match &self.script {
            SwapScriptImpl::Bitcoin(script) => script.side.clone(),
            SwapScriptImpl::Liquid(script) => script.side.clone(),
        }
    }

    fn timeout_height(&self) -> Option<u32> {
        match &self.script {
            SwapScriptImpl::Bitcoin(script) => script.timeout_height(),
            SwapScriptImpl::Liquid(script) => script.timeout_height(),
        }
    }

    fn additional_outputs_bitcoin(
        additional_outputs: &[(String, u64)],
        network: bitcoin::Network,
    ) -> Result<Vec<(bitcoin::Address, u64)>, Error> {
        additional_outputs
            .iter()
            .map(|(address, amount)| {
                let address = validations::validate_bitcoin_address_network(
                    bitcoin::Address::from_str(address)?,
                    network,
                )?;
                Ok((address, *amount))
            })
            .collect()
    }

    fn additional_outputs_liquid(
        additional_outputs: &[(String, u64)],
        params: &'static elements::AddressParams,
    ) -> Result<Vec<(elements::Address, u64)>, Error> {
        additional_outputs
            .iter()
            .map(|(address, amount)| {
                let address = elements::Address::parse_with_params(address, params)?;
                if address.blinding_pubkey.is_none() {
                    return Err(Error::Protocol(
                        "Additional output addresses must be confidential on Liquid.".to_string(),
                    ));
                }
                Ok((address, *amount))
            })
            .collect()
    }

    /// Construct a claim for the lockup of this swap.
    /// The lockup has to be confirmed and unspent, unless the chain it is on
    /// is opted out with [`TransactionOptions::with_zero_conf`]. Nothing is sent to Boltz
    /// before that holds.
    /// Fails, before anything is sent to Boltz, when the script has no expected
    /// lockup amount; see [`SwapScript::with_expected_lockup_amount`]. The
    /// lockup has to hold at least that amount.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](super::swap::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](super::swap::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    pub async fn construct_claim(
        &self,
        preimage: &Preimage,
        params: SwapTransactionParams<'_>,
    ) -> Result<BtcLikeTransaction, Error> {
        let expected_amount = validations::require_expected_lockup_amount(self.boltz_lockup)?;
        let options = params.options.as_ref();
        let (timeout_guard, cooperative) = self
            .claim_timeout_guard(
                params.chain_client,
                options,
                options.map(|o| o.cooperative).unwrap_or(true),
            )
            .await?;
        let lockup = self
            .check_lockup(
                params.chain_client,
                params.options.as_ref(),
                LockupAmount::AtLeast(expected_amount),
            )
            .await
            .map_err(|e| e.for_swap(&params.swap_id))?;
        self.sign_checked_claim(&lockup, timeout_guard, cooperative, preimage, params)
            .await
    }

    /// Fetches the chain tip and applies the timeout rule to a claim: fails at
    /// or after the lockup timeout unless opted in, and tells whether a
    /// `cooperative` claim may be signed together with Boltz.
    pub(crate) async fn claim_timeout_guard(
        &self,
        chain_client: &ChainClient,
        options: Option<&TransactionOptions>,
        cooperative: bool,
    ) -> Result<(TimeoutGuard, bool), Error> {
        let timeout_guard = self.timeout_guard(chain_client, options).await?;
        let cooperative = timeout_guard.claim_cooperative(self.timeout_height(), cooperative)?;
        Ok((timeout_guard, cooperative))
    }

    /// Finds the lockup of this swap through the chain client and checks it:
    /// it pays the swap's script, is confirmed and unspent unless its chain is
    /// opted into zero-conf, is L-BTC on Liquid, and holds `amount`. Under
    /// zero-conf, a lockup given with [`TransactionOptions::with_lockup_tx`]
    /// included, the chain client has to list it and know nothing that
    /// spends it.
    pub(crate) async fn check_lockup(
        &self,
        chain_client: &ChainClient,
        options: Option<&TransactionOptions>,
        amount: LockupAmount,
    ) -> Result<CheckedLockup, Error> {
        let lockup = self.find_lockup(chain_client, options, amount).await?;
        if !lockup.confirmed {
            self.require_unspent_unconfirmed_lockup(chain_client, &lockup)
                .await?;
        }
        Ok(lockup)
    }

    async fn find_lockup(
        &self,
        chain_client: &ChainClient,
        options: Option<&TransactionOptions>,
        amount: LockupAmount,
    ) -> Result<CheckedLockup, Error> {
        let lockup_tx = options.and_then(|o| o.lockup_tx.as_ref());
        if let Some(lockup_tx) = lockup_tx {
            chain_client.try_broadcast_tx(lockup_tx).await?;
        }
        let clients = chain_client;
        match &self.script {
            SwapScriptImpl::Bitcoin(script) => {
                let chain_client = chain_client.require_bitcoin_client()?;
                let script_pubkey = script.to_address(chain_client.network())?.script_pubkey();

                let lockup = lockup_tx
                    .map(|tx| {
                        tx.as_bitcoin().ok_or(Error::Generic(
                            "Lockup transaction is not a Bitcoin transaction".into(),
                        ))
                    })
                    .transpose()?;
                let expected = lockup
                    .map(|tx| {
                        script
                            .find_utxo(tx, chain_client.network())?
                            .ok_or_else(|| {
                                Error::Protocol("No Bitcoin UTXO detected for this script".into())
                            })
                    })
                    .transpose()?;
                let zero_conf = options.is_some_and(|o| o.zero_conf(self));
                let given = expected.is_some();
                let named = expected
                    .as_ref()
                    .map(|utxo| (utxo.0.txid.to_string(), utxo.0.vout));
                let candidates = match (zero_conf, expected) {
                    (true, Some(expected)) => vec![expected],
                    (true, None) => {
                        let confirmed = script
                            .fetch_confirmed_utxos(chain_client)
                            .await
                            .unwrap_or_default();
                        match confirmed.iter().any(|utxo| {
                            validations::pays_script(&utxo.1.script_pubkey, &script_pubkey)
                                && amount.prefers_confirmed(utxo.1.value)
                        }) {
                            true => confirmed,
                            false => script.fetch_utxos(chain_client).await?,
                        }
                    }
                    (false, Some(expected)) => script
                        .fetch_confirmed_utxos(chain_client)
                        .await?
                        .into_iter()
                        .filter(|utxo| utxo.0 == expected.0)
                        .collect(),
                    (false, None) => script.fetch_confirmed_utxos(chain_client).await?,
                };
                let Some(utxo) = candidates
                    .into_iter()
                    .filter(|utxo| validations::pays_script(&utxo.1.script_pubkey, &script_pubkey))
                    .max_by_key(|utxo| utxo.1.value)
                else {
                    let missing = validations::missing_bitcoin_lockup(zero_conf);
                    if !self.spent_in_block(clients, amount, named.as_ref()).await {
                        return Err(missing);
                    }
                    let may_be_confirming = !zero_conf
                        && !given
                        && script
                            .fetch_utxos(chain_client)
                            .await
                            .map_or(true, |listed| {
                                listed.iter().any(|other| {
                                    validations::pays_script(&other.1.script_pubkey, &script_pubkey)
                                        && amount.may_confirm_as_lockup(other.1.value)
                                })
                            });
                    return Err(match may_be_confirming {
                        true => missing,
                        false => Error::LockupSpent,
                    });
                };
                let chosen = utxo.1.value;
                if !zero_conf && !given && amount.wants_larger(chosen) {
                    let confirming = script.fetch_utxos(chain_client).await?.iter().any(|other| {
                        validations::pays_script(&other.1.script_pubkey, &script_pubkey)
                            && amount.may_be_confirming(chosen, other.1.value)
                    });
                    validations::validate_no_confirming_lockup(confirming)?;
                }
                amount.validate(utxo.1.value, utxo.0.txid.to_string(), utxo.0.vout)?;

                Ok(CheckedLockup {
                    amount: utxo.1.value,
                    confirmed: !zero_conf,
                    output: LockupOutput::Bitcoin(utxo.0, utxo.1),
                })
            }
            SwapScriptImpl::Liquid(script) => {
                let chain_client = chain_client.require_liquid_client()?;
                let network = chain_client.network();

                let zero_conf = options.is_some_and(|o| o.zero_conf(self));
                let utxo = match lockup_tx {
                    Some(tx) => {
                        let tx = tx.as_liquid().ok_or(Error::Generic(
                            "Lockup transaction is not a Liquid transaction".to_string(),
                        ))?;
                        script.find_utxo(tx, network).await?
                    }
                    None => match script
                        .fetch_claim_utxo(chain_client, amount, zero_conf)
                        .await?
                    {
                        Some(utxo) => utxo,
                        None => {
                            return Err(match self.spent_in_block(clients, amount, None).await {
                                true => Error::LockupSpent,
                                false => Error::LockupNotVisible,
                            })
                        }
                    },
                };
                validations::validate_liquid_lockup_script(
                    &utxo.1.script_pubkey,
                    &script.to_address(network)?.script_pubkey(),
                )?;

                if !zero_conf {
                    script
                        .require_confirmed_lockup(chain_client, utxo.0)
                        .await?;
                }
                let secrets = super::liquid::unblind_utxo(
                    network,
                    utxo.1.clone(),
                    script.blinding_key.secret_key(),
                )?;
                let value = Amount::from_sat(secrets.value);
                amount.validate(value, utxo.0.txid.to_string(), utxo.0.vout)?;

                Ok(CheckedLockup {
                    amount: value,
                    confirmed: !zero_conf,
                    output: LockupOutput::Liquid(utxo.0, Box::new(utxo.1)),
                })
            }
        }
    }

    /// Reads a lockup that [`Self::check_lockup`] returned again and fails
    /// unless it is still confirmed and unspent: with
    /// [`Error::LockupSpent`] once a confirmed transaction spends it, and
    /// with [`Error::LockupNotConfirmed`] otherwise. One call to the chain
    /// client while the lockup is there, a second one when it is not.
    async fn recheck_lockup(
        &self,
        chain_client: &ChainClient,
        lockup: &CheckedLockup,
    ) -> Result<(), Error> {
        match (&self.script, &lockup.output) {
            (SwapScriptImpl::Bitcoin(script), LockupOutput::Bitcoin(outpoint, _)) => {
                let confirmed = script
                    .fetch_confirmed_utxos(chain_client.require_bitcoin_client()?)
                    .await?;
                let still_confirmed = confirmed.iter().any(|utxo| utxo.0 == *outpoint);
                if !still_confirmed && self.named_spent_in_block(chain_client, outpoint).await {
                    return Err(Error::LockupSpent);
                }
                validations::validate_lockup_still_confirmed(still_confirmed)
            }
            (SwapScriptImpl::Liquid(script), LockupOutput::Liquid(outpoint, _)) => {
                script
                    .require_confirmed_lockup(chain_client.require_liquid_client()?, *outpoint)
                    .await
            }
            _ => Err(validations::foreign_lockup()),
        }
    }

    /// Whether a confirmed transaction spends the Bitcoin lockup `outpoint`,
    /// whatever it holds. See [`Self::spent_in_block`].
    async fn named_spent_in_block(
        &self,
        chain_client: &ChainClient,
        outpoint: &bitcoin::OutPoint,
    ) -> bool {
        self.spent_in_block(
            chain_client,
            LockupAmount::Trusted,
            Some(&(outpoint.txid.to_string(), outpoint.vout)),
        )
        .await
    }

    /// Reads a lockup that [`Self::check_lockup`] returned under zero-conf
    /// again: the chain client has to list it among the outputs at the swap
    /// address and know no transaction that spends it, unconfirmed ones
    /// included. Fails with [`Error::LockupNotVisible`] while it is not
    /// listed, and with [`Error::LockupSpent`] once it is known to be spent.
    async fn require_unspent_unconfirmed_lockup(
        &self,
        chain_client: &ChainClient,
        lockup: &CheckedLockup,
    ) -> Result<(), Error> {
        match (&self.script, &lockup.output) {
            (SwapScriptImpl::Bitcoin(script), LockupOutput::Bitcoin(outpoint, _)) => {
                let client = chain_client.require_bitcoin_client()?;
                let address = script.to_address(client.network())?;
                let listed = client
                    .get_address_utxos(&address)
                    .await?
                    .iter()
                    .any(|utxo| utxo.0 == *outpoint);
                if !listed && self.named_spent_in_block(chain_client, outpoint).await {
                    return Err(Error::LockupSpent);
                }
                let unspent = listed && client.is_unspent(&address, *outpoint).await?;
                validations::validate_unconfirmed_lockup(listed, unspent)
            }
            (SwapScriptImpl::Liquid(script), LockupOutput::Liquid(outpoint, _)) => {
                let client = chain_client.require_liquid_client()?;
                let address = script.to_address(client.network())?;
                let listed = client
                    .get_address_utxos(&address)
                    .await?
                    .iter()
                    .any(|utxo| utxo.0 == *outpoint);
                if !listed {
                    let status = client.get_lockup_status(&address, *outpoint).await?;
                    return Err(validations::unlisted_lockup(status));
                }
                let unspent = client.is_unspent(&address, *outpoint).await?;
                validations::validate_unconfirmed_lockup(listed, unspent)
            }
            _ => Err(validations::foreign_lockup()),
        }
    }

    /// Reads a lockup that [`Self::check_lockup`] returned again before it
    /// is claimed: one checked confirmed has to be confirmed and unspent
    /// still, whatever the zero-conf option of the claim says; one checked
    /// under zero-conf has to be listed and unspent still.
    pub(crate) async fn recheck_claim_lockup(
        &self,
        chain_client: &ChainClient,
        lockup: &CheckedLockup,
    ) -> Result<(), Error> {
        match lockup.confirmed {
            true => self.recheck_lockup(chain_client, lockup).await,
            false => {
                self.require_unspent_unconfirmed_lockup(chain_client, lockup)
                    .await
            }
        }
    }

    /// Every unspent output the chain client lists at the address of this
    /// script, confirmed or not. One that a transaction the client knows
    /// spends, an unconfirmed one included, is left out: a Bitcoin client
    /// lists an output until its spend confirms, which would show a claim
    /// just broadcast as coins left behind. On Liquid the amount is `None`
    /// for an output the swap's blinding key does not unblind to L-BTC.
    pub(crate) async fn unspent_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<UnspentOutput>, Error> {
        match &self.script {
            SwapScriptImpl::Bitcoin(script) => {
                let client = chain_client.require_bitcoin_client()?;
                let address = script.to_address(client.network())?;
                let script_pubkey = address.script_pubkey();
                let listed = script.fetch_utxos(client).await?;
                let confirmed = script.fetch_confirmed_utxos(client).await?;
                let mut outputs = Vec::new();
                for (outpoint, output) in listed {
                    if !validations::pays_script(&output.script_pubkey, &script_pubkey)
                        || !client.is_unspent(&address, outpoint).await?
                    {
                        continue;
                    }
                    outputs.push(UnspentOutput {
                        txid: outpoint.txid.to_string(),
                        vout: outpoint.vout,
                        amount_sat: Some(output.value.to_sat()),
                        confirmed: confirmed.iter().any(|utxo| utxo.0 == outpoint),
                    });
                }
                Ok(outputs)
            }
            SwapScriptImpl::Liquid(script) => {
                let client = chain_client.require_liquid_client()?;
                let network = client.network();
                let address = script.to_address(network)?;
                let script_pubkey = address.script_pubkey();
                let mut outputs = Vec::new();
                for (outpoint, output) in client.get_address_utxos(&address).await? {
                    if !validations::pays_script(&output.script_pubkey, &script_pubkey) {
                        continue;
                    }
                    let confirmed = match client.get_lockup_status(&address, outpoint).await? {
                        LockupStatus::Confirmed => true,
                        LockupStatus::Unconfirmed => false,
                        LockupStatus::Spent => continue,
                    };
                    let amount_sat = super::liquid::unblind_utxo(
                        network,
                        output,
                        script.blinding_key.secret_key(),
                    )
                    .ok()
                    .map(|secrets| secrets.value);
                    outputs.push(UnspentOutput {
                        txid: outpoint.txid.to_string(),
                        vout: outpoint.vout,
                        amount_sat,
                        confirmed,
                    });
                }
                Ok(outputs)
            }
        }
    }

    /// Every output at the address of this script that a transaction the
    /// chain client knows spends, with that transaction: a claim or a refund,
    /// in a block or not. An output the chain client lists that does not pay
    /// the script is left out. On Liquid the amount is `None` for an output
    /// the swap's blinding key does not unblind to L-BTC.
    pub(crate) async fn spent_outputs(
        &self,
        chain_client: &ChainClient,
    ) -> Result<Vec<SpentOutput>, Error> {
        match &self.script {
            SwapScriptImpl::Bitcoin(script) => {
                let client = chain_client.require_bitcoin_client()?;
                let address = script.to_address(client.network())?;
                let script_pubkey = address.script_pubkey();
                Ok(client
                    .get_spent_address_outputs(&address)
                    .await?
                    .into_iter()
                    .filter(|spent| {
                        validations::pays_script(&spent.output.script_pubkey, &script_pubkey)
                    })
                    .map(|spent| SpentOutput {
                        txid: spent.outpoint.txid.to_string(),
                        vout: spent.outpoint.vout,
                        amount_sat: Some(spent.output.value.to_sat()),
                        spending_txid: spent.spending_txid.to_string(),
                        spend_confirmed: spent.spend.confirmed(),
                        spend_height: spent.spend.height(),
                    })
                    .collect())
            }
            SwapScriptImpl::Liquid(script) => {
                let client = chain_client.require_liquid_client()?;
                let network = client.network();
                let address = script.to_address(network)?;
                let script_pubkey = address.script_pubkey();
                Ok(client
                    .get_spent_address_outputs(&address)
                    .await?
                    .into_iter()
                    .filter(|spent| {
                        validations::pays_script(&spent.output.script_pubkey, &script_pubkey)
                    })
                    .map(|spent| SpentOutput {
                        txid: spent.outpoint.txid.to_string(),
                        vout: spent.outpoint.vout,
                        amount_sat: super::liquid::unblind_utxo(
                            network,
                            spent.output,
                            script.blinding_key.secret_key(),
                        )
                        .ok()
                        .map(|secrets| secrets.value),
                        spending_txid: spent.spending_txid.to_string(),
                        spend_confirmed: spent.spend.confirmed(),
                        spend_height: spent.spend.height(),
                    })
                    .collect())
            }
        }
    }

    /// Whether a confirmed transaction spends an output at the address of
    /// this script that `amount` accepts as the lockup: `named` alone when
    /// the lockup is known. False when the chain client cannot list spent
    /// outputs or the read fails, so that the caller keeps its retryable
    /// error.
    async fn spent_in_block(
        &self,
        chain_client: &ChainClient,
        amount: LockupAmount,
        named: Option<&(String, u32)>,
    ) -> bool {
        match self.spent_outputs(chain_client).await {
            Ok(spent) => spent.iter().any(|output| {
                output.spend_confirmed
                    && amount.accepts(output.amount_sat.map(Amount::from_sat))
                    && named.is_none_or(|(txid, vout)| output.txid == *txid && output.vout == *vout)
            }),
            Err(error) => {
                log::debug!(
                    "Spent outputs at the lockup address were not read: {}",
                    error.message()
                );
                false
            }
        }
    }

    /// Fails, before a claim is signed, when `preimage` does not open the
    /// hashlock of this script or `destination` is not an address of the
    /// chain client's network.
    pub(crate) fn validate_claim_inputs(
        &self,
        chain_client: &ChainClient,
        preimage: &Preimage,
        destination: &str,
    ) -> Result<(), Error> {
        validations::validate_preimage_hashlock(
            preimage,
            &self.hashlock(),
            "No preimage provided while signing.",
        )?;
        match &self.script {
            SwapScriptImpl::Bitcoin(_) => {
                let network = chain_client.require_bitcoin_client()?.network();
                super::bitcoin::parse_output_address(destination, network).map(|_| ())
            }
            SwapScriptImpl::Liquid(_) => {
                let network = chain_client.require_liquid_client()?.network();
                super::liquid::parse_output_address(destination, network).map(|_| ())
            }
        }
    }

    /// Builds and signs the claim of a lockup that [`Self::check_lockup`]
    /// returned. Boltz is contacted only when `cooperative` is set.
    async fn require_unspent_lockup(
        &self,
        chain_client: &ChainClient,
        lockup: &CheckedLockup,
    ) -> Result<(), Error> {
        let unspent = match (&self.script, &lockup.output) {
            (SwapScriptImpl::Bitcoin(script), LockupOutput::Bitcoin(outpoint, _)) => {
                let client = chain_client.require_bitcoin_client()?;
                let address = script.to_address(client.network())?;
                client.is_unspent(&address, *outpoint).await?
            }
            (SwapScriptImpl::Liquid(script), LockupOutput::Liquid(outpoint, _)) => {
                let client = chain_client.require_liquid_client()?;
                let address = script.to_address(client.network())?;
                client.is_unspent(&address, *outpoint).await?
            }
            _ => return Err(validations::foreign_lockup()),
        };
        validations::validate_late_claim(unspent)
    }

    #[allow(deprecated)]
    pub(crate) async fn sign_checked_claim(
        &self,
        lockup: &CheckedLockup,
        timeout_guard: TimeoutGuard,
        cooperative: bool,
        preimage: &Preimage,
        params: SwapTransactionParams<'_>,
    ) -> Result<BtcLikeTransaction, Error> {
        let additional_outputs = params
            .options
            .as_ref()
            .map(|options| options.additional_outputs.clone())
            .unwrap_or_default();
        if timeout_guard.timeout_reached(self.timeout_height()) {
            self.require_unspent_lockup(params.chain_client, lockup)
                .await?;
        }

        match (&self.script, &lockup.output) {
            (SwapScriptImpl::Bitcoin(script), LockupOutput::Bitcoin(outpoint, output)) => {
                let chain_client = params.chain_client.require_bitcoin_client()?;
                validations::validate_lockup_belongs_to_swap(
                    &output.script_pubkey,
                    &script.to_address(chain_client.network())?.script_pubkey(),
                )?;

                let mut tx = BtcSwapTx::new_claim_with_utxo(
                    script.as_ref().clone(),
                    params.output_address.clone(),
                    chain_client,
                    (*outpoint, output.clone()),
                )?
                .with_additional_outputs(Self::additional_outputs_bitcoin(
                    &additional_outputs,
                    chain_client.network().into(),
                )?);

                let cooperative = match cooperative {
                    true => {
                        self.get_cooperative(
                            SwapTxKind::Claim,
                            params.options.clone(),
                            params.boltz_client,
                            params.swap_id.clone(),
                        )
                        .await?
                    }
                    false => None,
                };
                tx.timeout_guard = timeout_guard;
                tx.sign_claim(
                    &params.keys,
                    preimage,
                    lockup.amount.to_sat(),
                    params.fee,
                    cooperative,
                )
                .await
                .map(BtcLikeTransaction::bitcoin)
            }
            (SwapScriptImpl::Liquid(script), LockupOutput::Liquid(outpoint, output)) => {
                let chain_client = params.chain_client.require_liquid_client()?;
                validations::validate_lockup_belongs_to_swap(
                    &output.script_pubkey,
                    &script.to_address(chain_client.network())?.script_pubkey(),
                )?;

                let tx = LBtcSwapTx::claim_with_utxo(
                    script.as_ref().clone(),
                    params.output_address.clone(),
                    chain_client,
                    (*outpoint, output.as_ref().clone()),
                    timeout_guard,
                )
                .await?
                .with_additional_outputs(Self::additional_outputs_liquid(
                    &additional_outputs,
                    chain_client.network().into(),
                )?);

                let cooperative = match cooperative {
                    true => {
                        self.get_cooperative(
                            SwapTxKind::Claim,
                            params.options.clone(),
                            params.boltz_client,
                            params.swap_id.clone(),
                        )
                        .await?
                    }
                    false => None,
                };
                tx.sign_claim(
                    &params.keys,
                    preimage,
                    lockup.amount.to_sat(),
                    params.fee,
                    cooperative,
                    true,
                )
                .await
                .map(BtcLikeTransaction::liquid)
            }
            _ => Err(validations::foreign_lockup()),
        }
    }

    /// Construct a refund of the user's lockup of this swap.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::refund`](super::swap::SubmarineSwap::refund) or
    /// [`ChainSwap::refund`](super::swap::ChainSwap::refund).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::refund or ChainSwap::refund"
    )]
    #[allow(deprecated)]
    pub async fn construct_refund(
        &self,
        params: SwapTransactionParams<'_>,
    ) -> Result<BtcLikeTransaction, Error> {
        let additional_outputs = params
            .options
            .as_ref()
            .map(|options| options.additional_outputs.clone())
            .unwrap_or_default();
        let timeout_margin = params
            .options
            .as_ref()
            .map(|options| options.timeout_guard)
            .unwrap_or_default()
            .margin();
        let cooperative = self
            .get_cooperative(
                SwapTxKind::Refund,
                params.options,
                params.boltz_client,
                params.swap_id.clone(),
            )
            .await?;

        match self.script.clone() {
            SwapScriptImpl::Bitcoin(script) => {
                let chain_client = params.chain_client.require_bitcoin_client()?;
                let tx = BtcSwapTx::new_refund(
                    script.as_ref().clone(),
                    &params.output_address,
                    chain_client,
                    params.boltz_client,
                    params.swap_id.clone(),
                )
                .await?
                .with_additional_outputs(Self::additional_outputs_bitcoin(
                    &additional_outputs,
                    chain_client.network().into(),
                )?)
                .with_timeout_margin(timeout_margin)?;
                tx.sign_refund(&params.keys, params.fee, cooperative)
                    .await
                    .map(BtcLikeTransaction::bitcoin)
            }
            SwapScriptImpl::Liquid(script) => {
                let chain_client = params.chain_client.require_liquid_client()?;
                let tx = LBtcSwapTx::new_refund(
                    script.as_ref().clone(),
                    &params.output_address,
                    chain_client,
                    params.boltz_client,
                    params.swap_id.clone(),
                )
                .await?
                .with_additional_outputs(Self::additional_outputs_liquid(
                    &additional_outputs,
                    chain_client.network().into(),
                )?)
                .with_timeout_margin(timeout_margin)?;
                tx.sign_refund(&params.keys, params.fee, cooperative, true)
                    .await
                    .map(BtcLikeTransaction::liquid)
            }
        }
    }
}

#[cfg(test)]
#[allow(deprecated)]
mod tests {
    use super::*;
    use bitcoin::{
        absolute::LockTime,
        hashes::{hash160, Hash},
        PublicKey,
    };
    use elements::{
        confidential::Value, OutPoint, Script, Sequence, Transaction, TxIn, TxInWitness, TxOut,
        TxOutWitness,
    };

    // Helper function to generate a regtest address
    fn generate_regtest_address() -> String {
        use bitcoin::key::rand::thread_rng;
        let network = Network::Regtest;
        let chain = LiquidChain::from(network);
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let keypair = bitcoin::secp256k1::Keypair::new(&secp, &mut thread_rng());

        let addr = elements::Address::p2wpkh(
            &elements::bitcoin::PublicKey::new(keypair.public_key()),
            None,
            chain.into(),
        );

        addr.to_string()
    }

    // Helper function to create a Liquid transaction with explicit value
    fn create_liquid_tx_explicit(address: &str, amount: u64) -> BtcLikeTransaction {
        let network = Network::Regtest;
        let chain = LiquidChain::from(network);
        let addr = elements::Address::parse_with_params(address, chain.into()).unwrap();
        let script_pubkey = addr.script_pubkey();

        // Use the regtest LBTC asset
        let asset = chain.bitcoin();

        let tx = Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::default(),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                asset_issuance: elements::AssetIssuance::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![
                TxOut {
                    asset: confidential::Asset::Explicit(asset),
                    value: Value::Explicit(amount),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: script_pubkey.clone(),
                    witness: TxOutWitness::default(),
                },
                // Add a fee output
                TxOut {
                    asset: confidential::Asset::Explicit(asset),
                    value: Value::Explicit(1000),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: Script::new(),
                    witness: TxOutWitness::default(),
                },
            ],
        };

        BtcLikeTransaction::Liquid(tx)
    }

    #[test]
    fn cooperative_counterparty_rejects_unexpected_key() {
        use bitcoin::key::rand::thread_rng;

        let secp = Secp256k1::new();
        let receiver_keys = Keypair::new(&secp, &mut thread_rng());
        let sender_keys = Keypair::new(&secp, &mut thread_rng());
        let unexpected_keys = Keypair::new(&secp, &mut thread_rng());
        let public_key = |keys: &Keypair| PublicKey {
            compressed: true,
            inner: keys.public_key(),
        };
        let script = SwapScript::new(
            SwapScriptImpl::bitcoin(BtcSwapScript {
                swap_type: SwapType::Submarine,
                side: None,
                funding_addrs: None,
                hashlock: hash160::Hash::hash(&[0; 32]),
                receiver_pubkey: public_key(&receiver_keys),
                locktime: LockTime::from_consensus(200),
                sender_pubkey: public_key(&sender_keys),
            }),
            None,
            None,
        );

        assert!(script
            .validate_cooperative_counterparty(&public_key(&unexpected_keys))
            .is_err());
    }

    fn test_public_key(keys: &Keypair) -> PublicKey {
        PublicKey {
            compressed: true,
            inner: keys.public_key(),
        }
    }

    fn unreachable_boltz() -> BoltzApiClientV2 {
        BoltzApiClientV2::new(
            "http://127.0.0.1:9".to_string(),
            Some(std::time::Duration::from_secs(1)),
        )
    }

    struct UnconfirmedBitcoinClient {
        script: BtcSwapScript,
    }

    #[macros::async_trait]
    impl BitcoinClient for UnconfirmedBitcoinClient {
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
            assert_eq!(*address, self.script.to_address(self.network())?);
            Ok(vec![(
                bitcoin::OutPoint::null(),
                bitcoin::TxOut {
                    value: Amount::from_sat(100_000),
                    script_pubkey: address.script_pubkey(),
                },
            )])
        }

        async fn get_confirmed_address_utxos(
            &self,
            _address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            Ok(Vec::new())
        }

        async fn is_unspent(
            &self,
            _address: &bitcoin::Address,
            outpoint: bitcoin::OutPoint,
        ) -> Result<bool, Error> {
            assert_eq!(outpoint, bitcoin::OutPoint::null());
            Ok(true)
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: bitcoin::Txid) -> Result<bitcoin::Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(
            &self,
            _signed_tx: &bitcoin::Transaction,
        ) -> Result<bitcoin::Txid, Error> {
            unreachable!()
        }

        fn network(&self) -> crate::network::BitcoinChain {
            crate::network::BitcoinChain::BitcoinRegtest
        }
    }

    fn bitcoin_claim_script(swap_type: SwapType, side: Option<Side>) -> (BtcSwapScript, Keypair) {
        use bitcoin::key::rand::thread_rng;

        let secp = Secp256k1::new();
        let our_keys = Keypair::new(&secp, &mut thread_rng());
        let boltz_keys = Keypair::new(&secp, &mut thread_rng());
        let script = BtcSwapScript {
            swap_type,
            side,
            funding_addrs: None,
            hashlock: hash160::Hash::hash(&[0; 32]),
            receiver_pubkey: test_public_key(&our_keys),
            locktime: LockTime::from_consensus(200),
            sender_pubkey: test_public_key(&boltz_keys),
        };
        (script, our_keys)
    }

    async fn bitcoin_claim(
        script: BtcSwapScript,
        keys: Keypair,
        options: TransactionOptions,
    ) -> Error {
        let chain_client = ChainClient::new().with_bitcoin(UnconfirmedBitcoinClient {
            script: script.clone(),
        });
        let boltz_client = unreachable_boltz();
        SwapScript::from_bitcoin(script)
            .with_expected_lockup_amount(Amount::from_sat(100_000))
            .construct_claim(
                &Preimage::random(),
                SwapTransactionParams {
                    keys,
                    output_address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(),
                    fee: Fee::Absolute(500),
                    swap_id: "id".to_string(),
                    chain_client: &chain_client,
                    boltz_client: &boltz_client,
                    options: Some(options),
                },
            )
            .await
            .unwrap_err()
    }

    #[macros::async_test_all]
    async fn bitcoin_claim_needs_a_confirmed_lockup_by_default() {
        let (script, keys) = bitcoin_claim_script(SwapType::ReverseSubmarine, None);
        let err = bitcoin_claim(
            script,
            keys,
            TransactionOptions::default().with_cooperative(false),
        )
        .await;

        assert!(matches!(err, Error::LockupNotConfirmed));
    }

    #[macros::async_test_all]
    async fn liquid_zero_conf_does_not_allow_an_unconfirmed_bitcoin_claim() {
        let (script, keys) = bitcoin_claim_script(SwapType::ReverseSubmarine, None);
        let err = bitcoin_claim(
            script,
            keys,
            TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf(ZeroConfGuard {
                    bitcoin: false,
                    liquid: true,
                }),
        )
        .await;

        assert!(matches!(err, Error::LockupNotConfirmed));
    }

    #[macros::async_test_all]
    async fn bitcoin_zero_conf_allows_an_unconfirmed_bitcoin_claim() {
        let (script, keys) = bitcoin_claim_script(SwapType::ReverseSubmarine, None);
        let err = bitcoin_claim(
            script,
            keys,
            TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf(ZeroConfGuard {
                    bitcoin: true,
                    liquid: false,
                }),
        )
        .await;

        assert!(err.message().starts_with("Preimage hashlock mismatch"));
    }

    #[macros::async_test_all]
    async fn unconfirmed_chain_claim_does_not_contact_boltz() {
        let (script, keys) = bitcoin_claim_script(SwapType::Chain, Some(Side::Claim));
        let (lockup_script, refund_keys) =
            bitcoin_claim_script(SwapType::Chain, Some(Side::Lockup));
        let err = bitcoin_claim(
            script,
            keys,
            TransactionOptions::default()
                .with_chain_claim(refund_keys, SwapScript::from_bitcoin(lockup_script)),
        )
        .await;

        assert!(matches!(err, Error::LockupNotConfirmed));
    }

    struct StatusLiquidClient {
        status: crate::network::LockupStatus,
        lockup: TxOut,
    }

    #[macros::async_trait]
    impl LiquidClient for StatusLiquidClient {
        async fn get_lockup_status(
            &self,
            _address: &elements::Address,
            _outpoint: OutPoint,
        ) -> Result<crate::network::LockupStatus, Error> {
            Ok(self.status)
        }

        async fn get_address_utxo(
            &self,
            address: &elements::Address,
        ) -> Result<Option<(OutPoint, TxOut)>, Error> {
            assert_eq!(address.script_pubkey(), self.lockup.script_pubkey);
            Ok(Some((OutPoint::default(), self.lockup.clone())))
        }

        async fn is_unspent(
            &self,
            _address: &elements::Address,
            outpoint: OutPoint,
        ) -> Result<bool, Error> {
            assert_eq!(outpoint, OutPoint::default());
            Ok(self.status != crate::network::LockupStatus::Spent)
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            Ok(elements::BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::LiquidRegtest
        }
    }

    async fn liquid_claim(
        status: crate::network::LockupStatus,
        options: TransactionOptions,
    ) -> Result<BtcLikeTransaction, Error> {
        use bitcoin::key::rand::thread_rng;

        let secp = Secp256k1::new();
        let our_keys = Keypair::new(&secp, &mut thread_rng());
        let boltz_keys = Keypair::new(&secp, &mut thread_rng());
        let zk_secp = elements::secp256k1_zkp::Secp256k1::new();
        let preimage = Preimage::random();
        let script = LBtcSwapScript {
            swap_type: SwapType::ReverseSubmarine,
            side: None,
            funding_addrs: None,
            hashlock: preimage.hash160,
            receiver_pubkey: test_public_key(&our_keys),
            locktime: elements::LockTime::from_consensus(200),
            sender_pubkey: test_public_key(&boltz_keys),
            blinding_key: elements::secp256k1_zkp::Keypair::new(&zk_secp, &mut thread_rng()),
        };
        let chain = LiquidChain::LiquidRegtest;
        let lockup = crate::swaps::liquid::tests::blinded_output(
            &script.to_address(chain).unwrap().script_pubkey(),
            chain.bitcoin(),
            100_000,
            script.blinding_key.public_key(),
        );
        let destination = elements::Address::p2wpkh(
            &test_public_key(&our_keys),
            Some(script.blinding_key.public_key()),
            chain.into(),
        );
        let chain_client = ChainClient::new().with_liquid(StatusLiquidClient { status, lockup });
        let boltz_client = unreachable_boltz();
        SwapScript::from_liquid(script)
            .with_expected_lockup_amount(Amount::from_sat(100_000))
            .construct_claim(
                &preimage,
                SwapTransactionParams {
                    keys: our_keys,
                    output_address: destination.to_string(),
                    fee: Fee::Absolute(500),
                    swap_id: "id".to_string(),
                    chain_client: &chain_client,
                    boltz_client: &boltz_client,
                    options: Some(options),
                },
            )
            .await
    }

    #[macros::async_test_all]
    async fn liquid_claim_needs_a_confirmed_lockup_by_default() {
        let claimed = liquid_claim(
            crate::network::LockupStatus::Unconfirmed,
            TransactionOptions::default().with_cooperative(false),
        )
        .await;

        assert!(matches!(claimed, Err(Error::LockupNotConfirmed)));
    }

    #[macros::async_test_all]
    async fn bitcoin_zero_conf_does_not_allow_an_unconfirmed_liquid_claim() {
        let claimed = liquid_claim(
            crate::network::LockupStatus::Unconfirmed,
            TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf(ZeroConfGuard {
                    bitcoin: true,
                    liquid: false,
                }),
        )
        .await;

        assert!(matches!(claimed, Err(Error::LockupNotConfirmed)));
    }

    #[macros::async_test_all]
    async fn liquid_claim_refuses_a_spent_lockup() {
        let claimed = liquid_claim(
            crate::network::LockupStatus::Spent,
            TransactionOptions::default().with_cooperative(false),
        )
        .await;

        assert!(matches!(claimed, Err(Error::LockupSpent)));
    }

    #[macros::async_test_all]
    async fn liquid_zero_conf_skips_the_confirmation_check() {
        let claimed = liquid_claim(
            crate::network::LockupStatus::Unconfirmed,
            TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf(ZeroConfGuard {
                    bitcoin: false,
                    liquid: true,
                }),
        )
        .await;

        let tx = claimed.unwrap();
        assert_eq!(
            tx.as_liquid().unwrap().input[0]
                .witness
                .script_witness
                .len(),
            4
        );
    }

    struct DirectLiquidClient {
        tx: Transaction,
        status: crate::network::LockupStatus,
    }

    #[macros::async_trait]
    impl LiquidClient for DirectLiquidClient {
        async fn get_lockup_status(
            &self,
            _address: &elements::Address,
            outpoint: OutPoint,
        ) -> Result<crate::network::LockupStatus, Error> {
            assert_eq!(outpoint.txid, self.tx.txid());
            Ok(self.status)
        }

        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(OutPoint, TxOut)>, Error> {
            unreachable!()
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            unreachable!()
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<Transaction, Error> {
            Ok(self.tx.clone())
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::LiquidRegtest
        }
    }

    fn direct_payment(
        tx: &BtcLikeTransaction,
        status: crate::network::LockupStatus,
    ) -> (ChainClient, String) {
        let tx = tx.as_liquid().unwrap().clone();
        let txid = tx.txid().to_string();
        (
            ChainClient::new().with_liquid(DirectLiquidClient { tx, status }),
            txid,
        )
    }

    #[macros::async_test_all]
    async fn direct_payment_of_at_least_the_expected_amount_is_verified() {
        use crate::network::LockupStatus;

        let address = generate_regtest_address();
        let tx = create_liquid_tx_explicit(&address, 100_000);
        let (chain_client, txid) = direct_payment(&tx, LockupStatus::Confirmed);

        for expected in [100_000, 99_999, 1] {
            let seen = verify_direct_payment(
                &chain_client,
                &txid,
                &address,
                None,
                Amount::from_sat(expected),
                false,
            )
            .await
            .unwrap();
            assert_eq!(seen.txid.to_string(), txid);
            assert_eq!(seen.vout, 0);
            assert_eq!(seen.amount, Amount::from_sat(100_000));
            assert!(seen.confirmed);
        }

        let error = verify_direct_payment(
            &chain_client,
            &txid,
            &address,
            None,
            Amount::from_sat(100_001),
            false,
        )
        .await
        .err()
        .unwrap();
        assert!(error
            .message()
            .starts_with("Amount received via direct transaction is less than expected"));
    }

    #[macros::async_test_all]
    async fn direct_payment_to_another_address_or_transaction_is_refused() {
        use crate::network::LockupStatus;

        let address = generate_regtest_address();
        let tx = create_liquid_tx_explicit(&address, 100_000);
        let (chain_client, txid) = direct_payment(&tx, LockupStatus::Confirmed);
        let expected = Amount::from_sat(100_000);

        let other_address = generate_regtest_address();
        let error =
            verify_direct_payment(&chain_client, &txid, &other_address, None, expected, false)
                .await
                .err()
                .unwrap();
        assert_eq!(error.message(), "No UTXO found for this script");

        let other_txid = create_liquid_tx_explicit(&address, 1)
            .as_liquid()
            .unwrap()
            .txid()
            .to_string();
        let error =
            verify_direct_payment(&chain_client, &other_txid, &address, None, expected, false)
                .await
                .err()
                .unwrap();
        assert!(error
            .message()
            .starts_with("Chain client returned a different transaction"));

        for (txid, address) in [
            ("not a txid", address.as_str()),
            (txid.as_str(), "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"),
            (txid.as_str(), "lq1qqvxk052kf3qtkxmrakx50a9gc3smqad2ync54hzntjt980kfej9kkfe0247rp5h4yzmdftsahhw64uy8pzfe7cpg4fgykm7cv"),
        ] {
            assert!(
                verify_direct_payment(&chain_client, txid, address, None, expected, false)
                    .await
                    .is_err()
            );
        }
    }

    #[macros::async_test_all]
    async fn direct_payment_needs_a_confirmation_unless_opted_in() {
        use crate::network::LockupStatus;

        let address = generate_regtest_address();
        let tx = create_liquid_tx_explicit(&address, 100_000);
        let expected = Amount::from_sat(100_000);

        let (unconfirmed, txid) = direct_payment(&tx, LockupStatus::Unconfirmed);
        let error = verify_direct_payment(&unconfirmed, &txid, &address, None, expected, false)
            .await
            .err()
            .unwrap();
        assert!(matches!(error, Error::LockupNotConfirmed), "{error:?}");
        let seen = verify_direct_payment(&unconfirmed, &txid, &address, None, expected, true)
            .await
            .unwrap();
        assert!(!seen.confirmed);

        let (spent, txid) = direct_payment(&tx, LockupStatus::Spent);
        let seen = verify_direct_payment(&spent, &txid, &address, None, expected, false)
            .await
            .unwrap();
        assert!(seen.confirmed);
    }

    #[macros::async_test_all]
    async fn direct_payment_in_another_asset_is_refused() {
        let address = generate_regtest_address();
        let mut tx = create_liquid_tx_explicit(&address, 100_000)
            .as_liquid()
            .unwrap()
            .clone();
        tx.output[0].asset =
            confidential::Asset::Explicit(elements::AssetId::from_byte_array([0x11; 32]));
        let (chain_client, txid) = direct_payment(
            &BtcLikeTransaction::Liquid(tx),
            crate::network::LockupStatus::Confirmed,
        );

        let error = verify_direct_payment(
            &chain_client,
            &txid,
            &address,
            None,
            Amount::from_sat(1),
            false,
        )
        .await
        .err()
        .unwrap();
        assert!(error.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::async_test_all]
    async fn check_direct_transaction_needs_an_amount_to_compare_with() {
        use bitcoin::key::rand::thread_rng;

        let secp = Secp256k1::new();
        let zk_secp = elements::secp256k1_zkp::Secp256k1::new();
        let script = SwapScript::from_liquid(LBtcSwapScript {
            swap_type: SwapType::ReverseSubmarine,
            side: None,
            funding_addrs: None,
            hashlock: hash160::Hash::hash(&[0; 32]),
            receiver_pubkey: test_public_key(&Keypair::new(&secp, &mut thread_rng())),
            locktime: elements::LockTime::from_consensus(200),
            sender_pubkey: test_public_key(&Keypair::new(&secp, &mut thread_rng())),
            blinding_key: elements::secp256k1_zkp::Keypair::new(&zk_secp, &mut thread_rng()),
        });
        let address = generate_regtest_address();
        let tx = create_liquid_tx_explicit(&address, 100_000);

        let error = script
            .check_direct_transaction(
                &ChainClient::new(),
                Network::Regtest,
                &tx,
                &address,
                DirectTxOptions::new(),
            )
            .await
            .unwrap_err();
        assert_eq!(
            error.message(),
            "No expected amount to check the direct payment against"
        );
    }

    #[test]
    fn test_check_direct_transaction_bitcoin_not_implemented() {
        let btc_tx = BtcLikeTransaction::Bitcoin(bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![],
            output: vec![],
        });

        let result = SwapScript::check_direct_transaction_inner(
            Amount::from_sat(100_000),
            Network::Regtest,
            &btc_tx,
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            DirectTxOptions::new(),
        );

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("Not implemented for mainchain"));
    }

    #[test]
    fn test_check_direct_transaction_liquid_explicit_success() {
        let address = generate_regtest_address();
        let amount = 100_000;

        let liquid_tx = create_liquid_tx_explicit(&address, amount);

        let result = SwapScript::check_direct_transaction_inner(
            Amount::from_sat(amount),
            Network::Regtest,
            &liquid_tx,
            &address,
            DirectTxOptions::new(),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn test_check_direct_transaction_liquid_wrong_asset() {
        let address = generate_regtest_address();
        let amount = 100_000;

        // Create a transaction with the wrong asset
        let network = Network::Regtest;
        let chain = LiquidChain::from(network);
        let addr = elements::Address::parse_with_params(&address, chain.into()).unwrap();
        let script_pubkey = addr.script_pubkey();

        // Use a wrong asset ID (just some random asset, not the regtest LBTC)
        let wrong_asset = elements::AssetId::from_str(
            "0000000000000000000000000000000000000000000000000000000000000001",
        )
        .unwrap();

        let tx = Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::default(),
                is_pegin: false,
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                asset_issuance: elements::AssetIssuance::default(),
                witness: TxInWitness::default(),
            }],
            output: vec![
                TxOut {
                    asset: confidential::Asset::Explicit(wrong_asset),
                    value: Value::Explicit(amount),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: script_pubkey.clone(),
                    witness: TxOutWitness::default(),
                },
                // Add a fee output
                TxOut {
                    asset: confidential::Asset::Explicit(wrong_asset),
                    value: Value::Explicit(1000),
                    nonce: confidential::Nonce::Null,
                    script_pubkey: Script::new(),
                    witness: TxOutWitness::default(),
                },
            ],
        };

        let liquid_tx = BtcLikeTransaction::Liquid(tx);

        let result = SwapScript::check_direct_transaction_inner(
            Amount::from_sat(amount),
            Network::Regtest,
            &liquid_tx,
            &address,
            DirectTxOptions::new(),
        );

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("asset") || err_msg.contains("Asset"));
    }

    #[test]
    fn test_check_direct_transaction_liquid_no_utxo_found() {
        let tx_address = generate_regtest_address();
        let different_address = generate_regtest_address();

        let liquid_tx = create_liquid_tx_explicit(&tx_address, 100_000);

        let result = SwapScript::check_direct_transaction_inner(
            Amount::from_sat(100_000),
            Network::Regtest,
            &liquid_tx,
            &different_address,
            DirectTxOptions::new(),
        );

        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("No UTXO found for this script"));
    }

    #[test]
    fn test_check_direct_transaction_amount_validation_less_than_expected() {
        let expected_amount = Amount::from_sat(100_000);
        let address = generate_regtest_address();
        let actual_amount = 50_000; // Less than expected

        let liquid_tx = create_liquid_tx_explicit(&address, actual_amount);

        let result = SwapScript::check_direct_transaction_inner(
            expected_amount,
            Network::Regtest,
            &liquid_tx,
            &address,
            DirectTxOptions::new(),
        );

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Amount received via direct transaction is less than expected"));
    }

    #[test]
    fn test_check_direct_transaction_amount_validation_equal() {
        let expected_amount = Amount::from_sat(100_000);
        let address = generate_regtest_address();

        let liquid_tx = create_liquid_tx_explicit(&address, expected_amount.to_sat());

        let result = SwapScript::check_direct_transaction_inner(
            expected_amount,
            Network::Regtest,
            &liquid_tx,
            &address,
            DirectTxOptions::new(),
        );

        assert!(result.is_ok());
    }

    #[test]
    fn test_check_direct_transaction_amount_validation_greater() {
        let expected_amount = Amount::from_sat(100_000);
        let address = generate_regtest_address();
        let actual_amount = 150_000; // Greater than expected

        let liquid_tx = create_liquid_tx_explicit(&address, actual_amount);

        let result = SwapScript::check_direct_transaction_inner(
            expected_amount,
            Network::Regtest,
            &liquid_tx,
            &address,
            DirectTxOptions::new(),
        );

        assert!(result.is_ok());
    }

    const TIMEOUT_HEIGHT: u32 = 200;
    const LOCKUP_SAT: u64 = 100_000;

    struct TipBitcoinClient {
        tip_height: Option<u32>,
    }

    fn lockup_utxo(address: &bitcoin::Address) -> (bitcoin::OutPoint, bitcoin::TxOut) {
        (
            bitcoin::OutPoint::default(),
            bitcoin::TxOut {
                value: Amount::from_sat(LOCKUP_SAT),
                script_pubkey: address.script_pubkey(),
            },
        )
    }

    #[macros::async_trait]
    impl BitcoinClient for TipBitcoinClient {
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
            Ok(vec![lockup_utxo(address)])
        }

        async fn get_confirmed_address_utxos(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            Ok(vec![lockup_utxo(address)])
        }

        async fn is_unspent(
            &self,
            address: &bitcoin::Address,
            outpoint: bitcoin::OutPoint,
        ) -> Result<bool, Error> {
            Ok(outpoint == lockup_utxo(address).0)
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            self.tip_height
                .ok_or(Error::Protocol("tip unavailable".to_string()))
        }

        async fn get_tx(&self, _txid: bitcoin::Txid) -> Result<BtcTransaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &BtcTransaction) -> Result<bitcoin::Txid, Error> {
            unreachable!()
        }

        fn network(&self) -> crate::network::BitcoinChain {
            crate::network::BitcoinChain::BitcoinRegtest
        }
    }

    struct TimeoutFixture {
        script: SwapScript,
        keys: Keypair,
        preimage: Preimage,
        chain_client: ChainClient,
        boltz_client: BoltzApiClientV2,
    }

    impl TimeoutFixture {
        fn new(swap_type: SwapType, kind: SwapTxKind, tip_height: Option<u32>) -> Self {
            use bitcoin::key::rand::thread_rng;

            let secp = Secp256k1::new();
            let receiver_keys = Keypair::new(&secp, &mut thread_rng());
            let sender_keys = Keypair::new(&secp, &mut thread_rng());
            let preimage = Preimage::random();
            let script = SwapScript::from_bitcoin(BtcSwapScript {
                swap_type,
                side: None,
                funding_addrs: None,
                hashlock: preimage.hash160,
                receiver_pubkey: PublicKey {
                    compressed: true,
                    inner: receiver_keys.public_key(),
                },
                locktime: LockTime::from_consensus(TIMEOUT_HEIGHT),
                sender_pubkey: PublicKey {
                    compressed: true,
                    inner: sender_keys.public_key(),
                },
            })
            .with_expected_lockup_amount(Amount::from_sat(LOCKUP_SAT));

            Self {
                script,
                keys: match kind {
                    SwapTxKind::Claim => receiver_keys,
                    SwapTxKind::Refund => sender_keys,
                },
                preimage,
                chain_client: ChainClient::new().with_bitcoin(TipBitcoinClient { tip_height }),
                boltz_client: BoltzApiClientV2::new(
                    "http://127.0.0.1:9".to_string(),
                    Some(std::time::Duration::from_secs(1)),
                ),
            }
        }

        fn params(&self, options: Option<TransactionOptions>) -> SwapTransactionParams<'_> {
            SwapTransactionParams {
                keys: self.keys,
                output_address: "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080".to_string(),
                fee: Fee::Absolute(500),
                swap_id: "id".to_string(),
                chain_client: &self.chain_client,
                boltz_client: &self.boltz_client,
                options,
            }
        }

        async fn claim(
            &self,
            options: Option<TransactionOptions>,
        ) -> Result<BtcTransaction, Error> {
            self.script
                .construct_claim(&self.preimage, self.params(options))
                .await
                .map(|tx| tx.as_bitcoin().unwrap().clone())
        }

        async fn refund(
            &self,
            options: Option<TransactionOptions>,
        ) -> Result<BtcTransaction, Error> {
            self.script
                .construct_refund(self.params(options))
                .await
                .map(|tx| tx.as_bitcoin().unwrap().clone())
        }
    }

    fn assert_script_path_claim(tx: &BtcTransaction) {
        assert_eq!(tx.input[0].witness.len(), 4);
        assert_eq!(tx.input[0].sequence, bitcoin::Sequence::ZERO);
    }

    fn assert_script_path_refund(tx: &BtcTransaction) {
        assert_eq!(tx.input[0].witness.len(), 3);
        assert_eq!(tx.lock_time, LockTime::from_consensus(TIMEOUT_HEIGHT));
    }

    #[test]
    fn options_timeout_margin_defaults_to_three_and_rejects_zero() {
        let options = TransactionOptions::default();
        assert_eq!(options.timeout_guard.margin(), 3);
        assert!(!options.timeout_guard.claim_after_timeout());
        assert_eq!(options.timeout_guard.tip_height(), None);

        assert!(matches!(
            options.clone().with_timeout_margin(0),
            Err(Error::Generic(_))
        ));
        assert_eq!(
            options
                .with_timeout_margin(255)
                .unwrap()
                .timeout_guard
                .margin(),
            255
        );
    }

    #[macros::async_test_all]
    async fn construct_claim_before_the_margin_asks_boltz() {
        let fixture = TimeoutFixture::new(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            Some(TIMEOUT_HEIGHT - 4),
        );

        assert!(matches!(
            fixture.claim(None).await.unwrap_err().preimage_sent_cause(),
            Error::HTTP(_)
        ));
        assert!(matches!(
            fixture
                .claim(Some(
                    TransactionOptions::default()
                        .with_timeout_margin(4)
                        .unwrap()
                        .with_cooperative(false)
                ))
                .await
                .map(|tx| tx.input[0].witness.len()),
            Ok(4)
        ));
    }

    #[macros::async_test_all]
    async fn construct_claim_names_the_swap_of_an_underfunded_lockup() {
        let mut fixture = TimeoutFixture::new(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            Some(TIMEOUT_HEIGHT - 50),
        );
        fixture.script = fixture
            .script
            .clone()
            .with_expected_lockup_amount(Amount::from_sat(LOCKUP_SAT + 1));

        let err = fixture.claim(None).await.unwrap_err();
        assert!(
            matches!(
                &err,
                Error::LockupUnderfunded { swap_id, amount_sat, expected_sat, .. }
                    if swap_id == "id" && *amount_sat == LOCKUP_SAT && *expected_sat == LOCKUP_SAT + 1
            ),
            "{err:?}"
        );
    }

    #[macros::async_test_all]
    async fn construct_claim_inside_the_margin_takes_the_script_path() {
        let fixture = TimeoutFixture::new(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            Some(TIMEOUT_HEIGHT - 3),
        );
        assert_script_path_claim(&fixture.claim(None).await.unwrap());

        let fixture = TimeoutFixture::new(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            Some(TIMEOUT_HEIGHT - 10),
        );
        assert_script_path_claim(
            &fixture
                .claim(Some(
                    TransactionOptions::default()
                        .with_timeout_margin(10)
                        .unwrap(),
                ))
                .await
                .unwrap(),
        );
    }

    #[macros::async_test_all]
    async fn construct_chain_claim_inside_the_margin_does_not_contact_boltz() {
        let lockup = TimeoutFixture::new(SwapType::Chain, SwapTxKind::Refund, None);
        let options = || {
            Some(TransactionOptions::default().with_chain_claim(lockup.keys, lockup.script.clone()))
        };

        let fixture =
            TimeoutFixture::new(SwapType::Chain, SwapTxKind::Claim, Some(TIMEOUT_HEIGHT - 4));
        assert!(matches!(
            fixture.claim(options()).await,
            Err(Error::HTTP(_))
        ));

        let fixture =
            TimeoutFixture::new(SwapType::Chain, SwapTxKind::Claim, Some(TIMEOUT_HEIGHT - 3));
        assert_script_path_claim(&fixture.claim(options()).await.unwrap());
    }

    #[macros::async_test_all]
    async fn construct_claim_at_or_after_the_timeout_needs_the_opt_in() {
        for tip in [TIMEOUT_HEIGHT, TIMEOUT_HEIGHT + 50] {
            let fixture =
                TimeoutFixture::new(SwapType::ReverseSubmarine, SwapTxKind::Claim, Some(tip));

            assert!(matches!(
                fixture.claim(None).await,
                Err(Error::LockupTimeoutReached)
            ));
            assert!(matches!(
                fixture
                    .claim(Some(TransactionOptions::default().with_cooperative(false)))
                    .await,
                Err(Error::LockupTimeoutReached)
            ));
            assert_script_path_claim(
                &fixture
                    .claim(Some(
                        TransactionOptions::default().with_claim_after_timeout(true),
                    ))
                    .await
                    .unwrap(),
            );
        }
    }

    #[macros::async_test_all]
    async fn construct_refund_before_the_margin_asks_boltz() {
        let fixture = TimeoutFixture::new(
            SwapType::Submarine,
            SwapTxKind::Refund,
            Some(TIMEOUT_HEIGHT - 4),
        );

        assert!(matches!(fixture.refund(None).await, Err(Error::HTTP(_))));
    }

    #[macros::async_test_all]
    async fn construct_refund_near_or_after_the_timeout_takes_the_script_path() {
        for tip in [TIMEOUT_HEIGHT - 3, TIMEOUT_HEIGHT, TIMEOUT_HEIGHT + 50] {
            let fixture = TimeoutFixture::new(SwapType::Submarine, SwapTxKind::Refund, Some(tip));
            assert_script_path_refund(&fixture.refund(None).await.unwrap());
        }

        let fixture = TimeoutFixture::new(
            SwapType::Submarine,
            SwapTxKind::Refund,
            Some(TIMEOUT_HEIGHT - 10),
        );
        assert_script_path_refund(
            &fixture
                .refund(Some(
                    TransactionOptions::default()
                        .with_timeout_margin(10)
                        .unwrap(),
                ))
                .await
                .unwrap(),
        );
    }

    #[macros::async_test_all]
    async fn construct_fails_closed_without_a_tip() {
        let fixture = TimeoutFixture::new(SwapType::ReverseSubmarine, SwapTxKind::Claim, None);
        for options in [
            None,
            Some(TransactionOptions::default().with_cooperative(false)),
        ] {
            assert_eq!(
                fixture.claim(options).await.unwrap_err().message(),
                "tip unavailable"
            );
        }

        let fixture = TimeoutFixture::new(SwapType::Submarine, SwapTxKind::Refund, None);
        for options in [
            None,
            Some(TransactionOptions::default().with_cooperative(false)),
        ] {
            assert_eq!(
                fixture.refund(options).await.unwrap_err().message(),
                "tip unavailable"
            );
        }
    }
}
