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
use crate::network::{BitcoinClient, Chain, LiquidChain, LiquidClient, Network};
use crate::swaps::bitcoin::{BtcSwapScript, BtcSwapTx};
use crate::swaps::fees::estimate_claim_fee;
use crate::swaps::liquid::{LBtcSwapScript, LBtcSwapTx};
use crate::util::fees::Fee;
use crate::util::invoice::LightningInvoice;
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
    zero_conf_bitcoin: bool,
    zero_conf_liquid: bool,
    cooperative: bool,
    chain_claim: Option<ChainClaim>,
    lockup_tx: Option<BtcLikeTransaction>,
    additional_outputs: Vec<(String, u64)>,
}

impl fmt::Debug for TransactionOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransactionOptions")
            .field("zero_conf_bitcoin", &self.zero_conf_bitcoin)
            .field("zero_conf_liquid", &self.zero_conf_liquid)
            .field("cooperative", &self.cooperative)
            .field("has_chain_claim", &self.chain_claim.is_some())
            .field("lockup_tx", &self.lockup_tx)
            .finish()
    }
}

impl Default for TransactionOptions {
    fn default() -> Self {
        Self {
            zero_conf_bitcoin: false,
            zero_conf_liquid: false,
            cooperative: true,
            chain_claim: None,
            lockup_tx: None,
            additional_outputs: Vec::new(),
        }
    }
}

impl TransactionOptions {
    /// Allow claims of an unconfirmed Bitcoin lockup. Ignored for refunds and
    /// for Liquid claims.
    pub fn with_zero_conf_bitcoin(mut self, zero_conf: bool) -> Self {
        self.zero_conf_bitcoin = zero_conf;
        self
    }

    /// Allow claims of an unconfirmed Liquid lockup. Ignored for refunds and
    /// for Bitcoin claims.
    pub fn with_zero_conf_liquid(mut self, zero_conf: bool) -> Self {
        self.zero_conf_liquid = zero_conf;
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

    fn require_bitcoin_client(&self) -> Result<&dyn BitcoinClient, Error> {
        self.bitcoin_client()
            .ok_or_else(|| Error::Generic("Expected Bitcoin client".to_string()))
    }

    fn require_liquid_client(&self) -> Result<&dyn LiquidClient, Error> {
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
pub trait SwapScriptCommon {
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
pub enum SwapScriptImpl {
    Bitcoin(Arc<BtcSwapScript>),
    Liquid(Arc<LBtcSwapScript>),
}

#[derive(Clone, Debug)]
pub struct SwapScript {
    script: SwapScriptImpl,
    boltz_lockup: Option<Amount>,
    mrh_amount: Option<Amount>,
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

    pub fn common(&self) -> &dyn SwapScriptCommon {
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
            Chain::Liquid(_) => Some(boltz_lockup - estimate_claim_fee(chain, 0.1)),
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

    // Initiates a cooperative claim for a chain swap with Boltz.
    //
    // This function should be called when the swap status is `transaction.server.confirmed`,
    // It creates a partial signature for boltz's side of the transaction, and returns a Cooperative struct which
    // can be passed to `sign_claim` where it is used in exchange for the signature for our own claim transaction.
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
        let expected = self.script.common().receiver_pubkey();
        if *public_key != expected {
            return Err(Error::Protocol(format!(
                "Cooperative counterparty public key mismatch: {public_key},{expected}"
            )));
        }
        Ok(())
    }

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
                (SwapType::Chain, SwapTxKind::Claim) => {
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
                let script_pubkey = address.script_pubkey();
                let (_, utxo) = super::liquid::find_utxo(tx, &script_pubkey)
                    .ok_or(Error::Generic("No UTXO found for this script".to_string()))?;
                let secp = Secp256k1::new();
                let (value, asset) = match (utxo.value, utxo.asset) {
                    (
                        confidential::Value::Explicit(value),
                        confidential::Asset::Explicit(asset),
                    ) => (value, asset),
                    (
                        confidential::Value::Confidential(_),
                        confidential::Asset::Confidential(_),
                    ) => {
                        let secrets = utxo.unblind(
                            &secp,
                            options.blinding_key.ok_or(Error::Generic(
                                "Blinding key is required for confidential UTXO".to_string(),
                            ))?,
                        )?;
                        (secrets.value, secrets.asset)
                    }
                    (_, _) => {
                        return Err(Error::Generic("Inconsistent blinding".to_string()));
                    }
                };
                if asset != chain.bitcoin() {
                    return Err(Error::Protocol(format!("Asset is not bitcoin: {asset}")));
                }
                Ok(Amount::from_sat(value))
            }
        }?;

        if amount < mrh_amount {
            return Err(Error::Protocol(format!(
                "Amount received via direct transaction is less than expected: {amount} < {mrh_amount}",
            )));
        }
        Ok(())
    }

    pub async fn check_direct_transaction(
        &self,
        chain_client: &ChainClient,
        network: Network,
        direct_tx: &BtcLikeTransaction,
        claim_address: &str,
        options: DirectTxOptions,
    ) -> Result<(), Error> {
        chain_client.try_broadcast_tx(direct_tx).await?;
        if let Some(mrh_amount) = self.mrh_amount {
            return SwapScript::check_direct_transaction_inner(
                mrh_amount,
                network,
                direct_tx,
                claim_address,
                options,
            );
        }
        Ok(())
    }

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

    fn validate_lockup_amount(&self, amount: Amount) -> Result<(), Error> {
        if let Some(boltz_lockup) = self.boltz_lockup {
            if amount != boltz_lockup {
                return Err(Error::Protocol(format!(
                    "Lockup amount mismatch: {amount} != {boltz_lockup}",
                )));
            }
        }
        Ok(())
    }

    fn additional_outputs_bitcoin(
        additional_outputs: &[(String, u64)],
        network: bitcoin::Network,
    ) -> Result<Vec<(bitcoin::Address, u64)>, Error> {
        additional_outputs
            .iter()
            .map(|(address, amount)| {
                let address = bitcoin::Address::from_str(address)?;
                if !address.is_valid_for_network(network) {
                    return Err(Error::Address("Address validation failed".to_string()));
                }
                Ok((address.assume_checked(), *amount))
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
    /// is opted out with [`TransactionOptions::with_zero_conf_bitcoin`] or
    /// [`TransactionOptions::with_zero_conf_liquid`]. Nothing is sent to Boltz
    /// before that holds.
    pub async fn construct_claim(
        &self,
        preimage: &Preimage,
        params: SwapTransactionParams<'_>,
    ) -> Result<BtcLikeTransaction, Error> {
        let additional_outputs = params
            .options
            .as_ref()
            .map(|options| options.additional_outputs.clone())
            .unwrap_or_default();
        let lockup_tx = params.options.clone().and_then(|o| o.lockup_tx);
        if let Some(lockup_tx) = lockup_tx.clone() {
            params.chain_client.try_broadcast_tx(&lockup_tx).await?;
        }
        match self.script.clone() {
            SwapScriptImpl::Bitcoin(script) => {
                let chain_client = params.chain_client.require_bitcoin_client()?;

                let lockup = lockup_tx
                    .as_ref()
                    .map(|tx| {
                        tx.as_bitcoin().ok_or(Error::Generic(
                            "Lockup transaction is not a Bitcoin transaction".into(),
                        ))
                    })
                    .transpose()?;
                let zero_conf = params.options.as_ref().is_some_and(|o| o.zero_conf_bitcoin);
                let utxo = if zero_conf {
                    script
                        .fetch_swap_utxo(
                            lockup,
                            chain_client,
                            params.boltz_client,
                            &params.swap_id,
                            SwapTxKind::Claim,
                        )
                        .await?
                } else {
                    let confirmed = script.fetch_confirmed_utxos(chain_client).await?;
                    match lockup {
                        Some(tx) => {
                            let expected = script
                                .find_utxo(tx, chain_client.network())?
                                .ok_or_else(|| {
                                    Error::Protocol(
                                        "No Bitcoin UTXO detected for this script".into(),
                                    )
                                })?;
                            confirmed.into_iter().find(|utxo| utxo.0 == expected.0)
                        }
                        None => confirmed.into_iter().next(),
                    }
                    .ok_or(Error::LockupNotConfirmed)?
                };
                self.validate_lockup_amount(utxo.1.value)?;

                let tx = BtcSwapTx::new_claim_with_utxo(
                    script.as_ref().clone(),
                    params.output_address.clone(),
                    chain_client,
                    utxo,
                )?
                .with_additional_outputs(Self::additional_outputs_bitcoin(
                    &additional_outputs,
                    chain_client.network().into(),
                )?);

                let cooperative = self
                    .get_cooperative(
                        SwapTxKind::Claim,
                        params.options.clone(),
                        params.boltz_client,
                        params.swap_id.clone(),
                    )
                    .await?;
                tx.sign_claim(&params.keys, preimage, params.fee, cooperative)
                    .await
                    .map(BtcLikeTransaction::bitcoin)
            }
            SwapScriptImpl::Liquid(script) => {
                let chain_client = params.chain_client.require_liquid_client()?;

                let utxo = script
                    .fetch_swap_utxo(
                        lockup_tx
                            .as_ref()
                            .map(|tx| {
                                tx.as_liquid().ok_or(Error::Generic(
                                    "Lockup transaction is not a Liquid transaction".to_string(),
                                ))
                            })
                            .transpose()?,
                        chain_client,
                        params.boltz_client,
                        &params.swap_id,
                        SwapTxKind::Claim,
                    )
                    .await?;

                let zero_conf = params.options.as_ref().is_some_and(|o| o.zero_conf_liquid);
                if !zero_conf {
                    script
                        .require_confirmed_lockup(chain_client, utxo.0)
                        .await?;
                }
                if self.boltz_lockup.is_some() {
                    let secrets = super::liquid::unblind_utxo(
                        chain_client.network(),
                        utxo.1.clone(),
                        script.blinding_key.secret_key(),
                    )?;
                    self.validate_lockup_amount(Amount::from_sat(secrets.value))?;
                }

                let tx = LBtcSwapTx::new_claim_with_utxo(
                    script.as_ref().clone(),
                    params.output_address.clone(),
                    chain_client,
                    utxo,
                )
                .await?
                .with_additional_outputs(Self::additional_outputs_liquid(
                    &additional_outputs,
                    chain_client.network().into(),
                )?);

                let cooperative = self
                    .get_cooperative(
                        SwapTxKind::Claim,
                        params.options.clone(),
                        params.boltz_client,
                        params.swap_id.clone(),
                    )
                    .await?;
                tx.sign_claim(&params.keys, preimage, params.fee, cooperative, true)
                    .await
                    .map(BtcLikeTransaction::liquid)
            }
        }
    }

    pub async fn construct_refund(
        &self,
        params: SwapTransactionParams<'_>,
    ) -> Result<BtcLikeTransaction, Error> {
        let additional_outputs = params
            .options
            .as_ref()
            .map(|options| options.additional_outputs.clone())
            .unwrap_or_default();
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
                )?);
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
                )?);
                tx.sign_refund(&params.keys, params.fee, cooperative, true)
                    .await
                    .map(BtcLikeTransaction::liquid)
            }
        }
    }
}

/// Proof-of-payment gate for cooperative submarine claims: the preimage the
/// server returns must hash to the payment hash committed in the invoice.
/// Partial-signing without this check would let the server key-path-sweep
/// the lockup without ever paying the invoice.
pub fn verify_submarine_preimage(invoice: &str, preimage_hex: &str) -> Result<(), Error> {
    let preimage = Preimage::from_str(preimage_hex)?;
    let invoice = LightningInvoice::from_str(invoice)?;
    if invoice.payment_hash() != preimage.sha256.to_string() {
        return Err(Error::Protocol(
            "Preimage does not match invoice payment hash".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::sha256;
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
                .with_zero_conf_liquid(true),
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
                .with_zero_conf_bitcoin(true),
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
            Ok(Some((
                OutPoint::default(),
                TxOut {
                    asset: confidential::Asset::Null,
                    value: Value::Null,
                    nonce: confidential::Nonce::Null,
                    script_pubkey: address.script_pubkey(),
                    witness: TxOutWitness::default(),
                },
            )))
        }

        async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
            Ok(elements::BlockHash::from_byte_array([0; 32]))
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
    ) -> Error {
        use bitcoin::key::rand::thread_rng;

        let secp = Secp256k1::new();
        let our_keys = Keypair::new(&secp, &mut thread_rng());
        let boltz_keys = Keypair::new(&secp, &mut thread_rng());
        let zk_secp = elements::secp256k1_zkp::Secp256k1::new();
        let script = LBtcSwapScript {
            swap_type: SwapType::ReverseSubmarine,
            side: None,
            funding_addrs: None,
            hashlock: hash160::Hash::hash(&[0; 32]),
            receiver_pubkey: test_public_key(&our_keys),
            locktime: elements::LockTime::from_consensus(200),
            sender_pubkey: test_public_key(&boltz_keys),
            blinding_key: elements::secp256k1_zkp::Keypair::new(&zk_secp, &mut thread_rng()),
        };
        let chain_client = ChainClient::new().with_liquid(StatusLiquidClient { status });
        let boltz_client = unreachable_boltz();
        SwapScript::from_liquid(script)
            .construct_claim(
                &Preimage::random(),
                SwapTransactionParams {
                    keys: our_keys,
                    output_address: generate_regtest_address(),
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
    async fn liquid_claim_needs_a_confirmed_lockup_by_default() {
        let err = liquid_claim(
            crate::network::LockupStatus::Unconfirmed,
            TransactionOptions::default().with_cooperative(false),
        )
        .await;

        assert!(matches!(err, Error::LockupNotConfirmed));
    }

    #[macros::async_test_all]
    async fn bitcoin_zero_conf_does_not_allow_an_unconfirmed_liquid_claim() {
        let err = liquid_claim(
            crate::network::LockupStatus::Unconfirmed,
            TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf_bitcoin(true),
        )
        .await;

        assert!(matches!(err, Error::LockupNotConfirmed));
    }

    #[macros::async_test_all]
    async fn liquid_claim_refuses_a_spent_lockup() {
        let err = liquid_claim(
            crate::network::LockupStatus::Spent,
            TransactionOptions::default().with_cooperative(false),
        )
        .await;

        assert!(matches!(err, Error::LockupSpent));
    }

    #[macros::async_test_all]
    async fn liquid_zero_conf_skips_the_confirmation_check() {
        let err = liquid_claim(
            crate::network::LockupStatus::Unconfirmed,
            TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf_liquid(true),
        )
        .await;

        assert!(!matches!(
            err,
            Error::LockupNotConfirmed | Error::LockupSpent
        ));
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

    fn signed_test_invoice(payment_hash: sha256::Hash) -> String {
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

        let secp = Secp256k1::new();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[41u8; 32]).unwrap();
        InvoiceBuilder::new(Currency::Bitcoin)
            .description("verify_submarine_preimage test".to_string())
            .payment_hash(payment_hash)
            .payment_secret(PaymentSecret([7u8; 32]))
            .duration_since_epoch(std::time::Duration::from_secs(1_726_000_000))
            .min_final_cltv_expiry_delta(144)
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
            .unwrap()
            .to_string()
    }

    #[test]
    fn submarine_preimage_matching_invoice_is_accepted() {
        let preimage = [42u8; 32];
        let invoice = signed_test_invoice(sha256::Hash::hash(&preimage));
        let preimage_hex = preimage
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        assert!(verify_submarine_preimage(&invoice, &preimage_hex).is_ok());
    }

    #[test]
    fn submarine_preimage_mismatch_is_rejected() {
        let preimage = [42u8; 32];
        let invoice = signed_test_invoice(sha256::Hash::hash(&preimage));
        let wrong = [43u8; 32]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        assert!(matches!(
            verify_submarine_preimage(&invoice, &wrong),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn submarine_preimage_bad_hex_is_rejected() {
        let preimage = [42u8; 32];
        let invoice = signed_test_invoice(sha256::Hash::hash(&preimage));

        assert!(verify_submarine_preimage(&invoice, "not-hex").is_err());
    }
}
