//! The supported interface for running swaps: [`SubmarineSwap`],
//! [`ReverseSwap`] and [`ChainSwap`].
//!
//! A handle is obtained in one of three ways:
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
//! An amount is passed in exactly one place: `verify_server_lockup`, which
//! checks Boltz's lockup through the caller's own chain client and returns a
//! [`VerifiedLockup`]. `claim` takes that proof and no amount. A restored swap
//! obtains the proof from `server_lockup` instead, without an amount. Refunds
//! never take an amount.
//!
//! Keys and preimages are passed per call and are not kept in the handles.

use std::fmt;
use std::str::FromStr;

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
        .await?;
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
    chain_client: &ChainClient,
    options: &TransactionOptions,
) -> Result<VerifiedLockup, Error> {
    validations::validate_restored_origin(origin == Origin::Restored)?;
    lockup(
        script,
        swap_id,
        chain_client,
        options,
        LockupAmount::Trusted,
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
    let zero_conf = options.zero_conf(script);
    validations::validate_claim_confirmation(lockup.lockup.confirmed, zero_conf)?;
    let (timeout_guard, cooperative) = script
        .claim_timeout_guard(chain_client, Some(&options), options.cooperative())
        .await?;
    if validations::claim_needs_lockup_recheck(lockup.lockup.confirmed, zero_conf) {
        script.recheck_lockup(chain_client, &lockup.lockup).await?;
    }
    let params = SwapTransactionParams {
        keys: *keys,
        output_address: destination.to_string(),
        fee,
        swap_id: swap_id.to_string(),
        chain_client,
        boltz_client,
        options: Some(options),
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
        Err(_) if cooperative && script_path_fallback => {
            script
                .sign_checked_claim(&lockup.lockup, timeout_guard, false, preimage, params)
                .await
        }
        signed => signed,
    }
}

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
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateSubmarineRequest,
        fees: &SubmarineFees,
    ) -> Result<Self, Error> {
        let chain = chain_of(&request.from, chain_client)?;
        let tip = tip_of(chain, chain_client).await?;
        let response = boltz_client.post_swap_req(&request).await?;
        Self::from_response(&request, response, fees, chain, tip)
    }

    fn from_response(
        request: &CreateSubmarineRequest,
        response: CreateSubmarineResponse,
        fees: &SubmarineFees,
        chain: Chain,
        tip: u32,
    ) -> Result<Self, Error> {
        response.validate(&request.invoice, &request.refund_public_key, chain, fees)?;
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

    /// Refunds the user's own lockup. Takes no amount: every output at the
    /// lockup script is refunded. Within the timeout margin of the lockup
    /// timeout, and after it, the refund is built on the script path without
    /// contacting Boltz.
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
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateReverseRequest,
        fees: &ReverseFees,
        preimage: &Preimage,
    ) -> Result<Self, Error> {
        let chain = chain_of(&request.to, chain_client)?;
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
        validations::validate_requested_preimage(request.preimage_hash, preimage)?;
        response.validate(preimage, &request.claim_public_key, chain, request, fees)?;
        response.validate_timeout(chain, tip)?;
        if request.address_signature.is_some() {
            response.validate_magic_routing_hint(&request.claim_public_key)?;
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
    /// restore endpoint states it. For display: it is not checked against
    /// the chain. `None` unless the swap was made with [`Self::from_restore`]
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
    ///   ([`TransactionOptions::with_zero_conf`]);
    /// - on Liquid, it unblinds with the swap's blinding key to the L-BTC of
    ///   the chain client's network;
    /// - it holds at least `expected_amount_sat`, which has to be above zero;
    /// - the lockup timeout is not reached: at or after it this fails with
    ///   [`Error::LockupTimeoutReached`] unless
    ///   [`TransactionOptions::with_claim_after_timeout`] is set.
    ///
    /// Limitation: the amount is checked on a single output, and that output
    /// is the one the claim spends. On Bitcoin the largest qualifying output
    /// at the script is taken; on Liquid the one output the chain client
    /// returns. Outputs are never summed, so a lockup split over several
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
    /// same single output. Fails for a swap that was not restored through
    /// Boltz.
    pub async fn server_lockup(
        &self,
        chain_client: &ChainClient,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        restored_lockup(self.origin, &self.script, &self.id, chain_client, options).await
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
    /// A lockup that was verified confirmed is read again through
    /// `chain_client` before anything is signed or sent to Boltz, and has to
    /// be confirmed and unspent still: otherwise the claim fails with
    /// [`Error::LockupNotConfirmed`] or, on Liquid when a confirmed
    /// transaction spends it, [`Error::LockupSpent`]. A claim under the
    /// zero-conf option of the lockup's chain skips that read.
    ///
    /// The chain tip is fetched again here. Within the timeout margin of the
    /// lockup timeout the claim is built on the script path and Boltz is not
    /// contacted; at or after the timeout it fails with
    /// [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set.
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
    /// `chain_client`. `request` has to carry both public keys.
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
        let claim_public_key = request.claim_public_key.ok_or(Error::Protocol(
            "Chain swap request carries no claim public key".to_string(),
        ))?;
        let refund_public_key = request.refund_public_key.ok_or(Error::Protocol(
            "Chain swap request carries no refund public key".to_string(),
        ))?;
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
    /// Boltz's restore endpoint states it. For display: it is not checked
    /// against the chain. `None` unless the swap was made with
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
    ///   ([`TransactionOptions::with_zero_conf`]);
    /// - on Liquid, it unblinds with the swap's blinding key to the L-BTC of
    ///   the chain client's network;
    /// - it holds at least `expected_amount_sat`, which has to be above zero;
    /// - the lockup timeout is not reached: at or after it this fails with
    ///   [`Error::LockupTimeoutReached`] unless
    ///   [`TransactionOptions::with_claim_after_timeout`] is set.
    ///
    /// Limitation: the amount is checked on a single output, and that output
    /// is the one the claim spends. On Bitcoin the largest qualifying output
    /// at the script is taken; on Liquid the one output the chain client
    /// returns. Outputs are never summed, so a lockup split over several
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
    /// same single output. Fails for a swap that was not restored through
    /// Boltz.
    pub async fn server_lockup(
        &self,
        chain_client: &ChainClient,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        restored_lockup(
            self.origin,
            self.claim_side()?,
            &self.id,
            chain_client,
            options,
        )
        .await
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
    /// when that fails for any reason the claim is built on the script path
    /// instead, so such a claim does not depend on Boltz.
    ///
    /// A lockup that was verified confirmed is read again through
    /// `chain_client` before anything is signed or sent to Boltz, and has to
    /// be confirmed and unspent still: otherwise the claim fails with
    /// [`Error::LockupNotConfirmed`] or, on Liquid when a confirmed
    /// transaction spends it, [`Error::LockupSpent`]. A claim under the
    /// zero-conf option of the lockup's chain skips that read.
    ///
    /// The chain tip is fetched again here. Within the timeout margin of the
    /// lockup timeout the claim is built on the script path and Boltz is not
    /// contacted; at or after the timeout it fails with
    /// [`Error::LockupTimeoutReached`] unless
    /// [`TransactionOptions::with_claim_after_timeout`] is set.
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
    /// amount: every output at the lockup script is refunded. Within the
    /// timeout margin of the lockup timeout, and after it, the refund is
    /// built on the script path without contacting Boltz.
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
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    use bitcoin::absolute::LockTime;
    use bitcoin::hashes::Hash;
    use bitcoin::key::rand::thread_rng;
    use bitcoin::key::Secp256k1;

    use super::*;
    use crate::network::{BitcoinChain, BitcoinClient, LiquidChain, LiquidClient, LockupStatus};
    use crate::swaps::bitcoin::tests::{chain_details, public_key, swap_tree, test_invoice};
    use crate::swaps::boltz::{ChainMinerFees, PairMinerFees, SwapTxKind};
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

    struct MockBitcoin {
        confirmed: Vec<u64>,
        unconfirmed: Vec<u64>,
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
            let mut utxos = Self::utxos(address, &self.unconfirmed, self.confirmed.len());
            utxos.extend(Self::utxos(address, &self.confirmed, 0));
            Ok(utxos)
        }

        async fn get_confirmed_address_utxos(
            &self,
            address: &bitcoin::Address,
        ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
            Ok(Self::utxos(address, &self.confirmed, 0))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(self.tip.load(Ordering::SeqCst))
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
            confirmed: confirmed.to_vec(),
            unconfirmed: unconfirmed.to_vec(),
            tip: tip.clone(),
        });
        (client, tip)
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
    }

    #[macros::async_trait]
    impl LiquidClient for MockLiquid {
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
        assert!(matches!(err, Error::HTTP(_)), "{err:?}");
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
        assert!(matches!(err, Error::HTTP(_)), "{err:?}");
    }

    #[macros::async_test_all]
    async fn zero_conf_claim_skips_the_lockup_recheck() {
        let boltz = unreachable_boltz();

        let (swap, fixture) = reverse_swap();
        let zero_conf = script_path().with_zero_conf(ZeroConfGuard {
            bitcoin: true,
            liquid: false,
        });
        let (confirmed, _) = bitcoin_client(&[LOCKUP_SAT], &[], 100);
        let (gone, _) = bitcoin_client(&[], &[], 100);
        for verified_with in [&script_path(), &zero_conf] {
            let lockup = swap
                .verify_server_lockup(&confirmed, LOCKUP_SAT, verified_with)
                .await
                .unwrap();
            let tx = swap
                .claim(&lockup, claim_params(&fixture, &zero_conf), &gone, &boltz)
                .await
                .unwrap();
            assert_script_path_claim(&tx, LOCKUP_SAT);
        }

        let liquid = LiquidFixture::lbtc();
        let zero_conf = script_path().with_zero_conf(ZeroConfGuard {
            bitcoin: false,
            liquid: true,
        });
        let destination = liquid.destination.to_string();
        let lockup = liquid
            .swap
            .verify_server_lockup(
                &liquid.client(LockupStatus::Unconfirmed, 100),
                liquid_fixtures::FUNDING_SAT,
                &zero_conf,
            )
            .await
            .unwrap();
        liquid
            .swap
            .claim(
                &lockup,
                ClaimParams {
                    keys: &liquid.keys,
                    preimage: &liquid.preimage,
                    destination: &destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &zero_conf,
                },
                &liquid.client(LockupStatus::Spent, 100),
                &boltz,
            )
            .await
            .unwrap();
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
            assert!(matches!(err, Error::HTTP(_)), "{err:?}");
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
    async fn chain_claim_wires_the_refund_keys() {
        let (swap, lockup_side, claim_side) = chain_swap();
        let (chain_client, tip) = bitcoin_client(&[LOCKUP_SAT + 5_000], &[], TIMEOUT - 50);
        let options = TransactionOptions::default();
        let boltz = unreachable_boltz();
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
        let err = swap
            .claim(&lockup, params, &chain_client, &boltz)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::HTTP(_)), "{err:?}");

        tip.store(TIMEOUT - 3, Ordering::SeqCst);
        let tx = swap
            .claim(&lockup, params, &chain_client, &boltz)
            .await
            .unwrap();
        assert_script_path_claim(&tx, LOCKUP_SAT + 5_000);

        tip.store(TIMEOUT - 50, Ordering::SeqCst);
        let not_cooperative = script_path();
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
        assert_script_path_claim(&tx, LOCKUP_SAT + 5_000);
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
    mod quote {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::Mutex;

        use super::*;

        /// A Boltz that answers every `GET` with `quote` and every `POST`
        /// with an empty object, and records the requests it was sent.
        struct MockBoltz {
            client: BoltzApiClientV2,
            requests: Arc<Mutex<Vec<String>>>,
        }

        impl MockBoltz {
            fn quoting(quote: u64) -> Self {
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
                        let answer = match method {
                            "GET" => format!("{{\"amount\":{quote}}}"),
                            _ => "{}".to_string(),
                        };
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

            fn requests(&self) -> Vec<String> {
                self.requests.lock().unwrap().clone()
            }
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
                let boltz = MockBoltz::quoting(quote);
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
                let boltz = MockBoltz::quoting(quote);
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

            let boltz = MockBoltz::quoting(fees().server_lock_amount(10_000).unwrap());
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
            let boltz = MockBoltz::quoting(fair_quote());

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
                let boltz = MockBoltz::quoting(fair_quote());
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
        assert!(ChainSwap::from_script(script(&reverse), script(&claim_side), "swap").is_err());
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
    async fn created_reverse_swap_runs_every_response_check() {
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

        let err = create(
            &request,
            reverse_response(&fixture, 99_000),
            &Preimage::random(),
            100,
        )
        .unwrap_err();
        assert_eq!(
            err.message(),
            "Preimage is not the one the swap was requested with"
        );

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
        assert!(
            err.message().to_lowercase().contains("magic routing hint"),
            "{err:?}"
        );
    }

    #[macros::async_test_all]
    async fn created_chain_swap_validates_both_sides() {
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

        for (expected_amount, bip21, tip) in [
            (100_802, format!("bitcoin:{address}?amount=0.00100802"), 100),
            (100_800, format!("bitcoin:{address}?amount=0.002"), 100),
            (
                100_800,
                "bitcoin:bcrt1qother?amount=0.001008".to_string(),
                100,
            ),
            (100_800, bip21.clone(), TIMEOUT),
        ] {
            assert!(SubmarineSwap::from_response(
                &request,
                response(expected_amount, bip21),
                &fees,
                REGTEST,
                tip
            )
            .is_err());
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
