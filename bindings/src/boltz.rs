use bitcoin::hashes::sha256;
use bitcoin::key::PublicKey;
use boltz_client::boltz::{
    self, BoltzWsConfig, ChainSwapDetails, CreateChainResponse, CreateReverseResponse, Side,
};
use boltz_client::boltz::{
    ChannelInfo, FailureReasonIncorrectAmounts, SubSwapStates, SwapStatus, TransactionInfo,
};
use boltz_client::error::Error as CoreError;
use boltz_client::network::{Chain, Network};
use boltz_client::swaps::boltz::*;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::broadcast::error::RecvError;
use tokio::sync::broadcast::Receiver;
use tokio::sync::{watch, Mutex};
use uniffi::Record;

/// Errors raised by the bindings.
///
/// Retry later: `LockupNotConfirmed`, `LockupNotVisible`, and usually `Http`
/// and `ChainClient`. Do not retry unchanged: `Protocol`, `LockupSpent`,
/// `LockupTimeoutReached`, `Json`, and `HttpStatus` when Boltz refused the
/// request; a `HttpStatus` of 429 or 5xx can be retried later. Claim again
/// without Boltz: `PreimageSent`.
#[derive(Debug, Error, uniffi::Enum)]
pub enum Error {
    /// A check on what Boltz returned, on the chain, or on the caller's input
    /// failed.
    #[error("{0}")]
    Protocol(String),

    /// The lockup is not confirmed yet. Retry later, or verify and claim with
    /// the zero-conf option of its chain.
    #[error("Lockup output is not confirmed")]
    LockupNotConfirmed,

    /// The chain client does not see the lockup yet. Retry later.
    #[error("Lockup output is not yet visible to the chain client")]
    LockupNotVisible,

    /// A transaction already spends the lockup.
    #[error("Lockup output is already spent")]
    LockupSpent,

    /// The lockup timeout is reached; a claim needs `claim_after_timeout`.
    #[error("Lockup timeout has been reached")]
    LockupTimeoutReached,

    /// A cooperative claim failed after the preimage was sent to Boltz, or
    /// may have been. Boltz can use the preimage, so the claim has to go
    /// through before the lockup timeout: claim again with
    /// `TransactionOptions(cooperative=False)`. `message` says what ended
    /// the cooperative claim.
    #[error("{message}")]
    PreimageSent { message: String },

    /// The request could not be sent or its answer not read.
    #[error("HTTP error: {0}")]
    Http(String),

    /// The server answered with a non-success status. `body` is its answer.
    #[error("HTTP status {status}: {body}")]
    HttpStatus { status: u16, body: String },

    /// A success answer whose body is not the expected JSON.
    #[error("JSON error: {0}")]
    Json(String),

    /// The Electrum or Esplora backend of the chain client failed.
    #[error("Chain client error: {0}")]
    ChainClient(String),

    /// `BoltzWsUpdates.next` fell behind and `skipped` updates were dropped.
    /// The next call returns the oldest update still held.
    #[error("{skipped} swap updates were dropped")]
    UpdatesLagged { skipped: u64 },

    /// No more updates: `BoltzWsApi.shutdown` was called or the client is
    /// gone.
    #[error("Swap updates are closed")]
    UpdatesClosed,

    /// Any other error.
    #[error("{0}")]
    Generic(String),
}

impl From<CoreError> for Error {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Protocol(s) => Error::Protocol(s),
            CoreError::Address(_)
            | CoreError::Bolt11(_)
            | CoreError::Hex(_)
            | CoreError::Key(_)
            | CoreError::Secp(_)
            | CoreError::Taproot(_)
            | CoreError::Musig2(_)
            | CoreError::Hash(_)
            | CoreError::Locktime(_)
            | CoreError::Blind(_)
            | CoreError::ConfidentialTx(_)
            | CoreError::LiquidEncode(_)
            | CoreError::BitcoinEncode(_)
            | CoreError::Lnurl(_)
            | CoreError::Sighash(_)
            | CoreError::ElSighash(_)
            | CoreError::Url(_)
            | CoreError::BIP32(_)
            | CoreError::BIP39(_)
            | CoreError::BIP85(_)
            | CoreError::LockupUnderfunded { .. } => Error::Protocol(err.message()),
            CoreError::PreimageSent(_) => Error::PreimageSent {
                message: err.message(),
            },
            CoreError::LockupNotConfirmed => Error::LockupNotConfirmed,
            CoreError::LockupNotVisible => Error::LockupNotVisible,
            CoreError::LockupSpent => Error::LockupSpent,
            CoreError::LockupTimeoutReached => Error::LockupTimeoutReached,
            CoreError::HTTP(s) => Error::Http(s),
            CoreError::HTTPStatusNotSuccess(status, body) => Error::HttpStatus {
                status: status.as_u16(),
                body: body.to_string(),
            },
            CoreError::JSON(e) => Error::Json(e.to_string()),
            CoreError::Electrum(e) => Error::ChainClient(e.to_string()),
            CoreError::Esplora(s) => Error::ChainClient(s),
            CoreError::IO(_) | CoreError::WebSocket(_) | CoreError::Generic(_) => {
                Error::Generic(err.message())
            }
        }
    }
}

#[derive(Debug, uniffi::Object)]
pub struct BoltzApiClientV2 {
    pub(crate) inner: boltz::BoltzApiClientV2,
}

#[uniffi::remote(Record)]
pub struct BoltzWsConfig {
    pub keep_alive_interval: Duration,
    pub reconnect_delay: Duration,
    pub subscription_timeout: Duration,
    pub protocols: Option<Vec<String>>,
}

#[uniffi::export(async_runtime = "tokio")]
impl BoltzApiClientV2 {
    #[uniffi::constructor]
    pub fn new(base_url: &str, timeout: Option<u64>) -> Self {
        Self {
            inner: boltz::BoltzApiClientV2::new(
                base_url.to_string(),
                timeout.map(Duration::from_secs),
            ),
        }
    }

    #[uniffi::constructor]
    pub fn default(network: Network) -> Self {
        Self {
            inner: boltz::BoltzApiClientV2::default(network),
        }
    }

    #[uniffi::method]
    pub async fn get_submarine_pairs(&self) -> Result<GetSubmarinePairsResponse, Error> {
        let response = self.inner.get_submarine_pairs().await?;
        Ok(response)
    }

    #[uniffi::method]
    pub async fn get_reverse_pairs(&self) -> Result<GetReversePairsResponse, Error> {
        let response = self.inner.get_reverse_pairs().await?;
        Ok(response)
    }

    #[uniffi::method]
    pub async fn get_chain_pairs(&self) -> Result<GetChainPairsResponse, Error> {
        let response = self.inner.get_chain_pairs().await?;
        Ok(response)
    }

    #[uniffi::method]
    pub fn ws(&self) -> BoltzWsApi {
        BoltzWsApi::wrap(self.inner.ws(BoltzWsConfig::default()))
    }
}

#[uniffi::remote(Record)]
pub struct TransactionInfo {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta: Option<u64>,
}

#[uniffi::remote(Record)]
pub struct FailureReasonIncorrectAmounts {
    pub expected: u64,
    pub actual: u64,
}

#[uniffi::remote(Record)]
pub struct ChannelInfo {
    #[serde(rename = "fundingTransactionId")]
    pub funding_transaction_id: String,
    #[serde(rename = "fundingTransactionVout")]
    pub funding_transaction_vout: u64,
}

#[uniffi::remote(Record)]
pub struct SwapStatus {
    pub id: String,
    pub status: String,
    pub zero_conf_rejected: Option<bool>,
    pub transaction: Option<boltz_client::boltz::TransactionInfo>,
    pub failure_reason: Option<String>,
    pub failure_details: Option<boltz_client::boltz::FailureReasonIncorrectAmounts>,
    pub channel_info: Option<ChannelInfo>,
}

#[derive(Debug, uniffi::Object)]
pub struct BoltzWsUpdates {
    receiver: Mutex<Receiver<SwapStatus>>,
    closed: watch::Receiver<bool>,
}

#[uniffi::export(async_runtime = "tokio")]
impl BoltzWsUpdates {
    /// The next update of a subscribed swap. Updates received before
    /// `BoltzWsApi.shutdown` are still returned after it; then, or when the
    /// client is gone, this fails with `UpdatesClosed`. `UpdatesLagged` says
    /// updates were dropped, and reading can go on.
    #[uniffi::method]
    pub async fn next(self: Arc<Self>) -> Result<SwapStatus, Error> {
        let mut receiver = self.receiver.lock().await;
        let mut closed = self.closed.clone();
        tokio::select! {
            biased;
            update = receiver.recv() => update.map_err(|e| match e {
                RecvError::Lagged(skipped) => Error::UpdatesLagged { skipped },
                RecvError::Closed => Error::UpdatesClosed,
            }),
            _ = closed.wait_for(|closed| *closed) => Err(Error::UpdatesClosed),
        }
    }
}

#[derive(uniffi::Object)]
pub struct BoltzWsApi {
    inner: Arc<boltz::BoltzWsApi>,
    closed: watch::Sender<bool>,
}

impl BoltzWsApi {
    fn wrap(inner: boltz::BoltzWsApi) -> Self {
        Self {
            inner: Arc::new(inner),
            closed: watch::Sender::new(false),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl BoltzWsApi {
    #[uniffi::constructor]
    pub fn new(ws_url: String) -> Self {
        Self::wrap(boltz::BoltzWsApi::new(ws_url, BoltzWsConfig::default()))
    }

    /// Runs the connection until `shutdown` is called. The loop keeps the
    /// client alive, so dropping the client does not stop it: call
    /// `shutdown`.
    #[uniffi::method]
    pub async fn run_ws_loop(&self) {
        self.inner.clone().run_ws_loop().await;
    }

    /// Updates of the swaps subscribed to, from this call on. Take it before
    /// `subscribe_swap`: Boltz sends the current status at once.
    #[uniffi::method]
    pub fn updates(&self) -> BoltzWsUpdates {
        BoltzWsUpdates {
            receiver: Mutex::new(self.inner.updates()),
            closed: self.closed.subscribe(),
        }
    }

    #[uniffi::method]
    pub async fn subscribe_swap(&self, swap_id: &str) -> Result<(), Error> {
        self.inner
            .subscribe_swap(swap_id)
            .await
            .map_err(|e| e.into())
    }

    /// Stops `run_ws_loop` for good, also while it waits to reconnect, and
    /// returns once the connection is closed. Requests made afterwards fail,
    /// `run_ws_loop` returns at once if called again, and
    /// `BoltzWsUpdates.next` fails with `UpdatesClosed` once it has returned
    /// the updates already received.
    #[uniffi::method]
    pub async fn shutdown(&self) {
        self.closed.send_replace(true);
        self.inner.shutdown().await;
    }
}

#[uniffi::remote(Enum)]
pub enum Side {
    Lockup,
    Claim,
}

#[uniffi::remote(Record)]
pub struct ChainSwapDetails {
    pub swap_tree: SwapTree,
    pub lockup_address: String,
    pub server_public_key: PublicKey,
    pub timeout_block_height: u32,
    pub amount: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blinding_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refund_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bip21: Option<String>,
}

#[uniffi::remote(Enum)]
pub enum SubSwapStates {
    Created,
    TransactionMempool,
    TransactionConfirmed,
    InvoiceSet,
    InvoicePaid,
    InvoicePending,
    InvoiceFailedToPay,
    TransactionClaimed,
    TransactionClaimPending,
    TransactionLockupFailed,
    SwapExpired,
}

/// Request of `SubmarineSwap.create`. `_from` is the chain the user locks on
/// and has to be on the network of the chain client.
#[derive(Debug, Record)]
pub struct CreateSubmarineRequest {
    pub from: Chain,
    pub to: Chain,
    pub invoice: String,
    pub refund_public_key: PublicKey,
    #[uniffi(default = None)]
    pub pair_hash: Option<String>,
    #[uniffi(default = None)]
    pub referral_id: Option<String>,
}

/// Request of `ReverseSwap.create`. `to` is the chain Boltz locks on and has
/// to be on the network of the chain client.
#[derive(Debug, Record)]
pub struct CreateReverseRequest {
    pub from: Chain,
    pub to: Chain,
    pub preimage_hash: String,
    pub claim_public_key: PublicKey,
    pub invoice_amount: u64,
    #[uniffi(default = None)]
    pub description: Option<String>,
    #[uniffi(default = None)]
    pub description_hash: Option<String>,
    #[uniffi(default = None)]
    pub address: Option<String>,
    #[uniffi(default = None)]
    pub address_signature: Option<String>,
    #[uniffi(default = None)]
    pub referral_id: Option<String>,
}

#[uniffi::remote(Record)]
pub struct Leaf {
    pub output: String,
    pub version: u8,
}

#[uniffi::remote(Record)]
pub struct SwapTree {
    pub claim_leaf: Leaf,
    pub refund_leaf: Leaf,
}

#[uniffi::remote(Record)]
pub struct CreateSubmarineResponse {
    pub accept_zero_conf: bool,
    pub address: String,
    pub bip21: String,
    pub claim_public_key: PublicKey,
    pub expected_amount: u64,
    pub id: String,
    pub referral_id: Option<String>,
    pub swap_tree: SwapTree,
    pub timeout_block_height: u64,
    pub blinding_key: Option<String>,
}

#[uniffi::remote(Record)]
pub struct CreateReverseResponse {
    pub id: String,
    pub invoice: Option<String>,
    pub swap_tree: SwapTree,
    pub lockup_address: String,
    pub refund_public_key: PublicKey,
    pub timeout_block_height: u32,
    pub onchain_amount: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blinding_key: Option<String>,
}

/// Request of `ChainSwap.create`. `_from` and `to` have to be on the network
/// of the chain client. Without amounts, the amount is agreed afterwards with
/// `ChainSwap.accept_quote`.
#[derive(Debug, Record)]
pub struct CreateChainRequest {
    pub from: Chain,
    pub to: Chain,
    pub preimage_hash: String,
    pub claim_public_key: PublicKey,
    pub refund_public_key: PublicKey,
    #[uniffi(default = None)]
    pub user_lock_amount: Option<u64>,
    #[uniffi(default = None)]
    pub server_lock_amount: Option<u64>,
    #[uniffi(default = None)]
    pub pair_hash: Option<String>,
    #[uniffi(default = None)]
    pub referral_id: Option<String>,
}

#[uniffi::remote(Record)]
pub struct CreateChainResponse {
    pub id: String,
    pub claim_details: ChainSwapDetails,
    pub lockup_details: ChainSwapDetails,
}

fn parse_preimage_hash(preimage_hash: &str) -> Result<sha256::Hash, Error> {
    preimage_hash
        .parse::<sha256::Hash>()
        .map_err(|e| Error::Protocol(format!("Invalid preimage hash: {e}")))
}

impl CreateSubmarineRequest {
    pub(crate) fn to_core(&self) -> boltz::CreateSubmarineRequest {
        boltz::CreateSubmarineRequest {
            from: self.from.to_string(),
            to: self.to.to_string(),
            invoice: self.invoice.clone(),
            refund_public_key: self.refund_public_key,
            pair_hash: self.pair_hash.clone(),
            referral_id: self.referral_id.clone(),
            webhook: None,
        }
    }
}

impl CreateReverseRequest {
    pub(crate) fn to_core(&self) -> Result<boltz::CreateReverseRequest, Error> {
        Ok(boltz::CreateReverseRequest {
            invoice_amount: Some(self.invoice_amount),
            invoice: None,
            from: self.from.to_string(),
            to: self.to.to_string(),
            preimage_hash: Some(parse_preimage_hash(&self.preimage_hash)?),
            claim_public_key: self.claim_public_key,
            description: self.description.clone(),
            description_hash: self.description_hash.clone(),
            address: self.address.clone(),
            address_signature: self.address_signature.clone(),
            referral_id: self.referral_id.clone(),
            webhook: None,
        })
    }
}

impl CreateChainRequest {
    pub(crate) fn to_core(&self) -> Result<boltz::CreateChainRequest, Error> {
        Ok(boltz::CreateChainRequest {
            from: self.from.to_string(),
            to: self.to.to_string(),
            preimage_hash: parse_preimage_hash(&self.preimage_hash)?,
            claim_public_key: Some(self.claim_public_key),
            refund_public_key: Some(self.refund_public_key),
            user_lock_amount: self.user_lock_amount,
            server_lock_amount: self.server_lock_amount,
            pair_hash: self.pair_hash.clone(),
            referral_id: self.referral_id.clone(),
            webhook: None,
        })
    }
}

/// Various limits of swap parameters
#[uniffi::remote(Record)]
pub struct PairLimits {
    /// Maximum swap amount
    pub maximal: u64,
    /// Minimum swap amount
    pub minimal: u64,
    /// Maximum amount allowed for zero-conf
    pub maximal_zero_conf: u64,
}

#[uniffi::remote(Record)]
pub struct SubmarinePairLimits {
    /// Maximum swap amount
    pub maximal: u64,
    /// Minimum swap amount
    pub minimal: u64,
    /// Maximum amount allowed for zero-conf
    pub maximal_zero_conf: u64,
    /// Minimum batch swap amount
    pub minimal_batched: Option<u64>,
}

#[uniffi::remote(Record)]
pub struct ReverseLimits {
    /// Maximum swap amount
    pub maximal: u64,
    /// Minimum swap amount
    pub minimal: u64,
}

#[uniffi::remote(Record)]
pub struct PairMinerFees {
    pub lockup: u64,
    pub claim: u64,
}

#[uniffi::remote(Record)]
pub struct ChainMinerFees {
    pub server: u64,
    pub user: PairMinerFees,
}

#[uniffi::remote(Record)]
pub struct ChainFees {
    pub percentage: f64,
    pub miner_fees: ChainMinerFees,
}

#[uniffi::remote(Record)]
pub struct ReverseFees {
    pub percentage: f64,
    pub miner_fees: PairMinerFees,
}

#[uniffi::remote(Record)]
pub struct SubmarineFees {
    /// The percentage of the "send amount" that is charged by Boltz as "Boltz Fee".
    pub percentage: f64,
    /// The network fees charged for locking up and claiming funds onchain. These values are absolute, denominated in 10 ** -8 of the quote asset.
    pub miner_fees: u64,
}

#[uniffi::remote(Record)]
pub struct ChainPair {
    /// Pair hash, representing an id for an asset-pair swap
    pub hash: String,
    /// The exchange rate of the pair
    pub rate: f64,
    /// The swap limits
    pub limits: PairLimits,
    /// Total fees required for the swap
    pub fees: ChainFees,
}

#[uniffi::remote(Record)]
pub struct ReversePair {
    /// Pair hash, representing an id for an asset-pair swap
    pub hash: String,
    /// The exchange rate of the pair
    pub rate: f64,
    /// The swap limits
    pub limits: ReverseLimits,
    /// Total fees required for the swap
    pub fees: ReverseFees,
}

#[uniffi::remote(Record)]
pub struct SubmarinePair {
    /// Pair hash, representing an id for an asset-pair swap
    pub hash: String,
    /// The exchange rate of the pair
    pub rate: f64,
    /// The swap limits
    pub limits: SubmarinePairLimits,
    /// Total fees required for the swap
    pub fees: SubmarineFees,
}

#[uniffi::remote(Record)]
pub struct GetSubmarinePairsResponse {
    pub btc: HashMap<String, SubmarinePair>,
    pub lbtc: HashMap<String, SubmarinePair>,
}

#[uniffi::remote(Record)]
pub struct GetReversePairsResponse {
    pub btc: HashMap<String, ReversePair>,
}

#[uniffi::remote(Record)]
pub struct GetChainPairsResponse {
    pub btc: HashMap<String, ChainPair>,
    pub lbtc: HashMap<String, ChainPair>,
}
