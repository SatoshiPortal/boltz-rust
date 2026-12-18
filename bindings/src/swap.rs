use crate::boltz::BoltzApiClientV2;
use crate::boltz::{CreateChainRequest, CreateReverseRequest, CreateSubmarineRequest, Error};
use crate::network::ChainClient;
use crate::util::Preimage;
use bitcoin::hex::DisplayHex;
use bitcoin::key::{rand, Keypair, PublicKey};
use bitcoin::secp256k1::SecretKey;
use boltz_client::boltz::{
    ChainFees, ChainSwapDetails, CreateChainResponse, CreateReverseResponse,
    CreateSubmarineResponse, ReverseFees, Side, SubmarineFees,
};
use boltz_client::fees::Fee;
use boltz_client::network::Chain;
use boltz_client::swaps::{self, ZeroConfGuard};
use std::str::FromStr;
use std::sync::Arc;

/// The script of one side of a swap, built from the creation response the
/// caller stored. Pass it to `from_script` of a swap handle to rebuild the
/// swap later.
#[derive(Debug, uniffi::Object)]
pub struct SwapScript(swaps::SwapScript);

#[uniffi::export]
impl SwapScript {
    #[uniffi::constructor]
    pub fn from_submarine(
        chain: Chain,
        create_swap_response: &CreateSubmarineResponse,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let script =
            swaps::SwapScript::submarine_from_swap_resp(chain, create_swap_response, our_pubkey)?;
        Ok(Self(script))
    }

    #[uniffi::constructor]
    pub fn from_reverse(
        chain: Chain,
        reverse_response: &CreateReverseResponse,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let script =
            swaps::SwapScript::reverse_from_swap_resp(chain, reverse_response, our_pubkey)?;
        Ok(Self(script))
    }

    #[uniffi::constructor]
    pub fn from_chain(
        chain: Chain,
        side: Side,
        chain_swap_details: ChainSwapDetails,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let script =
            swaps::SwapScript::chain_from_swap_resp(chain, side, chain_swap_details, our_pubkey)?;
        Ok(Self(script))
    }
}

#[derive(uniffi::Record, Clone)]
pub struct TransactionOptions {
    /// Sign together with Boltz (key path). `false` builds the transaction
    /// on the script path.
    #[uniffi(default = true)]
    pub cooperative: bool,
    /// Chains on which an unconfirmed lockup may be claimed - ignored for
    /// refunds. None allows neither. A lockup verified under a chain's
    /// zero-conf option can only be claimed with that option set.
    #[uniffi(default = None)]
    pub zero_conf: Option<ZeroConfGuard>,
    /// Blocks before the lockup timeout within which nothing is signed
    /// together with Boltz, 1 to 255. Zero is an error.
    #[uniffi(default = 3)]
    pub timeout_margin: u8,
    /// Allow a claim at or after the lockup timeout. Only for when the
    /// preimage is already public - ignored for refunds.
    #[uniffi(default = false)]
    pub claim_after_timeout: bool,
}

impl Default for TransactionOptions {
    fn default() -> Self {
        Self {
            cooperative: true,
            zero_conf: None,
            timeout_margin: 3,
            claim_after_timeout: false,
        }
    }
}

fn core_options(options: Option<TransactionOptions>) -> Result<swaps::TransactionOptions, Error> {
    let options = options.unwrap_or_default();
    Ok(swaps::TransactionOptions::default()
        .with_cooperative(options.cooperative)
        .with_zero_conf(options.zero_conf.unwrap_or_default())
        .with_claim_after_timeout(options.claim_after_timeout)
        .with_timeout_margin(options.timeout_margin)?)
}

#[uniffi::remote(Record)]
pub struct ZeroConfGuard {
    #[uniffi(default = false)]
    pub bitcoin: bool,
    #[uniffi(default = false)]
    pub liquid: bool,
}

#[uniffi::remote(Enum)]
pub enum Fee {
    // In sat/vByte
    Relative(f64),
    // In satoshis
    Absolute(u64),
}

/// What a claim of a reverse swap needs besides the `VerifiedLockup`.
#[derive(uniffi::Record)]
pub struct ClaimParams {
    /// Keys of the claim public key the swap was created with.
    pub keys: Arc<KeyPair>,
    pub preimage: Arc<Preimage>,
    /// Address the claimed coins are sent to.
    pub destination: String,
    pub fee: Fee,
    #[uniffi(default = None)]
    pub options: Option<TransactionOptions>,
}

/// What a claim of a chain swap needs besides the `VerifiedLockup`.
#[derive(uniffi::Record)]
pub struct ChainClaimParams {
    /// Keys of the claim public key the swap was created with.
    pub claim_keys: Arc<KeyPair>,
    /// Keys of the refund public key the swap was created with. In a
    /// cooperative claim they sign Boltz's claim of the user's lockup, in
    /// exchange for Boltz's signature of this claim; required unless
    /// `options.cooperative` is false.
    pub refund_keys: Option<Arc<KeyPair>>,
    pub preimage: Arc<Preimage>,
    /// Address the claimed coins are sent to.
    pub destination: String,
    pub fee: Fee,
    #[uniffi(default = None)]
    pub options: Option<TransactionOptions>,
}

/// What a refund of the user's own lockup needs.
#[derive(uniffi::Record)]
pub struct RefundParams {
    /// Keys of the refund public key the swap was created with.
    pub keys: Arc<KeyPair>,
    /// Address the refunded coins are sent to.
    pub destination: String,
    pub fee: Fee,
    #[uniffi(default = None)]
    pub options: Option<TransactionOptions>,
}

/// Proof that the lockup Boltz funded was checked through the caller's chain
/// client. Returned by `verify_server_lockup`; it is what `claim` takes, and
/// cannot be built from Python.
#[derive(uniffi::Object)]
pub struct VerifiedLockup(swaps::VerifiedLockup);

#[uniffi::export]
impl VerifiedLockup {
    /// Id of the swap the lockup was verified for.
    pub fn swap_id(&self) -> String {
        self.0.swap_id().to_string()
    }

    /// Amount the lockup output holds, in satoshis.
    pub fn amount_sat(&self) -> u64 {
        self.0.amount_sat()
    }

    /// Id of the lockup transaction.
    pub fn txid(&self) -> String {
        self.0.txid()
    }

    /// Index of the lockup output in its transaction.
    pub fn vout(&self) -> u32 {
        self.0.vout()
    }

    /// Whether the lockup was seen confirmed and unspent. `false` when it was
    /// verified under the zero-conf option of its chain.
    pub fn confirmed(&self) -> bool {
        self.0.confirmed()
    }

    /// Height of the chain tip when the lockup was verified.
    pub fn tip_height(&self) -> u32 {
        self.0.tip_height()
    }
}

/// A payment made directly to the receiver's address under a magic routing
/// hint, as the caller's chain client saw it.
#[derive(uniffi::Record)]
pub struct DirectPayment {
    pub txid: String,
    pub vout: u32,
    pub amount_sat: u64,
    /// `false` only when verified under the Liquid zero-conf option.
    pub confirmed: bool,
}

fn check_chain(chain: Chain, chain_client: &ChainClient) -> Result<(), Error> {
    let client_chain = match chain {
        Chain::Bitcoin(_) => chain_client
            .0
            .bitcoin_client()
            .map(|client| Chain::Bitcoin(client.network())),
        Chain::Liquid(_) => chain_client
            .0
            .liquid_client()
            .map(|client| Chain::Liquid(client.network())),
    };
    match client_chain {
        Some(client_chain) if client_chain != chain => Err(Error::Protocol(format!(
            "The request is for {chain:?} but the chain client is on {client_chain:?}"
        ))),
        _ => Ok(()),
    }
}

/// A submarine swap: the user locks coins on chain and Boltz pays a Lightning
/// invoice.
#[derive(uniffi::Object)]
pub struct SubmarineSwap(swaps::SubmarineSwap);

#[uniffi::export(async_runtime = "tokio")]
impl SubmarineSwap {
    /// Creates the swap at Boltz and validates the response before returning
    /// it: lockup script, address and keys, the hashlock against the invoice,
    /// the amount to lock against the invoice amount and `fees`, the BIP21,
    /// and the timeout against the tip read through `chain_client`.
    ///
    /// `fees` are the fees of the pair the user approved. The invoice has to
    /// be for the network of the lockup chain and not expired. `request.from`
    /// has to be the chain of `chain_client`. Store `response()` and the
    /// refund key before paying `expected_amount()` to `address()`; an error
    /// means the response was not accepted.
    #[uniffi::constructor]
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateSubmarineRequest,
        fees: SubmarineFees,
    ) -> Result<Self, Error> {
        check_chain(request.from, chain_client)?;
        let swap = swaps::SubmarineSwap::create(
            &boltz_client.inner,
            &chain_client.0,
            request.to_core(),
            &fees,
        )
        .await?;
        Ok(Self(swap))
    }

    /// Rebuilds the swap from a script in the caller's storage, built with
    /// `SwapScript.from_submarine`. It can refund and cooperatively claim;
    /// `response`, `address`, `expected_amount` and `bip21` are `None`.
    #[uniffi::constructor]
    pub fn from_script(script: &SwapScript, swap_id: String) -> Result<Self, Error> {
        Ok(Self(swaps::SubmarineSwap::from_script(
            script.0.clone(),
            swap_id,
        )?))
    }

    pub fn id(&self) -> String {
        self.0.id().to_string()
    }

    pub fn script(&self) -> Arc<SwapScript> {
        Arc::new(SwapScript(self.0.script().clone()))
    }

    /// The validated response of Boltz. `None` unless made with `create`.
    pub fn response(&self) -> Option<CreateSubmarineResponse> {
        self.0.response().cloned()
    }

    /// The validated address to lock coins at.
    pub fn address(&self) -> Option<String> {
        self.0.address().map(str::to_string)
    }

    /// The validated amount to lock, in satoshis.
    pub fn expected_amount(&self) -> Option<u64> {
        self.0.expected_amount()
    }

    /// The validated BIP21 URI paying `expected_amount()` to `address()`.
    pub fn bip21(&self) -> Option<String> {
        self.0.bip21().map(str::to_string)
    }

    /// Signs Boltz's claim of the user's lockup once Boltz reports
    /// `transaction.claim.pending`, after checking that the preimage Boltz
    /// presents pays `invoice` and opens the swap's hashlock. Fails when
    /// `invoice` is not the invoice the swap was created with. `keys` is the
    /// refund keypair.
    pub async fn cooperative_claim(
        &self,
        keys: &KeyPair,
        invoice: &str,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<(), Error> {
        self.0
            .cooperative_claim(&keys.inner, invoice, &boltz_client.inner)
            .await?;
        Ok(())
    }

    /// Refunds the user's own lockup. Takes no amount. Cooperative before the
    /// timeout margin, for a swap Boltz considers failed; on the script path
    /// otherwise. The transaction is returned, not broadcast.
    pub async fn refund(
        &self,
        params: RefundParams,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        let options = core_options(params.options)?;
        let tx = self
            .0
            .refund(
                swaps::RefundParams {
                    keys: &params.keys.inner,
                    destination: &params.destination,
                    fee: params.fee,
                    options: &options,
                },
                &chain_client.0,
                &boltz_client.inner,
            )
            .await?;
        Ok(BtcLikeTransaction(tx))
    }
}

/// A reverse swap: the user pays a Lightning invoice and claims the coins
/// Boltz locks on chain.
#[derive(uniffi::Object)]
pub struct ReverseSwap(swaps::ReverseSwap);

#[uniffi::export(async_runtime = "tokio")]
impl ReverseSwap {
    /// Creates the swap at Boltz and validates the response before returning
    /// it: lockup script, address and keys, the hashlock and the invoice
    /// against `preimage`, the invoice amount against the request, Boltz's
    /// lockup amount against `fees`, the timeout against the tip read through
    /// `chain_client`, and the magic routing hint whenever the request carries
    /// an address signature.
    ///
    /// `preimage` has to hash to `request.preimage_hash`. `request.to` has to
    /// be the chain of `chain_client`. Store `response()`, the claim key and
    /// the preimage before paying `invoice()`.
    #[uniffi::constructor]
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateReverseRequest,
        fees: ReverseFees,
        preimage: &Preimage,
    ) -> Result<Self, Error> {
        check_chain(request.to, chain_client)?;
        let swap = swaps::ReverseSwap::create(
            &boltz_client.inner,
            &chain_client.0,
            request.to_core()?,
            &fees,
            &preimage.0,
        )
        .await?;
        Ok(Self(swap))
    }

    /// Rebuilds the swap from a script in the caller's storage, built with
    /// `SwapScript.from_reverse`. The amount Boltz has to lock comes from
    /// that storage too, and is passed to `verify_server_lockup`.
    #[uniffi::constructor]
    pub fn from_script(script: &SwapScript, swap_id: String) -> Result<Self, Error> {
        Ok(Self(swaps::ReverseSwap::from_script(
            script.0.clone(),
            swap_id,
        )?))
    }

    pub fn id(&self) -> String {
        self.0.id().to_string()
    }

    pub fn script(&self) -> Arc<SwapScript> {
        Arc::new(SwapScript(self.0.script().clone()))
    }

    /// The validated response of Boltz. `None` unless made with `create`.
    pub fn response(&self) -> Option<CreateReverseResponse> {
        self.0.response().cloned()
    }

    /// The validated invoice to pay. `None` unless made with `create`.
    pub fn invoice(&self) -> Option<String> {
        self.0.invoice().map(str::to_string)
    }

    /// Checks Boltz's lockup through `chain_client` and returns the proof
    /// `claim` takes. The one place an amount is passed: the lockup has to
    /// hold at least `expected_amount_sat` on a single output, pay the swap's
    /// script, be L-BTC on Liquid, be before its timeout, and be confirmed and
    /// unspent unless `options` sets the zero-conf option of its chain.
    /// Raises `LockupNotConfirmed` / `LockupNotVisible` for the caller to
    /// retry.
    #[uniffi::method(default(options = None))]
    pub async fn verify_server_lockup(
        &self,
        chain_client: &ChainClient,
        expected_amount_sat: u64,
        options: Option<TransactionOptions>,
    ) -> Result<VerifiedLockup, Error> {
        let options = core_options(options)?;
        let lockup = self
            .0
            .verify_server_lockup(&chain_client.0, expected_amount_sat, &options)
            .await?;
        Ok(VerifiedLockup(lockup))
    }

    /// Verifies a payment made directly to `claim_address` under the magic
    /// routing hint of this swap, from the chain client's own copy of
    /// transaction `txid`: an output pays the address, in L-BTC (unblinded
    /// with `blinding_key`), at least `expected_amount_sat`, confirmed unless
    /// `options` sets the Liquid zero-conf option. Liquid only. The address
    /// has to come from a wallet that never reuses addresses.
    #[uniffi::method(default(options = None))]
    pub async fn verify_direct_payment(
        &self,
        chain_client: &ChainClient,
        txid: &str,
        claim_address: &str,
        blinding_key: Option<SecretKey>,
        expected_amount_sat: u64,
        options: Option<TransactionOptions>,
    ) -> Result<DirectPayment, Error> {
        let options = core_options(options)?;
        let payment = self
            .0
            .verify_direct_payment(
                &chain_client.0,
                txid,
                claim_address,
                blinding_key,
                expected_amount_sat,
                &options,
            )
            .await?;
        Ok(DirectPayment {
            txid: payment.txid().to_string(),
            vout: payment.vout(),
            amount_sat: payment.amount_sat(),
            confirmed: payment.confirmed(),
        })
    }

    /// Claims the verified lockup. Takes no amount. The lockup is read again
    /// before anything is signed or sent to Boltz, and the tip is fetched
    /// again: within the timeout margin the claim is built on the script
    /// path. The transaction is returned, not broadcast.
    pub async fn claim(
        &self,
        lockup: &VerifiedLockup,
        params: ClaimParams,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        let options = core_options(params.options)?;
        let tx = self
            .0
            .claim(
                &lockup.0,
                swaps::ClaimParams {
                    keys: &params.keys.inner,
                    preimage: &params.preimage.0,
                    destination: &params.destination,
                    fee: params.fee,
                    options: &options,
                },
                &chain_client.0,
                &boltz_client.inner,
            )
            .await?;
        Ok(BtcLikeTransaction(tx))
    }
}

/// A chain swap: the user locks coins on one chain and claims the coins Boltz
/// locks on the other.
#[derive(uniffi::Object)]
pub struct ChainSwap(swaps::ChainSwap);

#[uniffi::export(async_runtime = "tokio")]
impl ChainSwap {
    /// Creates the swap at Boltz and validates both sides of the response
    /// before returning it: scripts, addresses, keys and hashlocks, the
    /// amounts against the request and `fees`, the BIP21 of the user's lockup,
    /// and both timeouts against the tips read through `chain_client`.
    ///
    /// `request.from` and `request.to` have to be chains of `chain_client`. A
    /// request without amounts gets none: agree the amount with
    /// `accept_quote` once the user has locked.
    #[uniffi::constructor]
    pub async fn create(
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        request: CreateChainRequest,
        fees: ChainFees,
    ) -> Result<Self, Error> {
        check_chain(request.from, chain_client)?;
        check_chain(request.to, chain_client)?;
        let swap = swaps::ChainSwap::create(
            &boltz_client.inner,
            &chain_client.0,
            request.to_core()?,
            &fees,
        )
        .await?;
        Ok(Self(swap))
    }

    /// Rebuilds the swap from the scripts of both sides in the caller's
    /// storage, built with `SwapScript.from_chain`: the lockup side with the
    /// refund key, the claim side with the claim key. Fails unless they are
    /// the two sides of one swap.
    #[uniffi::constructor]
    pub fn from_script(
        lockup_script: &SwapScript,
        claim_script: &SwapScript,
        swap_id: String,
    ) -> Result<Self, Error> {
        Ok(Self(swaps::ChainSwap::from_script(
            lockup_script.0.clone(),
            claim_script.0.clone(),
            swap_id,
        )?))
    }

    pub fn id(&self) -> String {
        self.0.id().to_string()
    }

    /// The script of the user's lockup.
    pub fn lockup_script(&self) -> Option<Arc<SwapScript>> {
        self.0
            .lockup_script()
            .map(|script| Arc::new(SwapScript(script.clone())))
    }

    /// The script of Boltz's lockup, which the user claims.
    pub fn claim_script(&self) -> Option<Arc<SwapScript>> {
        self.0
            .claim_script()
            .map(|script| Arc::new(SwapScript(script.clone())))
    }

    /// The validated response of Boltz. `None` unless made with `create`.
    pub fn response(&self) -> Option<CreateChainResponse> {
        self.0.response().cloned()
    }

    /// Accepts the quote Boltz offers for what the user locked, after reading
    /// the user's lockup through `chain_client` and checking the quote
    /// against `fees`, and returns the accepted amount: what
    /// `verify_server_lockup` takes afterwards.
    pub async fn accept_quote(
        &self,
        boltz_client: &BoltzApiClientV2,
        chain_client: &ChainClient,
        fees: ChainFees,
    ) -> Result<u64, Error> {
        Ok(self
            .0
            .accept_quote(&boltz_client.inner, &chain_client.0, &fees)
            .await?)
    }

    /// Checks Boltz's lockup, the claim side, through `chain_client` and
    /// returns the proof `claim` takes. The one place an amount is passed:
    /// the claim amount of the response, or the amount `accept_quote`
    /// returned. Same checks as `ReverseSwap.verify_server_lockup`.
    #[uniffi::method(default(options = None))]
    pub async fn verify_server_lockup(
        &self,
        chain_client: &ChainClient,
        expected_amount_sat: u64,
        options: Option<TransactionOptions>,
    ) -> Result<VerifiedLockup, Error> {
        let options = core_options(options)?;
        let lockup = self
            .0
            .verify_server_lockup(&chain_client.0, expected_amount_sat, &options)
            .await?;
        Ok(VerifiedLockup(lockup))
    }

    /// Claims the verified lockup. Takes no amount. A cooperative claim signs
    /// Boltz's claim of the user's lockup with `params.refund_keys` in the
    /// same exchange. The transaction is returned, not broadcast.
    pub async fn claim(
        &self,
        lockup: &VerifiedLockup,
        params: ChainClaimParams,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        let options = core_options(params.options)?;
        let tx = self
            .0
            .claim(
                &lockup.0,
                swaps::ChainClaimParams {
                    claim_keys: &params.claim_keys.inner,
                    refund_keys: params.refund_keys.as_ref().map(|keys| &keys.inner),
                    preimage: &params.preimage.0,
                    destination: &params.destination,
                    fee: params.fee,
                    options: &options,
                },
                &chain_client.0,
                &boltz_client.inner,
            )
            .await?;
        Ok(BtcLikeTransaction(tx))
    }

    /// Refunds the user's own lockup. Takes no amount. Never refund a swap
    /// whose claim was broadcast. The transaction is returned, not broadcast.
    pub async fn refund(
        &self,
        params: RefundParams,
        chain_client: &ChainClient,
        boltz_client: &BoltzApiClientV2,
    ) -> Result<BtcLikeTransaction, Error> {
        let options = core_options(params.options)?;
        let tx = self
            .0
            .refund(
                swaps::RefundParams {
                    keys: &params.keys.inner,
                    destination: &params.destination,
                    fee: params.fee,
                    options: &options,
                },
                &chain_client.0,
                &boltz_client.inner,
            )
            .await?;
        Ok(BtcLikeTransaction(tx))
    }
}

#[derive(uniffi::Object)]
pub struct BtcLikeTransaction(pub(crate) swaps::BtcLikeTransaction);

#[uniffi::export]
impl BtcLikeTransaction {
    #[uniffi::method]
    pub fn hex(&self) -> String {
        match &self.0 {
            swaps::BtcLikeTransaction::Bitcoin(tx) => {
                bitcoin::consensus::serialize(tx).to_lower_hex_string()
            }
            swaps::BtcLikeTransaction::Liquid(tx) => {
                elements::encode::serialize(tx).to_lower_hex_string()
            }
        }
    }

    #[uniffi::method]
    pub fn txid(&self) -> String {
        match &self.0 {
            swaps::BtcLikeTransaction::Bitcoin(tx) => tx.compute_txid().to_string(),
            swaps::BtcLikeTransaction::Liquid(tx) => tx.txid().to_string(),
        }
    }
}

#[derive(uniffi::Object)]
pub struct KeyPair {
    inner: Keypair,
}

#[uniffi::export]
impl KeyPair {
    #[uniffi::constructor]
    pub fn new() -> Self {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let key = Keypair::new(&secp, &mut rand::thread_rng());
        KeyPair { inner: key }
    }

    #[uniffi::constructor]
    pub fn from_secret_key(secret: SecretKey) -> Self {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        KeyPair {
            inner: Keypair::from_secret_key(&secp, &secret),
        }
    }

    #[uniffi::method]
    pub fn secret(&self) -> SecretKey {
        self.inner.secret_key()
    }

    #[uniffi::method]
    pub fn public(&self) -> PublicKey {
        self.inner.public_key().into()
    }
}

impl Default for KeyPair {
    fn default() -> Self {
        Self::new()
    }
}

uniffi::custom_type!(PublicKey, String, {
    remote,
    try_lift: |val| match PublicKey::from_str(val.as_str()) {
        Ok(key) => Ok(key),
        Err(e) => Err(e.into())
    },
    lower: |val| val.to_string(),
});

uniffi::custom_type!(SecretKey, String, {
    remote,
    try_lift: |val| match SecretKey::from_str(val.as_str()) {
        Ok(key) => Ok(key),
        Err(e) => Err(e.into())
    },
    lower: |val| val.secret_bytes().to_upper_hex_string(),
});
