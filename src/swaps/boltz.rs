//!
//! ### Boltz v2 API
//! ## Estimate fees
//!
//! ### Example
//! ```
//! let client = BoltzApiClient::new(BOLTZ_MAINNET_URL);
//! let pairs = client.get_pairs()?;
//! let btc_pair = pairs.get_btc_pair();
//! let output_amount = 75_000;
//! let base_fees = btc_pair.fees.reverse_base(output_amount)?;
//! let claim_fee = btc_pair.fees.reverse_claim_estimate();
//! println!("CALCULATED FEES: {}", base_fees);
//! println!("ONCHAIN LOCKUP: {}", output_amount - base_fees);
//! println!(
//!     "ONCHAIN RECIEVABLE: {}",
//!     output_amount - base_fees - claim_fee
//! );

use crate::network::Network;
use crate::swaps::fees;
use crate::swaps::validations::{self, check_limits_within, validate_magic_routing_hint};
#[cfg(feature = "ws")]
use crate::util::ensure_rustls_crypto_provider;
use crate::util::http::{self, HttpResponse};
use crate::util::invoice::unix_time;
use crate::{error::Error, network::Chain, util::secrets::Preimage};
use bitcoin::secp256k1;
use bitcoin::{hashes::sha256, hex::DisplayHex, PublicKey};
use reqwest::Method;
use secp256k1_musig::musig;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt::{Display, Formatter};
use std::str::FromStr;
use std::time::Duration;

pub const BOLTZ_TESTNET_URL_V2: &str = "https://api.testnet.boltz.exchange/v2";
pub const BOLTZ_MAINNET_URL_V2: &str = "https://api.boltz.exchange/v2";
pub const BOLTZ_REGTEST: &str = "http://localhost:9001/v2";

#[cfg(feature = "ws")]
pub use crate::swaps::status_stream::{BoltzWsApi, BoltzWsConfig};
#[cfg(feature = "ws")]
pub use tokio_tungstenite_wasm;
#[cfg(feature = "ws")]
use tokio_tungstenite_wasm::{connect, connect_with_protocols, WebSocketStream};

#[derive(Serialize, Deserialize, Debug)]
pub struct HeightResponse {
    #[serde(rename = "BTC")]
    pub btc: u32,
    #[serde(rename = "L-BTC")]
    pub lbtc: u32,
}

/// Various limits of swap parameters
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PairLimits {
    /// Maximum swap amount
    pub maximal: u64,
    /// Minimum swap amount
    pub minimal: u64,
    /// Maximum amount allowed for zero-conf
    pub maximal_zero_conf: u64,
}

impl PairLimits {
    /// Check whether the output amount intended is within the Limits
    pub fn within(&self, output_amount: u64) -> Result<(), Error> {
        check_limits_within(self.maximal, self.minimal, output_amount)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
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

impl SubmarinePairLimits {
    /// Check whether the output amount intended is within the Limits
    pub fn within(&self, output_amount: u64) -> Result<(), Error> {
        let minimal = self.minimal_batched.unwrap_or(self.minimal);
        check_limits_within(self.maximal, minimal, output_amount)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ReverseLimits {
    /// Maximum swap amount
    pub maximal: u64,
    /// Minimum swap amount
    pub minimal: u64,
}

impl ReverseLimits {
    /// Check whether the output amount intended is within the Limits
    pub fn within(&self, output_amount: u64) -> Result<(), Error> {
        check_limits_within(self.maximal, self.minimal, output_amount)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct PairMinerFees {
    pub lockup: u64,
    pub claim: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ChainMinerFees {
    pub server: u64,
    pub user: PairMinerFees,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ChainFees {
    pub percentage: f64,
    pub miner_fees: ChainMinerFees,
}

impl ChainFees {
    pub fn total(&self, amount_sat: u64) -> u64 {
        self.boltz(amount_sat) + self.claim_estimate() + self.lockup() + self.server()
    }

    pub fn boltz(&self, amount_sat: u64) -> u64 {
        ((self.percentage / 100.0) * amount_sat as f64).ceil() as u64
    }

    pub fn claim_estimate(&self) -> u64 {
        self.miner_fees.user.claim
    }

    pub fn lockup(&self) -> u64 {
        self.miner_fees.user.lockup
    }

    pub fn server(&self) -> u64 {
        self.miner_fees.server
    }

    /// What Boltz locks when the user locks `user_lock_sat`. Calculated as
    /// Boltz does; its own figure can still differ by a satoshi, and the
    /// validated response is the amount to act on.
    pub fn server_lock_amount(&self, user_lock_sat: u64) -> Result<u64, Error> {
        fees::chain_server_lock_amount(self.percentage, self.miner_fees.server, user_lock_sat)
    }

    /// What the user locks for Boltz to lock `server_lock_sat`. Calculated as
    /// Boltz does; its own figure can still differ by a satoshi, and the
    /// validated response is the amount to act on.
    pub fn user_lock_amount(&self, server_lock_sat: u64) -> Result<u64, Error> {
        fees::chain_user_lock_amount(self.percentage, self.miner_fees.server, server_lock_sat)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct ReverseFees {
    pub percentage: f64,
    pub miner_fees: PairMinerFees,
}

impl ReverseFees {
    pub fn total(&self, invoice_amount_sat: u64) -> u64 {
        self.boltz(invoice_amount_sat) + self.claim_estimate() + self.lockup()
    }

    pub fn boltz(&self, invoice_amount_sat: u64) -> u64 {
        ((self.percentage / 100.0) * invoice_amount_sat as f64).ceil() as u64
    }

    pub fn claim_estimate(&self) -> u64 {
        self.miner_fees.claim
    }

    pub fn lockup(&self) -> u64 {
        self.miner_fees.lockup
    }

    /// What Boltz locks on chain for an invoice of `invoice_sat`. Calculated
    /// as Boltz does; its own figure can still differ by a satoshi, and the
    /// validated response is the amount to act on.
    pub fn onchain_amount(&self, invoice_sat: u64) -> Result<u64, Error> {
        fees::reverse_onchain_amount(self.percentage, self.miner_fees.lockup, invoice_sat)
    }

    /// The invoice amount that makes Boltz lock `onchain_sat`. Calculated as
    /// Boltz does; its own figure can still differ by a satoshi.
    pub fn invoice_amount(&self, onchain_sat: u64) -> Result<u64, Error> {
        fees::reverse_invoice_amount(self.percentage, self.miner_fees.lockup, onchain_sat)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct SubmarineFees {
    /// The percentage of the "send amount" that is charged by Boltz as "Boltz Fee".
    pub percentage: f64,
    /// The network fees charged for locking up and claiming funds onchain. These values are absolute, denominated in 10 ** -8 of the quote asset.
    pub miner_fees: u64,
}

impl SubmarineFees {
    pub fn total(&self, invoice_amount_sat: u64) -> u64 {
        self.boltz(invoice_amount_sat) + self.network()
    }

    pub fn boltz(&self, invoice_amount_sat: u64) -> u64 {
        ((self.percentage / 100.0) * invoice_amount_sat as f64).ceil() as u64
    }

    pub fn network(&self) -> u64 {
        self.miner_fees
    }

    /// What the swap asks the user to lock for an invoice of `invoice_sat`.
    /// Calculated as Boltz does; its own figure can still differ by a
    /// satoshi, and the lockup has to pay the amount in the validated
    /// response.
    pub fn expected_amount(&self, invoice_sat: u64) -> Result<u64, Error> {
        fees::submarine_expected_amount(self.percentage, self.miner_fees, invoice_sat)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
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

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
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

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetSubmarinePairsResponse {
    #[serde(rename = "BTC")]
    pub btc: HashMap<String, SubmarinePair>,
    #[serde(rename = "L-BTC")]
    pub lbtc: HashMap<String, SubmarinePair>,
}

impl GetSubmarinePairsResponse {
    /// Get the BtcBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_btc_to_btc_pair(&self) -> Option<SubmarinePair> {
        self.btc.get("BTC").cloned()
    }

    /// Get the BtcLBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_btc_to_lbtc_pair(&self) -> Option<SubmarinePair> {
        self.btc.get("L-BTC").cloned()
    }

    /// Get the LBtcBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_lbtc_to_btc_pair(&self) -> Option<SubmarinePair> {
        self.lbtc.get("BTC").cloned()
    }

    /// Get the LBtcLBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_lbtc_to_lbtc_pair(&self) -> Option<SubmarinePair> {
        self.lbtc.get("L-BTC").cloned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetReversePairsResponse {
    #[serde(rename = "BTC")]
    pub btc: HashMap<String, ReversePair>,
}

impl GetReversePairsResponse {
    /// Get the BtcBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_btc_to_btc_pair(&self) -> Option<ReversePair> {
        self.btc.get("BTC").cloned()
    }

    /// Get the BtcLBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_btc_to_lbtc_pair(&self) -> Option<ReversePair> {
        self.btc.get("L-BTC").cloned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetChainPairsResponse {
    #[serde(rename = "BTC")]
    pub btc: HashMap<String, ChainPair>,
    #[serde(rename = "L-BTC")]
    pub lbtc: HashMap<String, ChainPair>,
}

impl GetChainPairsResponse {
    /// Get the BtcLBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_btc_to_lbtc_pair(&self) -> Option<ChainPair> {
        self.btc.get("L-BTC").cloned()
    }

    /// Get the LBtcBtc Pair data from the response.
    /// Returns None if not found.
    pub fn get_lbtc_to_btc_pair(&self) -> Option<ChainPair> {
        self.lbtc.get("BTC").cloned()
    }
}

/// The deadline of a request to Boltz, body included, when the caller gives
/// none.
pub const DEFAULT_BOLTZ_TIMEOUT: Duration = Duration::from_secs(30);

/// Reference Documnetation: <https://api.boltz.exchange/swagger>
///
/// Every request has a deadline, body included: `timeout`, or
/// [`DEFAULT_BOLTZ_TIMEOUT`] when it is `None`. Redirects are never followed,
/// and a body over 32 MiB is refused.
#[derive(Debug, Clone)]
pub struct BoltzApiClientV2 {
    base_url: String,
    http_client: reqwest::Client,
    timeout: Option<Duration>,
}

impl BoltzApiClientV2 {
    pub fn new(base_url: String, timeout: Option<Duration>) -> Self {
        let http_client = http::client();
        Self {
            base_url,
            http_client,
            timeout,
        }
    }

    pub fn default(network: Network) -> Self {
        let base_url = match network {
            Network::Mainnet => BOLTZ_MAINNET_URL_V2.to_string(),
            Network::Testnet => BOLTZ_TESTNET_URL_V2.to_string(),
            Network::Regtest => BOLTZ_REGTEST.to_string(),
        };
        Self::new(base_url, None)
    }

    /// Uses `http_client` for every request. `timeout`, or
    /// [`DEFAULT_BOLTZ_TIMEOUT`] when `None`, is set on each request and takes
    /// precedence over a timeout configured on the client. A response that
    /// comes from a redirect is refused even if the client followed it.
    pub fn with_client(
        base_url: String,
        http_client: reqwest::Client,
        timeout: Option<Duration>,
    ) -> Self {
        Self {
            base_url,
            http_client,
            timeout,
        }
    }

    /// Returns the WebSocket URL for the Boltz server: the scheme `https`
    /// becomes `wss` and `http` becomes `ws`; the rest of the URL is kept.
    pub fn get_ws_url(&self) -> String {
        let url = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.base_url.clone()
        };
        url + "/ws"
    }

    /// Returns the web socket connection to the boltz server
    #[cfg(feature = "ws")]
    pub async fn connect_ws(&self) -> Result<WebSocketStream, Error> {
        ensure_rustls_crypto_provider();
        Ok(connect(self.get_ws_url()).await?)
    }

    /// Same as `connect_ws` but with protocols
    #[cfg(feature = "ws")]
    pub async fn connect_ws_with_protocols(
        &self,
        protocols: &[&str],
    ) -> Result<WebSocketStream, Error> {
        ensure_rustls_crypto_provider();
        Ok(connect_with_protocols(self.get_ws_url(), protocols).await?)
    }

    #[cfg(feature = "ws")]
    pub fn ws(&self, config: BoltzWsConfig) -> BoltzWsApi {
        BoltzWsApi::new(self.get_ws_url(), config)
    }

    async fn send(
        &self,
        method: Method,
        end_point: &str,
        data: Option<Value>,
    ) -> Result<HttpResponse, Error> {
        let url = format!("{}/{}", self.base_url, end_point);
        let mut request = self
            .http_client
            .request(method, url)
            .timeout(self.timeout.unwrap_or(DEFAULT_BOLTZ_TIMEOUT));
        if let Some(data) = data {
            request = request.json(&data);
        }
        http::send(request, http::MAX_RESPONSE_BYTES).await
    }

    async fn get_json<T: DeserializeOwned>(&self, end_point: &str) -> Result<T, Error> {
        let response = self.send(Method::GET, end_point, None).await?;
        Self::parse_json_response(response)
    }

    async fn post_json<T: DeserializeOwned>(
        &self,
        end_point: &str,
        data: impl Serialize,
    ) -> Result<T, Error> {
        let response = self
            .send(Method::POST, end_point, Some(serde_json::to_value(data)?))
            .await?;
        Self::parse_json_response(response)
    }

    async fn patch(&self, end_point: &str, data: impl Serialize) -> Result<Value, Error> {
        let response = self
            .send(Method::PATCH, end_point, Some(serde_json::to_value(data)?))
            .await?;
        Self::parse_json_response(response)
    }

    fn status_error(response: &HttpResponse) -> Error {
        let body = response.lossy_text();
        let value = serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body));
        Error::HTTPStatusNotSuccess(response.status, value)
    }

    /// A status other than 2xx is [`Error::HTTPStatusNotSuccess`] with the
    /// body; a 2xx body that is not the expected JSON is [`Error::JSON`].
    fn parse_json_response<T: DeserializeOwned>(response: HttpResponse) -> Result<T, Error> {
        if !response.status.is_success() {
            return Err(Self::status_error(&response));
        }
        Ok(serde_json::from_slice(&response.body)?)
    }

    pub async fn get_fee_estimation(&self) -> Result<GetFeeEstimationResponse, Error> {
        self.get_json("chain/fees").await
    }

    pub async fn get_height(&self) -> Result<HeightResponse, Error> {
        self.get_json("chain/heights").await
    }

    pub async fn get_submarine_pairs(&self) -> Result<GetSubmarinePairsResponse, Error> {
        self.get_json("swap/submarine").await
    }

    pub async fn get_reverse_pairs(&self) -> Result<GetReversePairsResponse, Error> {
        self.get_json("swap/reverse").await
    }

    pub async fn get_chain_pairs(&self) -> Result<GetChainPairsResponse, Error> {
        self.get_json("swap/chain").await
    }

    pub async fn post_swap_req(
        &self,
        swap_request: &CreateSubmarineRequest,
    ) -> Result<CreateSubmarineResponse, Error> {
        let data = serde_json::to_value(swap_request)?;
        self.post_json("swap/submarine", data).await
    }

    pub async fn post_reverse_req(
        &self,
        req: CreateReverseRequest,
    ) -> Result<CreateReverseResponse, Error> {
        self.post_json("swap/reverse", req).await
    }

    pub async fn post_chain_req(
        &self,
        req: CreateChainRequest,
    ) -> Result<CreateChainResponse, Error> {
        self.post_json("swap/chain", req).await
    }

    pub async fn get_submarine_claim_tx_details(
        &self,
        id: &String,
    ) -> Result<SubmarineClaimTxResponse, Error> {
        let endpoint = format!("swap/submarine/{id}/claim");
        self.get_json(&endpoint).await
    }

    pub async fn get_chain_claim_tx_details(
        &self,
        id: &String,
    ) -> Result<Option<ChainClaimTxResponse>, Error> {
        let endpoint = format!("swap/chain/{id}/claim");
        let response = self.send(Method::GET, &endpoint, None).await?;
        if !response.status.is_success() {
            return match serde_json::from_slice::<ErrorResponse>(&response.body) {
                Ok(error) if error.error == "server claim succeeded already" => Ok(None),
                _ => Err(Self::status_error(&response)),
            };
        }
        Ok(serde_json::from_slice(&response.body)?)
    }

    pub async fn post_submarine_claim_tx_details(
        &self,
        id: &String,
        pub_nonce: musig::PublicNonce,
        partial_sig: musig::PartialSignature,
    ) -> Result<Value, Error> {
        let data = json!(
            {
                "pubNonce": pub_nonce.serialize().to_lower_hex_string(),
                "partialSignature": partial_sig.serialize().to_lower_hex_string()
            }
        );
        let endpoint = format!("swap/submarine/{id}/claim");
        self.post_json(&endpoint, data).await
    }

    pub async fn post_chain_claim_tx_details(
        &self,
        id: &String,
        preimage: &Preimage,
        signature: Option<(musig::PartialSignature, musig::PublicNonce)>,
        to_sign: ToSign,
    ) -> Result<PartialSig, Error> {
        let data = match signature {
            Some((partial_sig, pub_nonce)) => json!(
                {
                "preimage": preimage.bytes.ok_or(Error::Protocol("Preimage bytes not available to post chain claim".to_string()))?.to_lower_hex_string(),
                "signature": PartialSig {
                    pub_nonce: pub_nonce.serialize().to_lower_hex_string(),
                    partial_signature: partial_sig.serialize().to_lower_hex_string(),
                },
                "toSign": to_sign,
            }
            ),
            None => json!(
                {
                    "preimage": preimage.bytes.ok_or(Error::Protocol("Preimage bytes not available to post chain claim".to_string()))?.to_lower_hex_string(),
                    "toSign": to_sign,
                }
            ),
        };
        let endpoint = format!("swap/chain/{id}/claim");
        self.post_json(&endpoint, data).await
    }

    pub async fn get_reverse_tx(&self, id: &str) -> Result<ReverseSwapTxResp, Error> {
        self.get_json(&format!("swap/reverse/{id}/transaction"))
            .await
    }

    pub async fn get_submarine_tx(&self, id: &str) -> Result<SubmarineSwapTxResp, Error> {
        self.get_json(&format!("swap/submarine/{id}/transaction"))
            .await
    }

    pub async fn get_submarine_preimage(
        &self,
        id: &str,
    ) -> Result<SubmarineSwapPreimageResp, Error> {
        self.get_json(&format!("swap/submarine/{id}/preimage"))
            .await
    }

    pub async fn get_chain_txs(&self, id: &str) -> Result<ChainSwapTxResp, Error> {
        self.get_json(&format!("swap/chain/{id}/transactions"))
            .await
    }

    pub async fn get_reverse_partial_sig(
        &self,
        id: &String,
        preimage: &Preimage,
        pub_nonce: &musig::PublicNonce,
        claim_tx_hex: &String,
    ) -> Result<PartialSig, Error> {
        let data = json!(
            {
                "preimage": preimage.bytes.ok_or(Error::Protocol("Preimage bytes not available to post chain claim".to_string()))?.to_lower_hex_string(),
                "pubNonce": pub_nonce.serialize().to_lower_hex_string(),
                "transaction": claim_tx_hex,
                "index": 0
            }
        );

        let endpoint = format!("swap/reverse/{id}/claim");
        self.post_json(&endpoint, data).await
    }

    pub async fn get_submarine_partial_sig(
        &self,
        id: &String,
        input_index: usize,
        pub_nonce: &musig::PublicNonce,
        refund_tx_hex: &String,
    ) -> Result<PartialSig, Error> {
        let data = json!(
            {
                "pubNonce": pub_nonce.serialize().to_lower_hex_string(),
                "transaction": refund_tx_hex,
                "index": input_index
            }
        );

        let endpoint = format!("swap/submarine/{id}/refund");
        self.post_json(&endpoint, data).await
    }

    pub async fn get_chain_partial_sig(
        &self,
        id: &String,
        input_index: usize,
        pub_nonce: &musig::PublicNonce,
        refund_tx_hex: &String,
    ) -> Result<PartialSig, Error> {
        let data = json!(
            {
                "pubNonce": pub_nonce.serialize().to_lower_hex_string(),
                "transaction": refund_tx_hex,
                "index": input_index
            }
        );

        let endpoint = format!("swap/chain/{id}/refund");
        self.post_json(&endpoint, data).await
    }

    pub async fn get_mrh_bip21(&self, invoice: &str) -> Result<MrhResponse, Error> {
        let request = format!("swap/reverse/{invoice}/bip21");
        self.get_json(&request).await
    }

    pub async fn broadcast_tx(&self, chain: Chain, tx_hex: &String) -> Result<Value, Error> {
        let data = json!(
            {
                "hex": tx_hex
            }
        );

        let chain = match chain {
            Chain::Bitcoin(_) => "BTC",
            Chain::Liquid(_) => "L-BTC",
        };

        let end_point = format!("chain/{chain}/transaction");
        self.post_json(&end_point, data).await
    }

    /// Creates a BOLT12 offer
    pub async fn post_bolt12_offer(&self, req: CreateBolt12OfferRequest) -> Result<(), Error> {
        let data = serde_json::to_value(req)?;
        let end_point = "lightning/BTC/bolt12".to_string();
        self.post_json::<Value>(&end_point, data).await?;
        Ok(())
    }

    /// Updates the webhook URL for a BOLT12 offer
    ///
    /// # Arguments
    ///   * `req` - The request object containing the offer and the new webhook URL
    ///     * `offer` - The BOLT12 offer
    ///     * `url` - The updated webhook URL. Setting to None will remove the webhook URL from the registered offer
    ///     * `signature` - The schnorr signature of the SHA256 hash of the webhook URL or "UPDATE" when not set
    pub async fn patch_bolt12_offer(&self, req: UpdateBolt12OfferRequest) -> Result<(), Error> {
        let data = serde_json::to_value(req)?;
        let end_point = "lightning/BTC/bolt12".to_string();
        self.patch(&end_point, data).await?;
        Ok(())
    }

    /// Deletes a BOLT12 offer
    ///
    /// # Arguments
    ///    * `offer` - The BOLT12 offer
    ///    * `signature` - This schnorr signature of the SHA256 hash of "DELETE"
    pub async fn delete_bolt12_offer(&self, offer: &str, signature: &str) -> Result<(), Error> {
        let data = json!(
            {
                "offer": offer,
                "signature": signature,
            }
        );

        let end_point = "lightning/BTC/bolt12/delete".to_string();
        self.post_json::<Value>(&end_point, data).await?;
        Ok(())
    }

    /// Fetches an invoice for a BOLT12 offer through Boltz, and checks that it
    /// comes from the owner of the offer before returning it: it repeats the
    /// offer, is signed by the offer's key, asks for exactly `req.amount`, is
    /// for `network` and has not expired. An invoice that fails is never
    /// returned, so the result can be passed to
    /// [`SubmarineSwap::create`](crate::swaps::SubmarineSwap::create).
    ///
    /// `magic_routing_hint` is only set when the key of the invoice signed its
    /// address and it asks for no more L-BTC than the invoice. A hint signed by
    /// any other key is dropped, because nothing ties that key to the offer.
    ///
    /// An invoice obtained another way is checked with
    /// [`validate_bolt12_invoice`](crate::swaps::validate_bolt12_invoice).
    pub async fn get_bolt12_invoice(
        &self,
        req: GetBolt12FetchRequest,
        network: Network,
    ) -> Result<GetBolt12FetchResponse, Error> {
        let data = serde_json::to_value(&req)?;
        let end_point = "lightning/BTC/bolt12/fetch".to_string();
        let response: GetBolt12FetchResponse = self.post_json(&end_point, data).await?;
        validations::validate_bolt12_invoice(
            &response.invoice,
            &req.offer,
            req.amount,
            network,
            unix_time(),
        )?;
        Ok(GetBolt12FetchResponse {
            magic_routing_hint: validations::authenticated_bolt12_hint(
                &response.invoice,
                response.magic_routing_hint,
                network,
            )?,
            invoice: response.invoice,
        })
    }

    /// Gets parameters for a BOLT12 offer
    pub async fn get_bolt12_params(&self) -> Result<GetBolt12ParamsResponse, Error> {
        let end_point = "lightning/BTC/bolt12/L-BTC".to_string();
        self.get_json(&end_point).await
    }

    /// Fetch information about the Lightning nodes the backend is connected to
    pub async fn get_nodes(&self) -> Result<GetNodesResponse, Error> {
        let end_point = "nodes".to_string();
        self.get_json(&end_point).await
    }

    /// Gets a quote for a Zero-Amount or over- or underpaid Chain Swap.
    ///
    /// If the user locked up a valid amount, it will return the server lockup amount. In all other
    /// cases, it will return an error.
    pub async fn get_quote(&self, swap_id: &str) -> Result<GetQuoteResponse, Error> {
        let end_point = format!("swap/chain/{swap_id}/quote");
        self.get_json(&end_point).await
    }

    /// Accepts a specific quote for a Zero-Amount or over- or underpaid Chain Swap.
    /// Posts the acceptance of whatever amount it is given.
    ///
    /// Deprecated: this will become private. Use
    /// [`ChainSwap::accept_quote`](crate::swaps::swap::ChainSwap::accept_quote),
    /// which checks the quote against the user's lockup first.
    #[doc(hidden)]
    #[deprecated(
        note = "posts any amount unchecked, will become private; use ChainSwap::accept_quote"
    )]
    pub async fn accept_quote(&self, swap_id: &str, amount_sat: u64) -> Result<(), Error> {
        let data = json!(
            {
                "amount": amount_sat
            }
        );

        let end_point = format!("swap/chain/{swap_id}/quote");
        self.post_json::<Value>(&end_point, data).await?;
        Ok(())
    }

    /// Gets the latest status of the Swap
    pub async fn get_swap(&self, swap_id: &str) -> Result<GetSwapResponse, Error> {
        let end_point = format!("swap/{swap_id}");
        self.get_json(&end_point).await
    }

    /// Restore swaps from an xpub.
    ///
    /// `derivation_path` is the path boltz appends `/{index}` to when deriving
    /// child keys from `xpub`. Pass `"m"` when `xpub` is already the
    /// swap-account key (`m/44/0/0/0`), so boltz derives `xpub/{index}` to match
    /// our per-swap keys. Omitting the path makes boltz apply its own default
    /// and find nothing.
    pub async fn post_swap_restore(
        &self,
        xpub: &String,
        derivation_path: Option<String>,
        gap_limit: Option<u32>,
    ) -> Result<Vec<SwapRestoreResponse>, Error> {
        let mut data = json!({ "xpub": xpub });
        if let Some(path) = derivation_path {
            data["derivationPath"] = json!(path);
        }
        if let Some(gap) = gap_limit {
            data["gapLimit"] = json!(gap);
        }

        self.post_json("swap/restore", data).await
    }

    /// Highest swap-key derivation index boltz has seen for `xpub` (-1 if none).
    /// See [`Self::post_swap_restore`] for the `derivation_path` semantics.
    pub async fn post_swap_restore_index(
        &self,
        xpub: &String,
        derivation_path: Option<String>,
        gap_limit: Option<u32>,
    ) -> Result<SwapRestoreIndexResponse, Error> {
        let mut data = json!({ "xpub": xpub });
        if let Some(path) = derivation_path {
            data["derivationPath"] = json!(path);
        }
        if let Some(gap) = gap_limit {
            data["gapLimit"] = json!(gap);
        }

        self.post_json("swap/restore/index", data).await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainClaimTxResponse {
    pub pub_nonce: String,
    pub public_key: PublicKey,
    pub transaction_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmarineClaimTxResponse {
    pub preimage: String,
    pub pub_nonce: String,
    pub public_key: PublicKey,
    pub transaction_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MrhResponse {
    pub bip21: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Webhook<T> {
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_swap_id: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<Vec<T>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubmarineRequest {
    pub from: String,
    pub to: String,
    pub invoice: String,
    pub refund_public_key: PublicKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referral_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<Webhook<SubSwapStates>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubmarineResponse {
    pub accept_zero_conf: bool,
    pub address: String,
    pub bip21: String,
    pub claim_public_key: PublicKey,
    pub expected_amount: u64,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referral_id: Option<String>,
    pub swap_tree: SwapTree,
    pub timeout_block_height: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blinding_key: Option<String>,
}
impl CreateSubmarineResponse {
    /// Ensure submarine swap redeem script uses the preimage hash used in the invoice,
    /// and that the amount to lock is at most the invoice amount plus `fees`,
    /// the fees of the pair the user approved.
    pub fn validate(
        &self,
        invoice: &str,
        our_pubkey: &PublicKey,
        chain: Chain,
        fees: &SubmarineFees,
    ) -> Result<(), Error> {
        validations::validate_submarine_response(self, invoice, our_pubkey, chain, fees)
    }

    /// Ensure the user's lockup can be refunded neither already nor too late,
    /// given the current tip of the lockup chain.
    pub fn validate_timeout(&self, chain: Chain, tip: u32) -> Result<(), Error> {
        let timeout = validations::submarine_timeout_height(self.timeout_block_height)?;
        validations::validate_refund_timeout(chain, timeout, tip)
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapTree {
    pub claim_leaf: Leaf,
    pub refund_leaf: Leaf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Leaf {
    pub output: String,
    pub version: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimDetails {
    pub tree: SwapTree,
    pub amount: Option<u64>,
    pub key_index: u32,
    pub transaction: Option<TransactionOut>,
    pub lockup_address: String,
    pub server_public_key: String,
    pub timeout_block_height: u32,
    pub blinding_key: Option<String>,
    pub preimage_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RefundDetails {
    pub tree: SwapTree,
    pub amount: Option<u64>,
    pub key_index: u32,
    pub transaction: Option<TransactionOut>,
    pub lockup_address: String,
    pub server_public_key: String,
    pub timeout_block_height: u32,
    pub blinding_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum SwapRestoreType {
    Reverse,
    Submarine,
    Chain,
    /// A swap type this version does not know. The entry is still listed, so
    /// one new type does not fail the whole restore; no handle is built from it.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapRestoreResponse {
    pub id: String,
    #[serde(rename = "type")]
    pub swap_type: SwapRestoreType,
    pub status: String,
    pub created_at: u64,
    pub from: String,
    pub to: String,
    /// Lightning invoice; boltz only returns it for submarine/reverse swaps.
    pub invoice: Option<String>,
    pub claim_details: Option<ClaimDetails>,
    pub refund_details: Option<RefundDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SwapRestoreIndexResponse {
    pub index: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[non_exhaustive]
pub enum SubscriptionChannel {
    #[serde(rename = "swap.update")]
    SwapUpdate,
    #[serde(rename = "invoice.request")]
    InvoiceRequest,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct InvoiceRequestParams {
    pub offer: String,
    pub signature: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "channel")]
#[non_exhaustive]
pub enum SubscribeRequest {
    #[serde(rename = "swap.update")]
    SwapUpdate { args: Vec<String> },
    #[serde(rename = "invoice.request")]
    InvoiceRequest { args: Vec<InvoiceRequestParams> },
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct UnsubscribeRequest {
    pub channel: SubscriptionChannel,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct InvoiceCreated {
    pub id: String,
    pub invoice: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct InvoiceError {
    pub id: String,
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op")]
#[non_exhaustive]
pub enum WsRequest {
    #[serde(rename = "subscribe")]
    Subscribe(SubscribeRequest),
    #[serde(rename = "unsubscribe")]
    Unsubscribe(UnsubscribeRequest),
    #[serde(rename = "invoice")]
    Invoice(InvoiceCreated),
    #[serde(rename = "invoice.error")]
    InvoiceError(InvoiceError),
    #[serde(rename = "ping")]
    Ping,
}

impl WsRequest {
    pub fn subscribe_swap_request(swap_id: &str) -> Self {
        Self::subscribe_swaps_request(vec![swap_id.to_string()])
    }

    pub fn subscribe_swaps_request(swap_ids: Vec<String>) -> Self {
        Self::Subscribe(SubscribeRequest::SwapUpdate { args: swap_ids })
    }

    pub fn subscribe_invoice_request(params: InvoiceRequestParams) -> Self {
        Self::subscribe_invoice_requests(vec![params])
    }

    pub fn subscribe_invoice_requests(params: Vec<InvoiceRequestParams>) -> Self {
        Self::Subscribe(SubscribeRequest::InvoiceRequest { args: params })
    }
}

#[derive(Deserialize, Serialize, Debug, PartialEq)]
pub struct SubscribeResponse {
    pub channel: SubscriptionChannel,
    pub args: Vec<String>,

    pub timestamp: String,
}

#[derive(Deserialize, Serialize, Debug, PartialEq)]
pub struct UnsubscribeResponse {
    pub channel: SubscriptionChannel,
    pub args: Vec<String>,

    pub timestamp: String,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct TransactionInfo {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta: Option<u64>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct FailureReasonIncorrectAmounts {
    pub expected: u64,
    pub actual: u64,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct ChannelInfo {
    #[serde(rename = "fundingTransactionId")]
    pub funding_transaction_id: String,
    #[serde(rename = "fundingTransactionVout")]
    pub funding_transaction_vout: u64,
}

#[derive(Deserialize, Serialize, Default, Debug, Clone, PartialEq)]
pub struct SwapStatus {
    pub id: String,
    pub status: String,

    #[serde(rename = "zeroConfRejected", skip_serializing_if = "Option::is_none")]
    pub zero_conf_rejected: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<TransactionInfo>,

    #[serde(rename = "failureReason", skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    #[serde(rename = "failureDetails", skip_serializing_if = "Option::is_none")]
    pub failure_details: Option<FailureReasonIncorrectAmounts>,

    #[serde(rename = "channel", skip_serializing_if = "Option::is_none")]
    pub channel_info: Option<ChannelInfo>,
}

#[derive(Deserialize, Serialize, Debug, Clone, PartialEq)]
pub struct InvoiceRequest {
    pub id: String,

    pub offer: String,
    #[serde(rename = "invoiceRequest")]
    pub invoice_request: String,
}

#[derive(Serialize, Deserialize, PartialEq, Debug, Clone)]
pub struct ErrorResponse {
    pub error: String,
}

#[derive(Deserialize, Serialize, Debug, PartialEq)]
pub struct UpdateResponse<T> {
    pub channel: SubscriptionChannel,
    pub args: Vec<T>,

    pub timestamp: String,
}

#[derive(Deserialize, Serialize, Debug, PartialEq)]
#[serde(tag = "event")]
#[non_exhaustive]
pub enum WsResponse {
    #[serde(rename = "subscribe")]
    Subscribe(SubscribeResponse),
    #[serde(rename = "unsubscribe")]
    Unsubscribe(UnsubscribeResponse),
    #[serde(rename = "update")]
    Update(UpdateResponse<SwapStatus>),
    #[serde(rename = "request")]
    InvoiceRequest(UpdateResponse<InvoiceRequest>),
    #[serde(rename = "error")]
    Error(ErrorResponse),
    #[serde(rename = "pong")]
    Pong,
    /// An event this version does not know. Its payload is not kept.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateReverseRequest {
    pub from: String,
    pub to: String,
    pub claim_public_key: PublicKey,
    /// The BOLT12 invoice
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoice: Option<String>,
    /// The invoice amount if the invoice is not provided
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invoice_amount: Option<u64>,
    /// The preimage hash if the invoice is not provided
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preimage_hash: Option<sha256::Hash>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referral_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<Webhook<RevSwapStates>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
impl CreateReverseResponse {
    /// Validate reverse swap response
    /// Ensure reverse swap invoice uses the provided preimage
    /// Ensure reverse swap redeem script matches locally constructured SwapScript
    /// Ensure the invoice amount is the one in `request` and Boltz's lockup is
    /// at least that amount minus `fees`, the fees of the pair the user approved
    pub fn validate(
        &self,
        preimage: &Preimage,
        our_pubkey: &PublicKey,
        chain: Chain,
        request: &CreateReverseRequest,
        fees: &ReverseFees,
    ) -> Result<(), Error> {
        validations::validate_reverse_response(self, preimage, our_pubkey, chain, request, fees)
    }

    /// Ensure Boltz's lockup leaves time to claim before Boltz can refund it,
    /// given the current tip of the lockup chain.
    pub fn validate_timeout(&self, chain: Chain, tip: u32) -> Result<(), Error> {
        validations::validate_claim_timeout(chain, self.timeout_block_height, tip)
    }

    /// Ensure the invoice carries the magic routing hint with our claim key,
    /// so a payer paying the hint's address directly pays an address only we
    /// signed. Required whenever the swap was requested with an address
    /// signature.
    pub fn validate_magic_routing_hint(&self, our_pubkey: &PublicKey) -> Result<(), Error> {
        let invoice = self.invoice.as_deref().ok_or(Error::Protocol(
            "No invoice to check the magic routing hint in".to_string(),
        ))?;
        validate_magic_routing_hint(invoice, our_pubkey)
    }

    /// Check the invoice carries no magic routing hint. Required whenever
    /// the swap was requested without an address signature: a hint Boltz
    /// adds on its own would send a payer to an address Boltz signed.
    pub fn validate_no_magic_routing_hint(&self) -> Result<(), Error> {
        match self.invoice.as_deref() {
            Some(invoice) => validations::validate_no_magic_routing_hint(invoice),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Side {
    Lockup,
    Claim,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateChainRequest {
    pub from: String,
    pub to: String,
    pub preimage_hash: sha256::Hash,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claim_public_key: Option<PublicKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refund_public_key: Option<PublicKey>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_lock_amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_lock_amount: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pair_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referral_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook: Option<Webhook<ChainSwapStates>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateChainResponse {
    pub id: String,
    pub claim_details: ChainSwapDetails,
    pub lockup_details: ChainSwapDetails,
}
impl CreateChainResponse {
    /// Validate both sides of a chain swap against the preimage hash and
    /// amounts of `request`: a requested amount must be returned unchanged,
    /// Boltz's lockup must be at least the user's lockup minus `fees`, the
    /// fees of the pair the user approved, and amounts are zero only when
    /// none was requested.
    pub fn validate(
        &self,
        claim_pubkey: &PublicKey,
        refund_pubkey: &PublicKey,
        from_chain: Chain,
        to_chain: Chain,
        request: &CreateChainRequest,
        fees: &ChainFees,
    ) -> Result<(), Error> {
        validations::validate_chain_response(
            self,
            claim_pubkey,
            refund_pubkey,
            from_chain,
            to_chain,
            request,
            fees,
        )
    }

    /// Ensure the user's lockup is refundable neither already nor too late,
    /// and Boltz's lockup leaves time to claim, given each chain's tip.
    pub fn validate_timeouts(
        &self,
        from_chain: Chain,
        from_tip: u32,
        to_chain: Chain,
        to_tip: u32,
    ) -> Result<(), Error> {
        validations::validate_refund_timeout(
            from_chain,
            self.lockup_details.timeout_block_height,
            from_tip,
        )?;
        validations::validate_claim_timeout(
            to_chain,
            self.claim_details.timeout_block_height,
            to_tip,
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainSwapTx {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainSwapTxTimeout {
    pub block_height: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainSwapTxLock {
    pub transaction: ChainSwapTx,
    pub timeout: ChainSwapTxTimeout,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChainSwapTxResp {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_lock: Option<ChainSwapTxLock>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_lock: Option<ChainSwapTxLock>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReverseSwapTxResp {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    pub timeout_block_height: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmarineSwapTxResp {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_block_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_eta: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubmarineSwapPreimageResp {
    pub preimage: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialSig {
    pub pub_nonce: String,
    pub partial_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToSign {
    pub pub_nonce: String,
    pub transaction: String,
    pub index: u32,
}

#[derive(Debug, Clone)]
pub struct Cooperative<'a> {
    pub boltz_api: &'a BoltzApiClientV2,
    pub swap_id: String,
    /// The signature (partial_sig + pub_nonce) is needed to post the claim tx details of the Chain swap
    /// It may be omitted for a chain swap if we've already sent the signature to Boltz
    pub signature: Option<(musig::PartialSignature, musig::PublicNonce)>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SwapTxKind {
    Claim,
    Refund,
}

/// States for a submarine swap.
///
/// See <https://docs.boltz.exchange/v/api/lifecycle#normal-submarine-swaps>
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SubSwapStates {
    /// Initial state of the swap; optionally the initial state can also be `invoice.set` in case
    /// the invoice was already specified in the request that created the swap.
    #[serde(rename = "swap.created")]
    Created,
    /// The lockup transaction was found in the mempool, meaning the user sent funds to the
    /// lockup address.
    #[serde(rename = "transaction.mempool")]
    TransactionMempool,
    /// The lockup transaction was included in a block.
    #[serde(rename = "transaction.confirmed")]
    TransactionConfirmed,
    /// The swap has an invoice that should be paid.
    /// Can be the initial state when the invoice was specified in the request that created the swap
    #[serde(rename = "invoice.set")]
    InvoiceSet,
    /// Boltz started paying the invoice.
    #[serde(rename = "invoice.pending")]
    InvoicePending,
    /// Boltz successfully paid the invoice.
    #[serde(rename = "invoice.paid")]
    InvoicePaid,
    /// Boltz failed to pay the invoice. In this case the user needs to broadcast a refund
    /// transaction to reclaim the locked up onchain coins.
    #[serde(rename = "invoice.failedToPay")]
    InvoiceFailedToPay,
    /// Indicates that Boltz is ready for the creation of a cooperative signature for a key path
    /// spend. Taproot Swaps are not claimed immediately by Boltz after the invoice has been paid,
    /// but instead Boltz waits for the API client to post a signature for a key path spend. If the
    /// API client does not cooperate in a key path spend, Boltz will eventually claim via the script path.
    #[serde(rename = "transaction.claim.pending")]
    TransactionClaimPending,
    /// Indicates that after the invoice was successfully paid, the onchain were successfully
    /// claimed by Boltz. This is the final status of a successful Normal Submarine Swap.
    #[serde(rename = "transaction.claimed")]
    TransactionClaimed,
    /// Indicates the lockup failed, which is usually because the user sent too little.
    #[serde(rename = "transaction.lockupFailed")]
    TransactionLockupFailed,
    /// Indicates the user didn't send onchain (lockup) and the swap expired (approximately 24h).
    /// This means that it was cancelled and chain L-BTC shouldn't be sent anymore.
    #[serde(rename = "swap.expired")]
    SwapExpired,
}

impl Display for SubSwapStates {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            SubSwapStates::Created => "swap.created".to_string(),
            SubSwapStates::TransactionMempool => "transaction.mempool".to_string(),
            SubSwapStates::TransactionConfirmed => "transaction.confirmed".to_string(),
            SubSwapStates::InvoiceSet => "invoice.set".to_string(),
            SubSwapStates::InvoicePending => "invoice.pending".to_string(),
            SubSwapStates::InvoicePaid => "invoice.paid".to_string(),
            SubSwapStates::InvoiceFailedToPay => "invoice.failedToPay".to_string(),
            SubSwapStates::TransactionClaimPending => "transaction.claim.pending".to_string(),
            SubSwapStates::TransactionClaimed => "transaction.claimed".to_string(),
            SubSwapStates::TransactionLockupFailed => "transaction.lockupFailed".to_string(),
            SubSwapStates::SwapExpired => "swap.expired".to_string(),
        };
        write!(f, "{str}")
    }
}

impl FromStr for SubSwapStates {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "swap.created" => Ok(SubSwapStates::Created),
            "transaction.mempool" => Ok(SubSwapStates::TransactionMempool),
            "transaction.confirmed" => Ok(SubSwapStates::TransactionConfirmed),
            "invoice.set" => Ok(SubSwapStates::InvoiceSet),
            "invoice.pending" => Ok(SubSwapStates::InvoicePending),
            "invoice.paid" => Ok(SubSwapStates::InvoicePaid),
            "invoice.failedToPay" => Ok(SubSwapStates::InvoiceFailedToPay),
            "transaction.claim.pending" => Ok(SubSwapStates::TransactionClaimPending),
            "transaction.claimed" => Ok(SubSwapStates::TransactionClaimed),
            "transaction.lockupFailed" => Ok(SubSwapStates::TransactionLockupFailed),
            "swap.expired" => Ok(SubSwapStates::SwapExpired),
            _ => Err(()),
        }
    }
}

/// States for a reverse swap.
///
/// See <https://docs.boltz.exchange/v/api/lifecycle#reverse-submarine-swaps>
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RevSwapStates {
    /// Initial state of a newly created Reverse Submarine Swap.
    #[serde(rename = "swap.created")]
    Created,
    /// Optional and currently not enabled on Boltz. If Boltz requires prepaying miner fees via a
    /// separate Lightning invoice, this state is set when the miner fee invoice was successfully paid.
    #[serde(rename = "minerfee.paid")]
    MinerFeePaid,
    /// Boltz's lockup transaction is found in the mempool which will only happen after the user
    /// paid the Lightning hold invoice.
    #[serde(rename = "transaction.mempool")]
    TransactionMempool,
    /// The lockup transaction was included in a block. This state is skipped, if the client
    /// optionally accepts the transaction without confirmation. Boltz broadcasts chain transactions
    /// non-RBF only.
    #[serde(rename = "transaction.confirmed")]
    TransactionConfirmed,
    /// The transaction claiming onchain was broadcast by the user's client and Boltz used the
    /// preimage of this transaction to settle the Lightning invoice. This is the final status of a
    /// successful Reverse Submarine Swap.
    #[serde(rename = "invoice.settled")]
    InvoiceSettled,
    /// Set when the invoice of Boltz expired and pending HTLCs are cancelled. Boltz invoices
    /// currently expire after 50% of the swap timeout window.
    #[serde(rename = "invoice.expired")]
    InvoiceExpired,
    /// Set in the unlikely event that Boltz is unable to send the agreed amount of onchain coins
    /// after the user set up the payment to the provided Lightning invoice. If this happens, the
    /// pending Lightning HTLC will also be cancelled. The Lightning bitcoin automatically bounce
    /// back to the user, no further action or refund is required and the user didn't pay any fees.
    #[serde(rename = "transaction.failed")]
    TransactionFailed,
    /// This is the final status of a swap, if the swap expires without the lightning invoice being paid.
    #[serde(rename = "swap.expired")]
    SwapExpired,
    /// This is the final status of a swap, if the user successfully set up the Lightning payment
    /// and Boltz successfully locked up coins onchain, but the Boltz API Client did not claim
    /// the locked oncahin coins before swap expiry. In this case, Boltz will also automatically refund
    /// its own locked onchain coins and the Lightning payment is cancelled.
    #[serde(rename = "transaction.refunded")]
    TransactionRefunded,
    /// The payer paid the receiver's address directly, on chain, instead of
    /// the Lightning invoice: the swap is over without a lockup or a claim.
    #[serde(rename = "transaction.direct")]
    TransactionDirect,
}

impl Display for RevSwapStates {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            RevSwapStates::Created => "swap.created".to_string(),
            RevSwapStates::MinerFeePaid => "minerfee.paid".to_string(),
            RevSwapStates::TransactionMempool => "transaction.mempool".to_string(),
            RevSwapStates::TransactionConfirmed => "transaction.confirmed".to_string(),
            RevSwapStates::InvoiceSettled => "invoice.settled".to_string(),
            RevSwapStates::InvoiceExpired => "invoice.expired".to_string(),
            RevSwapStates::TransactionFailed => "transaction.failed".to_string(),
            RevSwapStates::SwapExpired => "swap.expired".to_string(),
            RevSwapStates::TransactionRefunded => "transaction.refunded".to_string(),
            RevSwapStates::TransactionDirect => "transaction.direct".to_string(),
        };
        write!(f, "{str}")
    }
}

impl FromStr for RevSwapStates {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "swap.created" => Ok(RevSwapStates::Created),
            "minerfee.paid" => Ok(RevSwapStates::MinerFeePaid),
            "transaction.mempool" => Ok(RevSwapStates::TransactionMempool),
            "transaction.confirmed" => Ok(RevSwapStates::TransactionConfirmed),
            "invoice.settled" => Ok(RevSwapStates::InvoiceSettled),
            "invoice.expired" => Ok(RevSwapStates::InvoiceExpired),
            "transaction.failed" => Ok(RevSwapStates::TransactionFailed),
            "swap.expired" => Ok(RevSwapStates::SwapExpired),
            "transaction.refunded" => Ok(RevSwapStates::TransactionRefunded),
            "transaction.direct" => Ok(RevSwapStates::TransactionDirect),
            _ => Err(()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ChainSwapStates {
    /// The initial state of the chain swap.
    #[serde(rename = "swap.created")]
    Created,
    /// The server has rejected a 0-conf transaction for this swap.
    #[serde(rename = "transaction.zeroconf.rejected")]
    TransactionZeroConfRejected,
    /// The lockup transaction of the client was found in the mempool.
    #[serde(rename = "transaction.mempool")]
    TransactionMempool,
    /// The lockup transaction of the client was confirmed in a block. When the server accepts 0-conf,
    /// for the lockup transaction, this state is skipped.
    #[serde(rename = "transaction.confirmed")]
    TransactionConfirmed,
    /// The lockup transaction of the server has been broadcast.
    #[serde(rename = "transaction.server.mempool")]
    TransactionServerMempool,
    /// The lockup transaction of the server has been included in a block.
    #[serde(rename = "transaction.server.confirmed")]
    TransactionServerConfirmed,
    /// Indicates that Boltz is ready for the creation of a cooperative signature for a key path
    /// spend. This state is entered once Boltz knows the preimage.
    #[serde(rename = "transaction.claim.pending")]
    TransactionClaimPending,
    /// The server claimed the coins that the client locked.
    #[serde(rename = "transaction.claimed")]
    TransactionClaimed,
    /// Indicates the lockup failed, which is usually because the user sent too little.
    #[serde(rename = "transaction.lockupFailed")]
    TransactionLockupFailed,
    /// This is the final status of a swap, if the swap expires without a chain bitcoin transaction.
    #[serde(rename = "swap.expired")]
    SwapExpired,
    /// Set in the unlikely event that Boltz is unable to lock the agreed amount of chain bitcoin.
    /// The user needs to submit a refund transaction to reclaim the chain bitcoin if bitcoin were
    /// already sent.
    #[serde(rename = "transaction.failed")]
    TransactionFailed,
    /// If the user and Boltz both successfully locked up bitcoin on the chain, but the user did not
    /// claim the locked chain bitcoin until swap expiry, Boltz will automatically refund its own locked
    /// chain bitcoin.
    #[serde(rename = "transaction.refunded")]
    TransactionRefunded,
}

impl Display for ChainSwapStates {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            ChainSwapStates::Created => "swap.created".to_string(),
            ChainSwapStates::TransactionZeroConfRejected => {
                "transaction.zeroconf.rejected".to_string()
            }
            ChainSwapStates::TransactionMempool => "transaction.mempool".to_string(),
            ChainSwapStates::TransactionConfirmed => "transaction.confirmed".to_string(),
            ChainSwapStates::TransactionServerMempool => "transaction.server.mempool".to_string(),
            ChainSwapStates::TransactionServerConfirmed => {
                "transaction.server.confirmed".to_string()
            }
            ChainSwapStates::TransactionClaimPending => "transaction.claim.pending".to_string(),
            ChainSwapStates::TransactionClaimed => "transaction.claimed".to_string(),
            ChainSwapStates::TransactionLockupFailed => "transaction.lockupFailed".to_string(),
            ChainSwapStates::SwapExpired => "swap.expired".to_string(),
            ChainSwapStates::TransactionFailed => "transaction.failed".to_string(),
            ChainSwapStates::TransactionRefunded => "transaction.refunded".to_string(),
        };
        write!(f, "{str}")
    }
}

impl FromStr for ChainSwapStates {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "swap.created" => Ok(ChainSwapStates::Created),
            "transaction.zeroconf.rejected" => Ok(ChainSwapStates::TransactionZeroConfRejected),
            "transaction.mempool" => Ok(ChainSwapStates::TransactionMempool),
            "transaction.confirmed" => Ok(ChainSwapStates::TransactionConfirmed),
            "transaction.server.mempool" => Ok(ChainSwapStates::TransactionServerMempool),
            "transaction.server.confirmed" => Ok(ChainSwapStates::TransactionServerConfirmed),
            "transaction.claim.pending" => Ok(ChainSwapStates::TransactionClaimPending),
            "transaction.claimed" => Ok(ChainSwapStates::TransactionClaimed),
            "transaction.lockupFailed" => Ok(ChainSwapStates::TransactionLockupFailed),
            "swap.expired" => Ok(ChainSwapStates::SwapExpired),
            "transaction.failed" => Ok(ChainSwapStates::TransactionFailed),
            "transaction.refunded" => Ok(ChainSwapStates::TransactionRefunded),
            _ => Err(()),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum SwapType {
    Submarine,
    ReverseSubmarine,
    Chain,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct GetFeeEstimationResponse {
    #[serde(rename = "BTC")]
    pub btc: f64,
    #[serde(rename = "L-BTC")]
    pub lbtc: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBolt12OfferRequest {
    pub offer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateBolt12OfferRequest {
    pub offer: String,
    /// The updated webhook URL.
    /// Setting to None will remove the webhook URL from the registered Offer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The schnorr signature of the SHA256 hash of the webhook URL or "UPDATE" when None
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MagicRoutingHint {
    pub bip21: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBolt12FetchRequest {
    /// The offer to fetch an invoice for
    pub offer: String,
    /// The amount to pay, in satoshi
    pub amount: u64,
    /// The optional payer note
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBolt12FetchResponse {
    /// BOLT12 invoice
    pub invoice: String,
    /// The invoice magic routing hint
    #[serde(skip_serializing_if = "Option::is_none")]
    pub magic_routing_hint: Option<MagicRoutingHint>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetBolt12ParamsResponse {
    /// Minimum CLTV value
    pub min_cltv: u64,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Node {
    /// The public key
    pub public_key: secp256k1::PublicKey,
    /// The public URIs
    pub uris: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GetNodesResponse {
    #[serde(rename = "BTC")]
    pub btc: HashMap<String, Node>,
}

impl GetNodesResponse {
    /// Get the BTC LND node data from the response.
    /// Returns None if not found.
    pub fn get_btc_lnd_node(&self) -> Option<Node> {
        self.btc.get("LND").cloned()
    }

    /// Get the BTC CLN node data from the response.
    /// Returns None if not found.
    pub fn get_btc_cln_node(&self) -> Option<Node> {
        self.btc.get("CLN").cloned()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetQuoteResponse {
    /// Server lockup amount, in sat
    pub amount: u64,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct TransactionResponse {
    pub id: String,
    /// Empty when Boltz gives only the id, as it does for a transaction on
    /// another kind of chain or one it cannot look up.
    #[serde(default)]
    pub hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TransactionOut {
    pub id: String,
    pub vout: u32,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub struct GetSwapResponse {
    pub status: String,
    pub zero_conf_rejected: Option<bool>,
    pub transaction: Option<TransactionResponse>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_websocket_event_and_direct_payment_status_are_read() {
        let unknown: WsResponse =
            serde_json::from_str(r#"{"event":"something.new","channel":"x","args":[1]}"#).unwrap();
        assert_eq!(unknown, WsResponse::Unknown);
        assert_eq!(
            serde_json::from_str::<WsResponse>(r#"{"event":"pong"}"#).unwrap(),
            WsResponse::Pong
        );

        let direct = RevSwapStates::from_str("transaction.direct").unwrap();
        assert!(matches!(direct, RevSwapStates::TransactionDirect));
        assert_eq!(direct.to_string(), "transaction.direct");
        assert_eq!(
            serde_json::to_string(&direct).unwrap(),
            r#""transaction.direct""#
        );
    }

    #[test]
    fn restore_entry_of_unknown_type_is_listed() {
        let entries: Vec<SwapRestoreResponse> = serde_json::from_str(
            r#"[
                {"id":"a","type":"something-new","status":"swap.created","createdAt":1,"from":"BTC","to":"L-BTC"},
                {"id":"b","type":"reverse","status":"swap.created","createdAt":2,"from":"BTC","to":"BTC"}
            ]"#,
        )
        .unwrap();
        assert!(matches!(entries[0].swap_type, SwapRestoreType::Unknown));
        assert!(matches!(entries[1].swap_type, SwapRestoreType::Reverse));
    }

    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_fee_estimation() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let result = client.get_fee_estimation().await;
        assert!(result.is_ok(), "Failed to get fee estimation");
    }

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_height() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let result = client.get_height().await;
        assert!(result.is_ok(), "Failed to get height");
    }

    // Hits the live mainnet swap/restore endpoint with the swap-master xpub
    // derived from a known wallet mnemonic, and prints what boltz returns.
    // Run: cargo test test_swap_restore_endpoint_print -- --nocapture
    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_swap_restore_endpoint_print() {
        let wallet_mnemonic =
            "slogan prevent affair connect autumn crop together earn track ribbon horn copy";
        let swap_master_key =
            crate::util::secrets::SwapMasterKey::new(wallet_mnemonic, None, Network::Mainnet)
                .unwrap();
        let xpub = swap_master_key.get_master_xpub().to_string();
        println!("SWAP_RESTORE_TEST xpub: {xpub}");

        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let responses = client
            .post_swap_restore(&xpub, Some("m".to_string()), Some(100))
            .await
            .unwrap();
        println!("SWAP_RESTORE_TEST returned {} swaps", responses.len());
        for r in &responses {
            println!(
                "SWAP_RESTORE_TEST   {} type={:?} status={} {}->{}",
                r.id, r.swap_type, r.status, r.from, r.to
            );
        }
    }

    // Creates a fresh BTC->L-BTC chain swap at swap-key indexes 0 (refund) and
    // 1 (claim) using the seed's xpub-derived keys, then immediately calls
    // swap/restore (and swap/restore/index) with the same xpub to see whether
    // boltz matches the just-registered leaf pubkeys.
    // Run: cargo test test_create_chain_then_restore -- --nocapture
    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_create_chain_then_restore() {
        use crate::util::secrets::{Preimage, SwapMasterKey};
        let wallet_mnemonic =
            "slogan prevent affair connect autumn crop together earn track ribbon horn copy";
        let smk = SwapMasterKey::new(wallet_mnemonic, None, Network::Mainnet).unwrap();
        let xpub = smk.get_master_xpub().to_string();
        let refund_kps = smk.derive_swapkey(0).unwrap();
        let claim_kps = smk.derive_swapkey(1).unwrap();
        let refund_public_key = PublicKey {
            inner: refund_kps.public_key(),
            compressed: true,
        };
        let claim_public_key = PublicKey {
            inner: claim_kps.public_key(),
            compressed: true,
        };
        let preimage = Preimage::from_swap_key(&claim_kps);
        println!("CREATE_RESTORE xpub         : {xpub}");
        println!("CREATE_RESTORE refund pubkey: {refund_public_key} (index 0)");
        println!("CREATE_RESTORE claim pubkey : {claim_public_key} (index 1)");

        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let req = CreateChainRequest {
            from: "BTC".to_string(),
            to: "L-BTC".to_string(),
            preimage_hash: preimage.sha256,
            claim_public_key: Some(claim_public_key),
            refund_public_key: Some(refund_public_key),
            user_lock_amount: Some(100_000),
            server_lock_amount: None,
            pair_hash: None,
            referral_id: None,
            webhook: None,
        };
        let created = client.post_chain_req(req).await;
        match &created {
            Ok(resp) => println!("CREATE_RESTORE created chain swap: {}", resp.id),
            Err(e) => println!("CREATE_RESTORE create FAILED: {e:?}"),
        }
        let created_id = created.ok().map(|r| r.id);

        match client
            .post_swap_restore_index(&xpub, Some("m".to_string()), Some(100))
            .await
        {
            Ok(idx) => println!("CREATE_RESTORE restore/index for xpub = {}", idx.index),
            Err(e) => println!("CREATE_RESTORE restore/index FAILED: {e:?}"),
        }

        let responses = client
            .post_swap_restore(&xpub, Some("m".to_string()), Some(100))
            .await
            .unwrap();
        println!("CREATE_RESTORE restore returned {} swaps", responses.len());
        for r in &responses {
            let ck = r
                .claim_details
                .as_ref()
                .map(|d| d.key_index as i64)
                .unwrap_or(-1);
            let rk = r
                .refund_details
                .as_ref()
                .map(|d| d.key_index as i64)
                .unwrap_or(-1);
            println!(
                "CREATE_RESTORE   {} type={:?} status={} {}->{} claimIdx={} refundIdx={}",
                r.id, r.swap_type, r.status, r.from, r.to, ck, rk
            );
        }
        if let Some(id) = created_id {
            let found = responses.iter().any(|r| r.id == id);
            println!("CREATE_RESTORE just-created swap {id} found in restore: {found}");
        }
    }

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_submarine_pairs() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let result = client.get_submarine_pairs().await;
        assert!(result.is_ok(), "Failed to get submarine pairs");
    }

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_reverse_pairs() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let result = client.get_reverse_pairs().await;
        assert!(result.is_ok(), "Failed to get reverse pairs");
    }

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_chain_pairs() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let result = client.get_chain_pairs().await;
        assert!(result.is_ok(), "Failed to get chain pairs");
    }

    #[macros::async_test_all]
    #[ignore]
    async fn test_get_submarine_claim_tx_details() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let id = "G6c6GJJY8eXz".to_string();
        let result = client.get_submarine_claim_tx_details(&id).await;
        assert!(
            result.is_ok(),
            "Failed to get submarine claim transaction details"
        );
    }

    #[macros::async_test_all]
    #[ignore]
    async fn test_get_chain_claim_tx_details() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let id = "3BIJf8UqGaSC".to_string();
        let result = client.get_chain_claim_tx_details(&id).await;
        assert!(
            result.is_ok(),
            "Failed to get chain claim transaction details"
        );
    }

    #[macros::async_test_all]
    #[ignore]
    async fn test_get_reverse_tx() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let id = "G6c6GJJY8eXz";
        let result = client.get_reverse_tx(id).await;
        assert!(result.is_ok(), "Failed to get reverse transaction");
    }

    #[macros::async_test_all]
    #[ignore]
    async fn test_get_submarine_tx() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let id = "G6c6GJJY8eXz";
        let result = client.get_submarine_tx(id).await;
        assert!(result.is_ok(), "Failed to get submarine transaction");
    }

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_chain_txs() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let id = "G6c6GJJY8eXz";
        let result = client.get_chain_txs(id).await;
        assert!(result.is_ok(), "Failed to get chain transactions");
    }

    #[macros::async_test_all]
    #[ignore = "hits the public Boltz API; run with --ignored"]
    async fn test_get_swap() {
        let client = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), None);
        let id = "G6c6GJJY8eXz";
        let result = client.get_swap(id).await;
        assert!(result.is_ok(), "Failed to get swap status");
    }

    fn client_with_base(base_url: &str) -> BoltzApiClientV2 {
        BoltzApiClientV2::new(base_url.to_string(), None)
    }

    #[test]
    fn ws_url_changes_only_the_scheme() {
        assert_eq!(
            client_with_base("https://http.example/v2").get_ws_url(),
            "wss://http.example/v2/ws"
        );
        assert_eq!(
            client_with_base("http://localhost:9001/http/v2").get_ws_url(),
            "ws://localhost:9001/http/v2/ws"
        );
        assert_eq!(
            client_with_base(BOLTZ_MAINNET_URL_V2).get_ws_url(),
            "wss://api.boltz.exchange/v2/ws"
        );
    }

    #[test]
    fn swap_status_without_transaction_hex_parses() {
        let status: GetSwapResponse = serde_json::from_str(
            r#"{"status":"transaction.refunded","transaction":{"id":"ab","confirmed":true}}"#,
        )
        .unwrap();
        let transaction = status.transaction.unwrap();
        assert_eq!(transaction.id, "ab");
        assert!(transaction.hex.is_empty());
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod served {
        use super::*;
        use crate::util::http::test_server::TestServer;
        use std::io::Write;
        use std::time::Instant;

        fn client(server: &TestServer) -> BoltzApiClientV2 {
            BoltzApiClientV2::new(server.url.clone(), Some(Duration::from_millis(500)))
        }

        #[tokio::test]
        async fn swap_status_without_hex_is_read() {
            let server = TestServer::respond(
                "200 OK",
                r#"{"status":"transaction.server.mempool","transaction":{"id":"ab"}}"#,
            );
            let status = client(&server).get_swap("x").await.unwrap();
            assert_eq!(status.status, "transaction.server.mempool");
            assert_eq!(status.transaction.unwrap().id, "ab");
        }

        #[tokio::test]
        async fn success_with_unreadable_json_is_a_json_error() {
            let server = TestServer::respond("200 OK", "<html>");
            let result = client(&server).get_height().await;
            assert!(matches!(result, Err(Error::JSON(_))));
        }

        #[tokio::test]
        async fn success_missing_a_field_is_a_json_error() {
            let server = TestServer::respond("200 OK", r#"{"BTC":1}"#);
            let result = client(&server).get_height().await;
            assert!(matches!(result, Err(Error::JSON(_))));
        }

        #[tokio::test]
        async fn error_status_carries_the_boltz_error() {
            let server = TestServer::respond(
                "400 Bad Request",
                r#"{"error":"swap not eligible for a cooperative claim"}"#,
            );
            let result = client(&server)
                .get_submarine_claim_tx_details(&"x".to_string())
                .await;
            match result {
                Err(Error::HTTPStatusNotSuccess(status, body)) => {
                    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
                    assert_eq!(body["error"], "swap not eligible for a cooperative claim");
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        #[tokio::test]
        async fn chain_claim_already_done_is_none_and_other_errors_are_errors() {
            let server = TestServer::respond(
                "400 Bad Request",
                r#"{"error":"server claim succeeded already"}"#,
            );
            let result = client(&server)
                .get_chain_claim_tx_details(&"x".to_string())
                .await;
            assert!(matches!(result, Ok(None)));

            let server = TestServer::respond("400 Bad Request", r#"{"error":"swap not found"}"#);
            let result = client(&server)
                .get_chain_claim_tx_details(&"x".to_string())
                .await;
            assert!(matches!(
                result,
                Err(Error::HTTPStatusNotSuccess(
                    reqwest::StatusCode::BAD_REQUEST,
                    _
                ))
            ));
        }

        #[tokio::test]
        async fn stalled_boltz_times_out() {
            let server = TestServer::start(|_stream, _| std::thread::sleep(Duration::from_secs(5)));
            let started = Instant::now();
            let result = client(&server).get_height().await;
            assert!(matches!(result, Err(Error::HTTP(_))));
            assert!(started.elapsed() < Duration::from_secs(3));
        }

        #[tokio::test]
        #[allow(deprecated)]
        async fn redirected_post_is_refused_and_not_followed() {
            let target = TestServer::respond("200 OK", "{}");
            let location = target.url.clone();
            let server = TestServer::start(move |mut stream, _| {
                let _ = write!(
                    stream,
                    "HTTP/1.1 307 Temporary Redirect\r\nlocation: {location}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
            });
            let result = client(&server).accept_quote("x", 1).await;
            assert!(matches!(result, Err(Error::HTTP(_))));
            assert_eq!(target.hits(), 0);
        }

        #[tokio::test]
        async fn redirect_followed_by_a_callers_client_is_refused() {
            let target = TestServer::respond("200 OK", r#"{"BTC":1,"L-BTC":2}"#);
            let location = target.url.clone();
            let server = TestServer::start(move |mut stream, _| {
                let _ = write!(
                    stream,
                    "HTTP/1.1 302 Found\r\nlocation: {location}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
            });
            let boltz = BoltzApiClientV2::with_client(
                server.url.clone(),
                reqwest::Client::new(),
                Some(Duration::from_millis(500)),
            );
            assert!(matches!(boltz.get_height().await, Err(Error::HTTP(_))));
        }

        #[tokio::test]
        #[allow(deprecated)]
        async fn request_body_is_sent_as_json() {
            let (sender, receiver) = std::sync::mpsc::channel();
            let sender = std::sync::Mutex::new(sender);
            let server = TestServer::start(move |mut stream, request| {
                let _ = sender.lock().unwrap().send(request);
                let _ = stream.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
                );
            });
            client(&server).accept_quote("x", 7).await.unwrap();
            let request = receiver.recv().unwrap();
            assert!(request.starts_with("POST /swap/chain/x/quote "));
            assert!(request
                .to_ascii_lowercase()
                .contains("content-type: application/json"));
            assert!(request.ends_with(r#"{"amount":7}"#));
        }
    }
}
