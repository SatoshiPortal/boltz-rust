use crate::error::Error;
use crate::network::{
    pair_spenders, BitcoinChain, BitcoinClient, LiquidChain, LiquidClient, LockupStatus, Spend,
    SpentBitcoinOutput, SpentLiquidOutput,
};
use crate::util::http::{self, HttpResponse};
use bitcoin::ScriptBuf;
use elements::hex::DisplayHex;
use elements::pset::serialize::Serialize;
use serde::Deserialize;
use std::str::FromStr;
use std::time::Duration;

pub const DEFAULT_MAINNET_NODE: &str = "https://blockstream.info/api";
pub const DEFAULT_TESTNET_NODE: &str = "https://blockstream.info/testnet/api";
pub const DEFAULT_REGTEST_NODE: &str = "http://localhost:4002/api";
pub const DEFAULT_LIQUID_MAINNET_NODE: &str = "https://blockstream.info/liquid/api";
pub const DEFAULT_LIQUID_TESTNET_NODE: &str = "https://blockstream.info/liquidtestnet/api";
pub const DEFAULT_LIQUID_REGTEST_NODE: &str = "http://localhost:4003/api";

pub const DEFAULT_ESPLORA_TIMEOUT_SECS: u64 = 30;

pub struct EsploraBitcoinClient {
    client: reqwest::Client,
    base_url: String,
    timeout: Duration,
    network: BitcoinChain,
}

impl EsploraBitcoinClient {
    pub fn new(network: BitcoinChain, url: &str, timeout: u64) -> Self {
        Self::with_client(http::client(), network, url, timeout)
    }

    pub fn with_client(
        client: reqwest::Client,
        network: BitcoinChain,
        url: &str,
        timeout: u64,
    ) -> Self {
        Self {
            client,
            base_url: url.to_string(),
            timeout: Duration::from_secs(timeout),
            network,
        }
    }

    pub fn default(network: BitcoinChain, regtest_url: Option<&str>) -> Self {
        match network {
            BitcoinChain::Bitcoin => {
                Self::new(network, DEFAULT_MAINNET_NODE, DEFAULT_ESPLORA_TIMEOUT_SECS)
            }
            BitcoinChain::BitcoinTestnet => {
                Self::new(network, DEFAULT_TESTNET_NODE, DEFAULT_ESPLORA_TIMEOUT_SECS)
            }
            BitcoinChain::BitcoinRegtest => Self::new(
                network,
                regtest_url.unwrap_or(DEFAULT_REGTEST_NODE),
                DEFAULT_ESPLORA_TIMEOUT_SECS,
            ),
        }
    }

    fn extract_address_utxos(
        txs: &[Transaction],
        address: &str,
        confirmed_only: bool,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        let mut result = Vec::new();

        for tx in txs {
            if confirmed_only && !tx.status.confirmed {
                continue;
            }
            for (vout, output) in tx.vout.iter().enumerate() {
                // Check if this output belongs to our address
                if output.scriptpubkey_address != address {
                    continue;
                }

                // Check if this output is spent by any confirmed transaction
                let is_spent = txs.iter().any(|spending_tx| {
                    let spends_our_output = spending_tx
                        .vin
                        .iter()
                        .any(|input| input.txid == tx.txid && input.vout == vout as u32);

                    spends_our_output && spending_tx.status.confirmed
                });

                if is_spent {
                    continue;
                }

                let txid = match bitcoin::Txid::from_str(&tx.txid) {
                    Ok(txid) => txid,
                    Err(e) => {
                        return Err(Error::Esplora(format!(
                            "Failed to parse txid {}: {e}",
                            tx.txid
                        )))
                    }
                };
                let script_pubkey = match ScriptBuf::from_hex(&output.scriptpubkey) {
                    Ok(script) => script,
                    Err(e) => {
                        return Err(Error::Esplora(format!(
                            "Failed to parse script pubkey {}: {e}",
                            output.scriptpubkey
                        )))
                    }
                };
                let out_point = bitcoin::OutPoint::new(txid, vout as u32);
                let tx_out = bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(output.value),
                    script_pubkey,
                };

                result.push((out_point, tx_out));
            }
        }

        Ok(result)
    }

    fn extract_spent_outputs(
        txs: &[Transaction],
        script_pubkey: &ScriptBuf,
    ) -> Result<Vec<SpentBitcoinOutput>, Error> {
        let script_pubkey_hex = script_pubkey.to_hex_string();
        let mut outputs = Vec::new();
        let mut spends = Vec::new();
        for tx in txs {
            let txid = parse_txid::<bitcoin::Txid>(&tx.txid)?;
            for (vout, output) in tx.vout.iter().enumerate() {
                if output.scriptpubkey != script_pubkey_hex {
                    continue;
                }
                outputs.push((
                    bitcoin::OutPoint::new(txid, vout as u32),
                    bitcoin::TxOut {
                        value: bitcoin::Amount::from_sat(output.value),
                        script_pubkey: script_pubkey.clone(),
                    },
                ));
            }
            let spend = tx.status.spend();
            for input in &tx.vin {
                if let Ok(spent) = parse_txid(&input.txid) {
                    spends.push((bitcoin::OutPoint::new(spent, input.vout), txid, spend));
                }
            }
        }
        Ok(pair_spenders(outputs, spends))
    }
}

fn parse_txid<T: FromStr>(txid: &str) -> Result<T, Error>
where
    T::Err: std::fmt::Display,
{
    T::from_str(txid).map_err(|e| Error::Esplora(format!("Failed to parse txid {txid}: {e}")))
}

#[macros::async_trait]
impl BitcoinClient for EsploraBitcoinClient {
    async fn get_address_balance(&self, address: &bitcoin::Address) -> Result<(u64, i64), Error> {
        let url = format!("{}/address/{}", self.base_url, address);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let address_info: AddressInfo = serde_json::from_slice(&response.body)?;

        let confirmed_balance = address_info
            .chain_stats
            .funded_txo_sum
            .checked_sub(address_info.chain_stats.spent_txo_sum)
            .ok_or(Error::Generic(format!(
                "Confirmed spent {} > Confirmed funded {}",
                address_info.chain_stats.spent_txo_sum, address_info.chain_stats.funded_txo_sum
            )))?;
        let unconfirmed_balance = address_info.mempool_stats.funded_txo_sum as i64
            - address_info.mempool_stats.spent_txo_sum as i64;

        Ok((confirmed_balance, unconfirmed_balance))
    }

    async fn get_address_utxos(
        &self,
        address: &bitcoin::Address,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        let url = format!("{}/address/{}/txs", self.base_url, address);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;

        let txs: Vec<Transaction> = serde_json::from_slice(&response.body)?;

        Self::extract_address_utxos(&txs, &address.to_string(), false)
    }

    async fn get_confirmed_address_utxos(
        &self,
        address: &bitcoin::Address,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        let url = format!("{}/address/{}/txs", self.base_url, address);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;

        let txs: Vec<Transaction> = serde_json::from_slice(&response.body)?;

        Self::extract_address_utxos(&txs, &address.to_string(), true)
    }

    async fn get_tip_height(&self) -> Result<u32, Error> {
        tip_height(&self.client, &self.base_url, self.timeout).await
    }

    async fn is_unspent(
        &self,
        _address: &bitcoin::Address,
        outpoint: bitcoin::OutPoint,
    ) -> Result<bool, Error> {
        let url = format!(
            "{}/tx/{}/outspend/{}",
            self.base_url, outpoint.txid, outpoint.vout
        );
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let outspend: Outspend = serde_json::from_slice(&response.body)?;
        Ok(!outspend.spent)
    }

    async fn get_spent_address_outputs(
        &self,
        address: &bitcoin::Address,
    ) -> Result<Vec<SpentBitcoinOutput>, Error> {
        let url = format!("{}/address/{}/txs", self.base_url, address);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let txs: Vec<Transaction> = serde_json::from_slice(&response.body)?;
        Self::extract_spent_outputs(&txs, &address.script_pubkey())
    }

    async fn get_tx(&self, txid: bitcoin::Txid) -> Result<bitcoin::Transaction, Error> {
        let url = format!("{}/tx/{txid}/raw", self.base_url);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        Ok(bitcoin::consensus::deserialize(&response.body)?)
    }

    async fn broadcast_tx(&self, signed_tx: &bitcoin::Transaction) -> Result<bitcoin::Txid, Error> {
        let tx_hex = signed_tx.serialize().to_lower_hex_string();
        let request = self
            .client
            .post(format!("{}/tx", self.base_url))
            .timeout(self.timeout)
            .body(tx_hex);
        let response = send(request).await?;
        bitcoin_broadcast_result(response.status, &response.lossy_text())
    }
    fn network(&self) -> BitcoinChain {
        self.network
    }
}

async fn tip_height(
    client: &reqwest::Client,
    base_url: &str,
    timeout: Duration,
) -> Result<u32, Error> {
    let url = format!("{base_url}/blocks/tip/height");
    let response = get_with_retry(client, &url, timeout).await?;
    let text = response.lossy_text();
    text.trim()
        .parse::<u32>()
        .map_err(|e| Error::Esplora(format!("Failed to parse tip height {text}: {e}")))
}

pub struct EsploraLiquidClient {
    client: reqwest::Client,
    base_url: String,
    timeout: Duration,
    network: LiquidChain,
}

impl EsploraLiquidClient {
    pub fn new(network: LiquidChain, url: &str, timeout: u64) -> Self {
        Self::with_client(http::client(), network, url, timeout)
    }

    pub fn with_client(
        client: reqwest::Client,
        network: LiquidChain,
        url: &str,
        timeout: u64,
    ) -> Self {
        Self {
            client,
            base_url: url.to_string(),
            timeout: Duration::from_secs(timeout),
            network,
        }
    }

    pub fn default(network: LiquidChain, regtest_url: Option<&str>) -> Self {
        match network {
            LiquidChain::Liquid => Self::new(
                network,
                DEFAULT_LIQUID_MAINNET_NODE,
                DEFAULT_ESPLORA_TIMEOUT_SECS,
            ),
            LiquidChain::LiquidTestnet => Self::new(
                network,
                DEFAULT_LIQUID_TESTNET_NODE,
                DEFAULT_ESPLORA_TIMEOUT_SECS,
            ),
            LiquidChain::LiquidRegtest => Self::new(
                network,
                regtest_url.unwrap_or(DEFAULT_LIQUID_REGTEST_NODE),
                DEFAULT_ESPLORA_TIMEOUT_SECS,
            ),
        }
    }
}

#[macros::async_trait]
impl LiquidClient for EsploraLiquidClient {
    async fn get_lockup_status(
        &self,
        _address: &elements::Address,
        outpoint: elements::OutPoint,
    ) -> Result<LockupStatus, Error> {
        let url = format!("{}/tx/{}/status", self.base_url, outpoint.txid);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let status: Status = serde_json::from_slice(&response.body)?;
        if !status.confirmed {
            return Ok(LockupStatus::Unconfirmed);
        }
        let url = format!(
            "{}/tx/{}/outspend/{}",
            self.base_url, outpoint.txid, outpoint.vout
        );
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let outspend: Outspend = serde_json::from_slice(&response.body)?;
        Ok(confirmed_lockup_status(&outspend))
    }

    async fn get_address_utxo(
        &self,
        address: &elements::Address,
    ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error> {
        let utxos_url = format!("{}/address/{}/utxo", self.base_url, address);
        let utxos_response = get_with_retry(&self.client, &utxos_url, self.timeout).await?;
        let utxos: Vec<Utxo> = serde_json::from_slice(&utxos_response.body)?;

        let Some(utxo) = utxos.last() else {
            return Ok(None);
        };
        let txid = &utxo.txid;

        let raw_tx_url = format!("{}/tx/{}/raw", self.base_url, txid);
        let raw_tx_response = get_with_retry(&self.client, &raw_tx_url, self.timeout).await?;
        let tx: elements::Transaction = elements::encode::deserialize(&raw_tx_response.body)?;
        for (vout, output) in tx.clone().output.into_iter().enumerate() {
            if output.script_pubkey == address.script_pubkey() {
                let outpoint_0 = elements::OutPoint::new(tx.txid(), vout as u32);

                return Ok(Some((outpoint_0, output)));
            }
        }
        Ok(None)
    }

    async fn get_address_utxos(
        &self,
        address: &elements::Address,
    ) -> Result<Vec<(elements::OutPoint, elements::TxOut)>, Error> {
        let utxos_url = format!("{}/address/{}/utxo", self.base_url, address);
        let utxos_response = get_with_retry(&self.client, &utxos_url, self.timeout).await?;
        let listed: Vec<Utxo> = serde_json::from_slice(&utxos_response.body)?;

        let script_pubkey = address.script_pubkey();
        let mut utxos = Vec::with_capacity(listed.len());
        for entry in listed {
            let raw_tx_url = format!("{}/tx/{}/raw", self.base_url, entry.txid);
            let raw_tx_response = get_with_retry(&self.client, &raw_tx_url, self.timeout).await?;
            let tx: elements::Transaction = elements::encode::deserialize(&raw_tx_response.body)?;
            let Some(output) = tx.output.get(entry.vout as usize) else {
                continue;
            };
            if output.script_pubkey == script_pubkey {
                utxos.push((
                    elements::OutPoint::new(tx.txid(), entry.vout),
                    output.clone(),
                ));
            }
        }
        Ok(utxos)
    }

    async fn get_tip_height(&self) -> Result<u32, Error> {
        tip_height(&self.client, &self.base_url, self.timeout).await
    }

    async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
        let url = format!("{}/block-height/0", self.base_url);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let text = response.lossy_text();
        Ok(elements::BlockHash::from_str(&text)?)
    }

    async fn is_unspent(
        &self,
        _address: &elements::Address,
        outpoint: elements::OutPoint,
    ) -> Result<bool, Error> {
        let url = format!(
            "{}/tx/{}/outspend/{}",
            self.base_url, outpoint.txid, outpoint.vout
        );
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let outspend: Outspend = serde_json::from_slice(&response.body)?;
        Ok(!outspend.spent)
    }

    async fn get_spent_address_outputs(
        &self,
        address: &elements::Address,
    ) -> Result<Vec<SpentLiquidOutput>, Error> {
        let url = format!("{}/address/{}/txs", self.base_url, address);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        let txs: Vec<LiquidTransaction> = serde_json::from_slice(&response.body)?;

        let script_pubkey = address.script_pubkey();
        let mut fetched: std::collections::HashMap<elements::Txid, elements::Transaction> =
            std::collections::HashMap::new();
        let mut spent = Vec::new();
        for (outpoint, spending_txid, spend) in
            liquid_spends(&txs, &script_pubkey.as_bytes().to_lower_hex_string())?
        {
            let tx = match fetched.entry(outpoint.txid) {
                std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let raw_tx_url = format!("{}/tx/{}/raw", self.base_url, outpoint.txid);
                    let raw_tx_response =
                        get_with_retry(&self.client, &raw_tx_url, self.timeout).await?;
                    let tx: elements::Transaction =
                        elements::encode::deserialize(&raw_tx_response.body)?;
                    require_requested_tx(&tx, outpoint.txid)?;
                    entry.insert(tx)
                }
            };
            let Some(output) = tx.output.get(outpoint.vout as usize) else {
                continue;
            };
            if output.script_pubkey == script_pubkey {
                spent.push(SpentLiquidOutput::new(
                    outpoint,
                    output.clone(),
                    spending_txid,
                    spend,
                ));
            }
        }
        Ok(spent)
    }

    async fn get_tx(&self, txid: elements::Txid) -> Result<elements::Transaction, Error> {
        let url = format!("{}/tx/{txid}/raw", self.base_url);
        let response = get_with_retry(&self.client, &url, self.timeout).await?;
        Ok(elements::encode::deserialize(&response.body)?)
    }

    async fn broadcast_tx(&self, signed_tx: &elements::Transaction) -> Result<String, Error> {
        let url = format!("{}/tx", self.base_url);
        let tx_hex = signed_tx.serialize().to_lower_hex_string();
        let request = self.client.post(url).timeout(self.timeout).body(tx_hex);
        let response = send(request).await?;
        liquid_broadcast_result(response.status, &response.lossy_text())
    }
    fn network(&self) -> LiquidChain {
        self.network
    }
}

fn bitcoin_broadcast_result(
    status: reqwest::StatusCode,
    body: &str,
) -> Result<bitcoin::Txid, Error> {
    if !status.is_success() {
        return Err(Error::Esplora(format!(
            "Broadcast rejected with status {status}: {body}"
        )));
    }
    bitcoin::Txid::from_str(body.trim())
        .map_err(|e| Error::Esplora(format!("Failed to parse txid {body}: {e}")))
}

fn liquid_broadcast_result(status: reqwest::StatusCode, body: &str) -> Result<String, Error> {
    if !status.is_success() {
        return Err(Error::Esplora(format!(
            "Broadcast rejected with status {status}: {body}"
        )));
    }
    let txid = elements::Txid::from_str(body.trim())
        .map_err(|e| Error::Esplora(format!("Failed to parse txid {body}: {e}")))?;
    Ok(txid.to_string())
}

async fn get_with_retry(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> Result<HttpResponse, Error> {
    let mut attempt = 0;
    loop {
        let response = send(client.get(url).timeout(timeout)).await?;

        let level = if response.status == 200 {
            log::Level::Trace
        } else {
            log::Level::Info
        };
        log::log!(
            level,
            "{} status_code:{} - body bytes:{}",
            url,
            response.status,
            response.body.len(),
        );

        // 429 Too many requests
        // 503 Service Temporarily Unavailable
        if response.status == 429 || response.status == 503 {
            if attempt > 6 {
                log::warn!("{url} tried 6 times, failing");
                return Err(Error::Esplora("Too many retries".to_string()));
            }
            let secs = 1 << attempt;

            log::debug!("{url} waiting {secs}");

            async_sleep(secs * 1000).await;
            attempt += 1;
        } else if response.status.is_success() {
            return Ok(response);
        } else {
            return Err(status_error(url, response.status, &response.lossy_text()));
        }
    }
}

async fn send(request: reqwest::RequestBuilder) -> Result<HttpResponse, Error> {
    http::send(request, http::MAX_RESPONSE_BYTES)
        .await
        .map_err(|e| match e {
            Error::HTTP(message) => Error::Esplora(message),
            e => e,
        })
}

const MAX_ERROR_BODY_CHARS: usize = 200;

/// The error for a response Esplora did not answer with a success status:
/// the status and the start of the body, never the body parsed as data.
fn status_error(url: &str, status: reqwest::StatusCode, body: &str) -> Error {
    let body: String = body.trim().chars().take(MAX_ERROR_BODY_CHARS).collect();
    Error::Esplora(format!("{url} answered with status {status}: {body}"))
}

// based on https://users.rust-lang.org/t/rust-wasm-async-sleeping-for-100-milli-seconds-goes-up-to-1-minute/81177
// TODO remove/handle/justify unwraps
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub(crate) async fn async_sleep(millis: i32) {
    let mut cb = |resolve: js_sys::Function, _reject: js_sys::Function| {
        web_sys::window()
            .unwrap()
            .set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, millis)
            .unwrap();
    };
    let p = js_sys::Promise::new(&mut cb);
    wasm_bindgen_futures::JsFuture::from(p).await.unwrap();
}
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
pub(crate) async fn async_sleep(millis: i32) {
    tokio::time::sleep(tokio::time::Duration::from_millis(millis as u64)).await;
}

#[derive(Debug, Deserialize)]
struct AddressInfo {
    chain_stats: Stats,
    mempool_stats: Stats,
}

#[derive(Debug, Deserialize)]
struct Stats {
    funded_txo_sum: u64,
    spent_txo_sum: u64,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Transaction {
    pub txid: String,
    pub vin: Vec<Input>,
    pub vout: Vec<Output>,
    pub status: Status,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Input {
    pub txid: String,
    pub vout: u32,
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Output {
    pub scriptpubkey: String,
    /// Empty for an output without an address, such as `OP_RETURN`.
    #[serde(default)]
    pub scriptpubkey_address: String,
    pub value: u64,
}

/// A Liquid transaction of an address listing, read for its outpoints only:
/// a confidential output states no value there.
#[derive(Debug, Deserialize, Clone)]
struct LiquidTransaction {
    txid: String,
    vin: Vec<Input>,
    vout: Vec<LiquidOutput>,
    status: Status,
}

#[derive(Debug, Deserialize, Clone)]
struct LiquidOutput {
    /// Empty for the fee output.
    #[serde(default)]
    scriptpubkey: String,
}

/// The outputs at `script_pubkey_hex` among `txs` that one of them spends,
/// each with its spender.
fn liquid_spends(
    txs: &[LiquidTransaction],
    script_pubkey_hex: &str,
) -> Result<Vec<(elements::OutPoint, elements::Txid, Spend)>, Error> {
    let mut outputs = Vec::new();
    let mut spends = Vec::new();
    for tx in txs {
        let txid = parse_txid::<elements::Txid>(&tx.txid)?;
        for (vout, output) in tx.vout.iter().enumerate() {
            if output.scriptpubkey == script_pubkey_hex {
                outputs.push((elements::OutPoint::new(txid, vout as u32), ()));
            }
        }
        let spend = tx.status.spend();
        for input in &tx.vin {
            if let Ok(spent) = parse_txid(&input.txid) {
                spends.push((elements::OutPoint::new(spent, input.vout), txid, spend));
            }
        }
    }
    Ok(pair_spenders(outputs, spends)
        .into_iter()
        .map(|spent| (spent.outpoint, spent.spending_txid, spent.spend))
        .collect())
}

/// Fails unless `tx` is the transaction `txid` that was asked for. Without it
/// a server could pass off another transaction's output as the spent one.
fn require_requested_tx(tx: &elements::Transaction, txid: elements::Txid) -> Result<(), Error> {
    if tx.txid() != txid {
        return Err(Error::Esplora(format!(
            "Esplora returned another transaction for {txid}"
        )));
    }
    Ok(())
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Status {
    pub confirmed: bool,
    /// Height of the block the transaction is in. Absent while it is not in
    /// one.
    #[serde(default)]
    pub block_height: Option<u32>,
}

impl Status {
    /// Where a transaction of this status is, as the spender of an output.
    fn spend(&self) -> Spend {
        match (self.confirmed, self.block_height) {
            (false, _) => Spend::Unconfirmed,
            (true, Some(height)) => Spend::InBlock(height),
            (true, None) => Spend::Confirmed,
        }
    }
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Outspend {
    pub spent: bool,
    #[serde(default)]
    pub status: Option<Status>,
}

fn confirmed_lockup_status(outspend: &Outspend) -> LockupStatus {
    let spent_in_block = outspend.spent && outspend.status.as_ref().is_some_and(|s| s.confirmed);
    if spent_in_block {
        LockupStatus::Spent
    } else {
        LockupStatus::Confirmed
    }
}

#[derive(Debug, Deserialize, Clone)]
pub(crate) struct Utxo {
    pub txid: String,
    #[serde(default)]
    pub vout: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    #[test]
    fn unspent_outspend_is_confirmed() {
        let outspend: Outspend = serde_json::from_str(r#"{"spent":false}"#).unwrap();
        assert_eq!(confirmed_lockup_status(&outspend), LockupStatus::Confirmed);
    }

    #[test]
    fn outspend_in_mempool_is_confirmed() {
        let outspend: Outspend = serde_json::from_str(
            r#"{"spent":true,"txid":"00","vin":0,"status":{"confirmed":false}}"#,
        )
        .unwrap();
        assert_eq!(confirmed_lockup_status(&outspend), LockupStatus::Confirmed);
    }

    #[test]
    fn outspend_in_block_is_spent() {
        let outspend: Outspend = serde_json::from_str(
            r#"{"spent":true,"txid":"00","vin":0,"status":{"confirmed":true,"block_height":7}}"#,
        )
        .unwrap();
        assert_eq!(confirmed_lockup_status(&outspend), LockupStatus::Spent);
    }

    #[test]
    fn status_error_carries_the_status_and_a_bounded_body() {
        let error = status_error(
            "http://esplora/tx/00/raw",
            reqwest::StatusCode::NOT_FOUND,
            "Transaction not found\n",
        );
        assert!(matches!(error, Error::Esplora(_)));
        assert_eq!(
            error.message(),
            "http://esplora/tx/00/raw answered with status 404 Not Found: Transaction not found"
        );

        let long = "é".repeat(10 * MAX_ERROR_BODY_CHARS);
        let error = status_error("u", reqwest::StatusCode::INTERNAL_SERVER_ERROR, &long);
        assert!(error.message().starts_with("u answered with status 500"));
        assert_eq!(
            error.message().chars().filter(|c| *c == 'é').count(),
            MAX_ERROR_BODY_CHARS
        );
    }

    #[test]
    fn bitcoin_broadcast_accepts_a_txid_and_reports_a_rejection() {
        let txid = "a74fd66a0d0c0f1b9a1f0d8e6b2f8f8a7c3f6d0e1b2a3c4d5e6f708192a3b4c5";
        assert_eq!(
            bitcoin_broadcast_result(reqwest::StatusCode::OK, &format!("{txid}\n"))
                .unwrap()
                .to_string(),
            txid
        );

        let error = bitcoin_broadcast_result(
            reqwest::StatusCode::BAD_REQUEST,
            r#"sendrawtransaction RPC error: {"code":-26,"message":"non-final"}"#,
        )
        .unwrap_err();
        assert!(matches!(error, Error::Esplora(_)));
        assert!(error.message().contains("400 Bad Request"));
        assert!(error.message().contains("non-final"));
        assert!(bitcoin_broadcast_result(reqwest::StatusCode::OK, "not a txid").is_err());
    }

    #[test]
    fn liquid_broadcast_accepts_a_txid() {
        let txid = "a74fd66a0d0c0f1b9a1f0d8e6b2f8f8a7c3f6d0e1b2a3c4d5e6f708192a3b4c5";
        assert_eq!(
            liquid_broadcast_result(reqwest::StatusCode::OK, &format!("{txid}\n")).unwrap(),
            txid
        );
    }

    #[test]
    fn liquid_broadcast_rejection_is_an_error() {
        let body = r#"sendrawtransaction RPC error: {"code":-26,"message":"bad-txns-inputs-missingorspent"}"#;
        let err = liquid_broadcast_result(reqwest::StatusCode::BAD_REQUEST, body).unwrap_err();
        assert!(matches!(err, Error::Esplora(_)));
        assert!(err.message().contains("bad-txns-inputs-missingorspent"));
    }

    #[test]
    fn liquid_broadcast_rejection_keeps_the_already_known_text() {
        let body = r#"sendrawtransaction RPC error: {"code":-27,"message":"Transaction outputs already in utxo set"}"#;
        let err = liquid_broadcast_result(reqwest::StatusCode::BAD_REQUEST, body).unwrap_err();
        assert!(err.message().contains("already in utxo set"));
    }

    #[test]
    fn liquid_broadcast_success_without_a_txid_is_an_error() {
        assert!(liquid_broadcast_result(reqwest::StatusCode::OK, "not a txid").is_err());
    }

    #[ignore = "contacts public mainnet servers; run with --ignored"]
    #[macros::async_test_all]
    async fn test_esplora_default_clients() {
        let esplora_client = EsploraBitcoinClient::default(BitcoinChain::Bitcoin, None);
        assert!(esplora_client
            .get_address_balance(
                &bitcoin::Address::from_str("bc1qlaghkgntxw84d8jfv45deup7v32dfmncs7t3ct")
                    .unwrap()
                    .assume_checked()
            )
            .await
            .is_ok());

        let esplora_client = EsploraLiquidClient::default(LiquidChain::Liquid, None);
        assert_eq!(
            esplora_client.get_genesis_hash().await.unwrap().to_string(),
            "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003"
        );
    }

    #[test]
    fn output_without_an_address_is_read_and_skipped() {
        let txs: Vec<Transaction> = serde_json::from_str(
            r#"[{"txid":"1111111111111111111111111111111111111111111111111111111111111111",
                "vin":[{"txid":"00","vout":0}],
                "vout":[
                    {"scriptpubkey":"6a00","scriptpubkey_type":"op_return","value":0},
                    {"scriptpubkey":"aaaa","scriptpubkey_address":"ours","value":5}
                ],
                "status":{"confirmed":true}}]"#,
        )
        .unwrap();
        assert!(txs[0].vout[0].scriptpubkey_address.is_empty());
        let utxos = EsploraBitcoinClient::extract_address_utxos(&txs, "ours", true).unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].0.vout, 1);
        assert_eq!(utxos[0].1.value.to_sat(), 5);
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod served {
        use super::*;
        use crate::util::http::test_server::TestServer;
        use std::io::Write;

        #[tokio::test]
        async fn tip_height_is_read() {
            let server = TestServer::respond("200 OK", "123\n");
            let client = EsploraBitcoinClient::new(BitcoinChain::BitcoinRegtest, &server.url, 1);
            assert_eq!(client.get_tip_height().await.unwrap(), 123);
        }

        #[tokio::test]
        async fn redirect_is_an_esplora_error_and_not_followed() {
            let target = TestServer::respond("200 OK", "123");
            let location = target.url.clone();
            let server = TestServer::start(move |mut stream, _| {
                let _ = write!(
                    stream,
                    "HTTP/1.1 301 Moved Permanently\r\nlocation: {location}/\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
            });
            let client = EsploraLiquidClient::new(LiquidChain::LiquidRegtest, &server.url, 1);
            assert!(matches!(
                client.get_tip_height().await,
                Err(Error::Esplora(_))
            ));
            assert_eq!(target.hits(), 0);
        }

        #[tokio::test]
        async fn stalled_esplora_times_out() {
            let server = TestServer::start(|mut stream, _| {
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n12");
                let _ = stream.flush();
                std::thread::sleep(std::time::Duration::from_secs(5));
            });
            let client = EsploraBitcoinClient::new(BitcoinChain::BitcoinRegtest, &server.url, 1);
            let started = std::time::Instant::now();
            assert!(matches!(
                client.get_tip_height().await,
                Err(Error::Esplora(_))
            ));
            assert!(started.elapsed() < std::time::Duration::from_secs(4));
        }
    }

    #[macros::test_all]
    fn test_extract_address_utxos() {
        let our_script_hex = "aaaa";
        let other_script_hex = "bbbb";
        let our_address = "test_address";
        let other_address = "other_address";

        let txid_1 = "1111111111111111111111111111111111111111111111111111111111111111";
        let txid_2 = "2222222222222222222222222222222222222222222222222222222222222222";
        let txid_3 = "3333333333333333333333333333333333333333333333333333333333333333";
        let txid_4 = "4444444444444444444444444444444444444444444444444444444444444444";
        let txid_confirmed_spend =
            "5555555555555555555555555555555555555555555555555555555555555555";
        let txid_unconfirmed_spend =
            "6666666666666666666666666666666666666666666666666666666666666666";

        // Pending tx with unspent output
        let tx1 = Transaction {
            txid: txid_1.to_string(),
            vin: vec![Input {
                txid: "1".to_string(),
                vout: 0,
            }],
            vout: vec![Output {
                scriptpubkey: our_script_hex.to_string(),
                scriptpubkey_address: our_address.to_string(),
                value: 1000,
            }],
            status: Status {
                confirmed: false,
                block_height: None,
            },
        };

        // Confirmed tx with unspent output
        let tx2 = Transaction {
            txid: txid_2.to_string(),
            vin: vec![Input {
                txid: "2".to_string(),
                vout: 0,
            }],
            vout: vec![Output {
                scriptpubkey: our_script_hex.to_string(),
                scriptpubkey_address: our_address.to_string(),
                value: 2000,
            }],
            status: Status {
                confirmed: true,
                block_height: None,
            },
        };

        // Confirmed tx with unconfirmed spend
        let tx3 = Transaction {
            txid: txid_3.to_string(),
            vin: vec![Input {
                txid: "3".to_string(),
                vout: 0,
            }],
            vout: vec![Output {
                scriptpubkey: our_script_hex.to_string(),
                scriptpubkey_address: our_address.to_string(),
                value: 5000,
            }],
            status: Status {
                confirmed: true,
                block_height: None,
            },
        };

        // Confirmed tx with confirmed spend
        let tx4 = Transaction {
            txid: txid_4.to_string(),
            vin: vec![Input {
                txid: "4".to_string(),
                vout: 0,
            }],
            vout: vec![Output {
                scriptpubkey: our_script_hex.to_string(),
                scriptpubkey_address: our_address.to_string(),
                value: 4500,
            }],
            status: Status {
                confirmed: true,
                block_height: None,
            },
        };

        // Confirmed spending tx for tx4's output
        let spending_tx = Transaction {
            txid: txid_confirmed_spend.to_string(),
            vin: vec![Input {
                txid: txid_4.to_string(),
                vout: 0,
            }],
            vout: vec![Output {
                scriptpubkey: other_script_hex.to_string(),
                scriptpubkey_address: other_address.to_string(),
                value: 4000,
            }],
            status: Status {
                confirmed: true,
                block_height: None,
            },
        };

        // Pending spending tx for tx3's output
        let pending_spending_tx = Transaction {
            txid: txid_unconfirmed_spend.to_string(),
            vin: vec![Input {
                txid: txid_3.to_string(),
                vout: 0,
            }],
            vout: vec![Output {
                scriptpubkey: other_script_hex.to_string(),
                scriptpubkey_address: other_address.to_string(),
                value: 4950,
            }],
            status: Status {
                confirmed: false,
                block_height: None,
            },
        };

        // Call the updated method
        let utxo_pairs = EsploraBitcoinClient::extract_address_utxos(
            &[
                tx1.clone(),
                tx2.clone(),
                tx3.clone(),
                tx4.clone(),
                spending_tx.clone(),
                pending_spending_tx.clone(),
            ],
            our_address,
            false,
        )
        .unwrap();

        assert_eq!(utxo_pairs.len(), 3);

        let confirmed_pairs = EsploraBitcoinClient::extract_address_utxos(
            &[
                tx1.clone(),
                tx2.clone(),
                tx3.clone(),
                tx4.clone(),
                spending_tx.clone(),
                pending_spending_tx.clone(),
            ],
            our_address,
            true,
        )
        .unwrap();

        assert_eq!(confirmed_pairs.len(), 2);
        assert!(confirmed_pairs.iter().all(|(outpoint, _)| {
            outpoint.txid.to_string() == tx2.txid || outpoint.txid.to_string() == tx3.txid
        }));

        // Pending tx with unspent output
        assert!(utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid.to_string() == tx1.txid));

        // Confirmed tx with unspent output
        assert!(utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid.to_string() == tx2.txid));

        // Confirmed tx with unconfirmed spend
        assert!(utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid.to_string() == tx3.txid));

        // Make sure tx4 is NOT in the result (because it's spent by a confirmed tx)
        assert!(!utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid.to_string() == tx4.txid));
    }

    #[macros::test_all]
    fn spent_outputs_are_listed_with_their_spender() {
        let ours = ScriptBuf::from_hex("aaaa").unwrap();
        let tx = |txid: &str, spends: &[(&str, u32)], pays: &[(&str, u64)], height: Option<u32>| {
            Transaction {
                txid: txid.repeat(64),
                vin: spends
                    .iter()
                    .map(|(txid, vout)| Input {
                        txid: txid.repeat(64),
                        vout: *vout,
                    })
                    .collect(),
                vout: pays
                    .iter()
                    .map(|(script, value)| Output {
                        scriptpubkey: script.to_string(),
                        scriptpubkey_address: "an address the reader does not trust".to_string(),
                        value: *value,
                    })
                    .collect(),
                status: Status {
                    confirmed: height.is_some(),
                    block_height: height,
                },
            }
        };
        let txs = [
            tx("1", &[("0", 0)], &[("bbbb", 5), ("aaaa", 1000)], Some(5)),
            tx("2", &[("0", 1)], &[("aaaa", 2000)], Some(5)),
            tx("3", &[("0", 2)], &[("aaaa", 3000)], Some(5)),
            tx("4", &[("0", 3)], &[("aaaa", 4000)], Some(5)),
            tx("a", &[("1", 1)], &[("bbbb", 900)], Some(7)),
            tx("b", &[("2", 0)], &[("bbbb", 1900)], None),
            tx("c", &[("1", 0)], &[("bbbb", 4)], Some(7)),
            tx("d", &[("4", 0)], &[("bbbb", 3800)], None),
            tx("e", &[("4", 0)], &[("bbbb", 3900)], Some(8)),
        ];

        let spent = EsploraBitcoinClient::extract_spent_outputs(&txs, &ours).unwrap();

        let seen: Vec<_> = spent
            .iter()
            .map(|spent| {
                (
                    spent.outpoint.to_string(),
                    spent.output.value.to_sat(),
                    spent.spending_txid.to_string(),
                    spent.spend.confirmed(),
                    spent.spend.height(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (
                    format!("{}:1", "1".repeat(64)),
                    1000,
                    "a".repeat(64),
                    true,
                    Some(7)
                ),
                (
                    format!("{}:0", "2".repeat(64)),
                    2000,
                    "b".repeat(64),
                    false,
                    None
                ),
                (
                    format!("{}:0", "4".repeat(64)),
                    4000,
                    "e".repeat(64),
                    true,
                    Some(8)
                ),
            ]
        );
        assert!(spent.iter().all(|spent| spent.output.script_pubkey == ours));
    }

    #[macros::test_all]
    fn liquid_spends_are_read_from_a_listing_without_values() {
        let lockup = "1".repeat(64);
        let claim = "2".repeat(64);
        let listing = format!(
            r#"[
                {{"txid":"{claim}","vin":[{{"txid":"{lockup}","vout":1,"is_pegin":false}}],
                  "vout":[{{"scriptpubkey":"bbbb","valuecommitment":"09aa"}},{{"scriptpubkey":"","value":26}}],
                  "status":{{"confirmed":true,"block_height":7}}}},
                {{"txid":"{lockup}","vin":[{{"txid":"{zero}","vout":0}}],
                  "vout":[{{"scriptpubkey":"cccc","valuecommitment":"08bb"}},{{"scriptpubkey":"aaaa","valuecommitment":"09cc"}},{{"scriptpubkey":"aaaa","valuecommitment":"09dd"}}],
                  "status":{{"confirmed":true,"block_height":5}}}}
            ]"#,
            zero = "0".repeat(64),
        );
        let txs: Vec<LiquidTransaction> = serde_json::from_str(&listing).unwrap();

        let spends = liquid_spends(&txs, "aaaa").unwrap();

        assert_eq!(spends.len(), 1);
        assert_eq!(spends[0].0.to_string(), format!("[elements]{lockup}:1"));
        assert_eq!(spends[0].1.to_string(), claim);
        assert_eq!(spends[0].2, Spend::InBlock(7));
        assert!(liquid_spends(&txs, "dddd").unwrap().is_empty());

        let pending: Vec<LiquidTransaction> = serde_json::from_str(&listing.replace(
            r#""confirmed":true,"block_height":7"#,
            r#""confirmed":false"#,
        ))
        .unwrap();
        assert_eq!(
            liquid_spends(&pending, "aaaa").unwrap()[0].2,
            Spend::Unconfirmed
        );

        let asked = parse_txid::<elements::Txid>(&lockup).unwrap();
        let other = elements::Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![],
            output: vec![],
        };
        assert!(require_requested_tx(&other, asked)
            .unwrap_err()
            .message()
            .contains("another transaction"));
        require_requested_tx(&other, other.txid()).unwrap();
    }
}
