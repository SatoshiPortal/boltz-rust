use bitcoin::base64;
use bitcoin::base64::Engine;
#[cfg(feature = "ws")]
use boltz_client::boltz::BoltzWsApi;
use boltz_client::network::{BitcoinChain, Chain, LiquidChain};
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
use futures::FutureExt;
use reqwest::Client;
use serde_json::{json, Value};
use std::{error::Error, sync::Arc};

const BITCOIND_URL: &str = "http://localhost:18443/wallet/client";
const ELEMENTSD_URL: &str = "http://localhost:18884/wallet/client";
const LND_URL: &str = "https://localhost:8081";

const PROXY_URL: &str = "http://localhost:51234/proxy";

const BITCOIND_COOKIE: Option<&str> = option_env!("BITCOIND_COOKIE");
const ELEMENTSD_COOKIE: &str = "regtest:regtest";
const LND_MACAROON_HEX: Option<&str> = option_env!("LND_MACAROON_HEX");

async fn json_rpc_request(
    chain: Chain,
    method: &str,
    params: Value,
) -> Result<Value, Box<dyn Error>> {
    let (url, cookie) = match chain {
        Chain::Bitcoin(_) => (BITCOIND_URL, BITCOIND_COOKIE.unwrap()),
        Chain::Liquid(_) => (ELEMENTSD_URL, ELEMENTSD_COOKIE),
    };

    let client = Client::new();

    let req_body = json!({
        "jsonrpc": "1.0",
        "id": "curltest",
        "method": method,
        "params": params
    });

    let res = client
        .post(PROXY_URL)
        .header(
            "Authorization",
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(cookie)
            ),
        )
        .header("X-Proxy-URL", url)
        .json(&req_body)
        .send()
        .await?
        .json::<Value>()
        .await?;

    res.get("result")
        .cloned()
        .ok_or_else(|| "Invalid response".into())
}

async fn lnd_request(method: &str, params: Value) -> Result<Value, Box<dyn Error>> {
    let client = Client::new();
    let url = format!("{LND_URL}/{method}");

    let res = client
        .post(PROXY_URL)
        .header("Grpc-Metadata-macaroon", LND_MACAROON_HEX.unwrap())
        .header("X-Proxy-URL", url)
        .json(&params)
        .send()
        .await?
        .json::<Value>()
        .await?;

    Ok(res)
}

pub async fn generate_address(chain: Chain) -> Result<String, Box<dyn Error>> {
    json_rpc_request(chain, "getnewaddress", json!([]))
        .await?
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "Invalid response".into())
}

pub async fn get_blinding_key(chain: Chain, address: &str) -> Result<String, Box<dyn Error>> {
    let result = json_rpc_request(chain, "dumpblindingkey", json!([address])).await?;
    Ok(result.as_str().unwrap().to_string())
}

pub async fn send_to_address(
    chain: Chain,
    address: &str,
    sat_amount: u64,
) -> Result<String, Box<dyn Error>> {
    let btc_amount = (sat_amount as f64) / 100_000_000.0;
    let params = json!([address, format!("{:.8}", btc_amount)]);
    json_rpc_request(chain, "sendtoaddress", params)
        .await?
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "Invalid response".into())
}

pub async fn generate_invoice_lnd(amount_sat: u64) -> Result<String, Box<dyn Error>> {
    let response = lnd_request("v1/invoices", json!({ "value": amount_sat })).await?;
    response["payment_request"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "Missing payment_request field".into())
}

pub async fn pay_invoice_lnd_inner(invoice: &str) -> Result<(), Box<dyn Error>> {
    lnd_request(
        "v2/router/send",
        json!({ "payment_request": invoice, "timeout_seconds": 1 }),
    )
    .await?;
    Ok(())
}

#[cfg(feature = "ws")]
pub fn start_ws(ws: Arc<BoltzWsApi>) {
    let future = ws.run_ws_loop();

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        tokio::spawn(future);
    }

    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        // In WASM, we can use spawn_local since we don't need Send
        wasm_bindgen_futures::spawn_local(future);
    }
}

pub fn start_pay_invoice_lnd(invoice: String) {
    let task = async move {
        pay_invoice_lnd_inner(&invoice).await.unwrap();
    };

    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    {
        tokio::spawn(task);
    }

    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    {
        wasm_bindgen_futures::spawn_local(async {
            let timeout_future = gloo_timers::future::TimeoutFuture::new(5000);
            let _ = futures::select! {
                _ = task.fuse() => {},
                _ = timeout_future.fuse() => {},
            };
        });
    }
}

/// State of a hold or regular invoice at the LND node that created it, e.g.
/// `OPEN` or `SETTLED`.
pub async fn invoice_state_lnd(payment_hash: &str) -> Result<String, Box<dyn Error>> {
    let client = Client::new();
    let res = client
        .get(PROXY_URL)
        .header("Grpc-Metadata-macaroon", LND_MACAROON_HEX.unwrap())
        .header(
            "X-Proxy-URL",
            format!("{LND_URL}/v1/invoice/{payment_hash}"),
        )
        .send()
        .await?
        .json::<Value>()
        .await?;
    res["state"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| format!("Missing state field: {res}").into())
}

/// Number of HTLCs in flight on the channels of the LND node the tests pay
/// from. While there are any, mining far ahead expires them and makes LND
/// force-close the channel.
pub async fn pending_htlcs_lnd() -> Result<usize, Box<dyn Error>> {
    let client = Client::new();
    let res = client
        .get(PROXY_URL)
        .header("Grpc-Metadata-macaroon", LND_MACAROON_HEX.unwrap())
        .header("X-Proxy-URL", format!("{LND_URL}/v1/channels"))
        .send()
        .await?
        .json::<Value>()
        .await?;
    let channels = res["channels"]
        .as_array()
        .ok_or_else(|| format!("Missing channels field: {res}"))?;
    Ok(channels
        .iter()
        .map(|channel| channel["pending_htlcs"].as_array().map_or(0, Vec::len))
        .sum())
}

/// Confirmed amount the node wallet received at `address`, in satoshis.
pub async fn received_by_address(chain: Chain, address: &str) -> Result<u64, Box<dyn Error>> {
    let result = json_rpc_request(chain, "getreceivedbyaddress", json!([address, 1])).await?;
    let amount = match &result {
        Value::Object(assets) => assets.get("bitcoin").and_then(Value::as_f64),
        other => other.as_f64(),
    }
    .ok_or_else(|| format!("Invalid response: {result}"))?;
    Ok((amount * 100_000_000.0).round() as u64)
}

/// Whether the node sees output `vout` of `txid` as unspent, the mempool
/// included.
pub async fn is_unspent(chain: Chain, txid: &str, vout: u32) -> Result<bool, Box<dyn Error>> {
    let result = json_rpc_request(chain, "gettxout", json!([txid, vout, true])).await?;
    Ok(!result.is_null())
}

/// Confirmations the node counts for transaction `txid`; zero when it is
/// unknown or unconfirmed.
pub async fn confirmations(chain: Chain, txid: &str) -> Result<i64, Box<dyn Error>> {
    let result = json_rpc_request(chain, "getrawtransaction", json!([txid, true])).await?;
    Ok(result["confirmations"].as_i64().unwrap_or(0))
}

/// Index of the output of `txid` that pays `script_pubkey_hex`.
pub async fn output_index(
    chain: Chain,
    txid: &str,
    script_pubkey_hex: &str,
) -> Result<u32, Box<dyn Error>> {
    let result = json_rpc_request(chain, "getrawtransaction", json!([txid, true])).await?;
    result["vout"]
        .as_array()
        .and_then(|outputs| {
            outputs
                .iter()
                .position(|output| output["scriptPubKey"]["hex"] == script_pubkey_hex)
        })
        .map(|index| index as u32)
        .ok_or_else(|| format!("No output of {txid} pays {script_pubkey_hex}").into())
}

pub async fn block_height(chain: Chain) -> Result<u32, Box<dyn Error>> {
    json_rpc_request(chain, "getblockcount", json!([]))
        .await?
        .as_u64()
        .map(|height| height as u32)
        .ok_or_else(|| "Invalid response".into())
}

pub async fn mine_blocks_on(chain: Chain, n_blocks: u64) -> Result<(), Box<dyn Error>> {
    let address = generate_address(chain).await?;
    json_rpc_request(chain, "generatetoaddress", json!([n_blocks, address])).await?;
    Ok(())
}

pub async fn mine_blocks(n_blocks: u64) -> Result<(), Box<dyn Error>> {
    for chain in [
        BitcoinChain::BitcoinRegtest.into(),
        LiquidChain::LiquidRegtest.into(),
    ] {
        let address = generate_address(chain).await?;
        json_rpc_request(chain, "generatetoaddress", json!([n_blocks, address])).await?;
    }
    Ok(())
}
