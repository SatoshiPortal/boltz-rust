use boltz_client::swaps::{BtcLikeTransaction, ChainClient};
use boltz_client::util::sleep;
use boltz_client::{
    boltz::{BoltzApiClientV2, ChainFees, ReverseFees, SubmarineFees, SwapStatus, BOLTZ_REGTEST},
    network::{BitcoinChain, Chain, LiquidChain},
};
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::broadcast::Receiver;

pub const BTC_CHAIN: BitcoinChain = BitcoinChain::BitcoinRegtest;
pub const LBTC_CHAIN: LiquidChain = LiquidChain::LiquidRegtest;

// Create default Boltz API client
pub fn create_boltz_api() -> BoltzApiClientV2 {
    BoltzApiClientV2::new(BOLTZ_REGTEST.to_string(), Some(super::BOLTZ_TIMEOUT))
}

/// Fees of the reverse pair paying out on `to`.
pub async fn reverse_fees(boltz_api: &BoltzApiClientV2, to: Chain) -> ReverseFees {
    let pairs = boltz_api.get_reverse_pairs().await.unwrap();
    pairs.btc.get(&to.to_string()).unwrap().fees.clone()
}

/// Fees of the submarine pair funded on `from`.
pub async fn submarine_fees(boltz_api: &BoltzApiClientV2, from: Chain) -> SubmarineFees {
    let pairs = boltz_api.get_submarine_pairs().await.unwrap();
    let pairs = match from {
        Chain::Bitcoin(_) => pairs.btc,
        Chain::Liquid(_) => pairs.lbtc,
    };
    pairs.get("BTC").unwrap().fees.clone()
}

/// Fees of the chain pair from `from` to `to`.
pub async fn chain_fees(boltz_api: &BoltzApiClientV2, from: Chain, to: Chain) -> ChainFees {
    let pairs = boltz_api.get_chain_pairs().await.unwrap();
    let pairs = match from {
        Chain::Bitcoin(_) => pairs.btc,
        Chain::Liquid(_) => pairs.lbtc,
    };
    pairs.get(&to.to_string()).unwrap().fees.clone()
}

#[cfg(feature = "electrum")]
pub fn create_chain_client_electrum() -> ChainClient {
    use boltz_client::network::electrum::{ElectrumBitcoinClient, ElectrumLiquidClient};

    ChainClient::new()
        .with_bitcoin(ElectrumBitcoinClient::default(BTC_CHAIN, None).unwrap())
        .with_liquid(ElectrumLiquidClient::default(LBTC_CHAIN, None).unwrap())
}

#[cfg(feature = "esplora")]
pub fn create_chain_client_esplora() -> ChainClient {
    use boltz_client::network::esplora::{EsploraBitcoinClient, EsploraLiquidClient};

    ChainClient::new()
        .with_bitcoin(EsploraBitcoinClient::default(BTC_CHAIN, None))
        .with_liquid(EsploraLiquidClient::default(LBTC_CHAIN, None))
}

/// Tip height of `chain` as `chain_client` sees it.
pub async fn tip_height(chain_client: &ChainClient, chain: Chain) -> u32 {
    match chain {
        Chain::Bitcoin(_) => {
            chain_client
                .bitcoin_client()
                .unwrap()
                .get_tip_height()
                .await
        }
        Chain::Liquid(_) => chain_client.liquid_client().unwrap().get_tip_height().await,
    }
    .unwrap()
}

/// Assert the multi-output layout of a wrapper-built transaction: the primary
/// output receives the remainder (input - fee - sum of additional outputs) and
/// each additional output pays its fixed amount, in order. On Bitcoin the
/// primary is output 0; on Liquid claims order [primary, additions.., fee] and
/// refunds [fee, primary, additions..]. Liquid outputs are unblinded with the
/// node's blinding keys and checked for value and asset.
pub async fn assert_multi_output_tx(
    tx: &BtcLikeTransaction,
    chain: Chain,
    is_claim: bool,
    primary_address: &str,
    additional: &[(String, u64)],
    input_amount: u64,
    absolute_fee: u64,
) {
    let total_additional: u64 = additional.iter().map(|(_, amount)| amount).sum();
    let expected_primary = input_amount - absolute_fee - total_additional;

    match chain {
        Chain::Bitcoin(_) => {
            let tx = tx.as_bitcoin().unwrap();
            assert_eq!(tx.output.len(), 1 + additional.len());

            let primary_spk = bitcoin::Address::from_str(primary_address)
                .unwrap()
                .assume_checked()
                .script_pubkey();
            assert_eq!(tx.output[0].script_pubkey, primary_spk);
            assert_eq!(tx.output[0].value.to_sat(), expected_primary);

            for (i, (address, amount)) in additional.iter().enumerate() {
                let spk = bitcoin::Address::from_str(address)
                    .unwrap()
                    .assume_checked()
                    .script_pubkey();
                assert_eq!(tx.output[1 + i].script_pubkey, spk);
                assert_eq!(tx.output[1 + i].value.to_sat(), *amount);
            }
        }
        Chain::Liquid(liquid_chain) => {
            let tx = tx.as_liquid().unwrap();
            assert_eq!(tx.output.len(), 2 + additional.len());

            let (fee_index, primary_index, additional_offset) = if is_claim {
                (1 + additional.len(), 0, 1)
            } else {
                (0, 1, 2)
            };
            assert!(tx.output[fee_index].is_fee());
            assert_eq!(tx.output[fee_index].value.explicit().unwrap(), absolute_fee);

            let expected_asset = liquid_chain.bitcoin();
            let primary = unblind_liquid_output(tx, primary_index, chain, primary_address).await;
            assert_eq!(primary.value, expected_primary);
            assert_eq!(primary.asset, expected_asset);

            for (i, (address, amount)) in additional.iter().enumerate() {
                let secrets =
                    unblind_liquid_output(tx, additional_offset + i, chain, address).await;
                assert_eq!(secrets.value, *amount);
                assert_eq!(secrets.asset, expected_asset);
            }
        }
    }
}

/// Check the output at `index` pays `address` and unblind it with the node
/// wallet's blinding key.
async fn unblind_liquid_output(
    tx: &elements::Transaction,
    index: usize,
    chain: Chain,
    address: &str,
) -> elements::TxOutSecrets {
    let addr = elements::Address::from_str(address).unwrap();
    assert_eq!(tx.output[index].script_pubkey, addr.script_pubkey());

    let blinding_key = crate::utils::get_blinding_key(chain, address)
        .await
        .unwrap();
    let blinding_sk = elements::secp256k1_zkp::SecretKey::from_str(&blinding_key).unwrap();
    tx.output[index]
        .unblind(&elements::secp256k1_zkp::Secp256k1::new(), blinding_sk)
        .unwrap()
}

pub async fn next_status(
    updates: &mut Receiver<SwapStatus>,
    expected_status: &str,
) -> Result<boltz_client::boltz::SwapStatus, anyhow::Error> {
    tokio::select! {
        result = async {
            loop {
                let update = updates.recv().await?;
                log::info!("Waiting for status: {}", update.status);
                if update.status == expected_status {
                    return Ok(update);
                }
            }
        } => result,
        _ = sleep(Duration::from_secs(10)) => {
            Err(anyhow::anyhow!("Timeout waiting for status: {expected_status}"))
        }
    }
}

/// Waits until swap `swap_id` reports one of `expected`, skipping every other
/// status and the updates of other swaps on the same socket.
pub async fn wait_for_status(
    updates: &mut Receiver<SwapStatus>,
    swap_id: &str,
    expected: &[&str],
) -> SwapStatus {
    let mut seen = Vec::new();
    let found = tokio::select! {
        result = async {
            loop {
                let update = updates.recv().await.unwrap();
                if update.id != swap_id {
                    continue;
                }
                log::info!("Swap {swap_id}: {}", update.status);
                if expected.contains(&update.status.as_str()) {
                    return update;
                }
                seen.push(update.status);
            }
        } => Some(result),
        _ = sleep(Duration::from_secs(40)) => None,
    };
    match found {
        Some(update) => update,
        None => panic!("Swap {swap_id} did not reach {expected:?}, saw {seen:?}"),
    }
}
