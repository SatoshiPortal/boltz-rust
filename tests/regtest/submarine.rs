#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
#[cfg(feature = "electrum")]
use boltz_client::network::electrum::{ElectrumBitcoinClient, ElectrumLiquidClient};
#[cfg(feature = "esplora")]
use boltz_client::network::esplora::{EsploraBitcoinClient, EsploraLiquidClient};
use boltz_client::{
    network::Chain,
    swaps::{
        boltz::CreateSubmarineRequest, ChainClient, SwapScript, SwapTransactionParams,
        TransactionOptions,
    },
    util::sleep,
};
use std::sync::Arc;

use crate::regtest::common::*;
use crate::regtest::WAIT_TIME;
use crate::utils;
use bitcoin::{key::rand::thread_rng, secp256k1::Keypair, PublicKey};
use boltz_client::boltz::BoltzWsConfig;
use boltz_client::fees::Fee;
use boltz_client::network::{BitcoinChain, LiquidChain};
use serial_test::serial;

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const BTC_CHAIN: BitcoinChain = BitcoinChain::BitcoinRegtest;
const LIQUID_CHAIN: LiquidChain = LiquidChain::LiquidRegtest;

async fn v2_submarine(chain_client: &ChainClient, underpay: bool, chain: Chain) {
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let our_keys = Keypair::new(&secp, &mut thread_rng());

    let refund_public_key = PublicKey {
        inner: our_keys.public_key(),
        compressed: true,
    };

    // Set a new invoice string and refund address for each test.
    let invoice = utils::generate_invoice_lnd(50_000).await.unwrap();
    let refund_address = utils::generate_address(chain).await.unwrap();

    let boltz_api_v2 = create_boltz_api();
    let ws_api = Arc::new(boltz_api_v2.ws(BoltzWsConfig::default()));
    utils::start_ws(ws_api.clone());

    // If there is MRH send directly to that address
    //    let (bip21_addrs, amount) =
    //         check_for_mrh(&boltz_api_v2, &invoice, chain).unwrap();
    //         log::info!("Found MRH in invoice");
    //         log::info!("Send {} to {}", amount, bip21_addrs);
    //         return;

    // Initiate the swap with Boltz
    let create_swap_req = CreateSubmarineRequest {
        from: chain.to_string(),
        to: "BTC".to_string(),
        invoice: invoice.to_string(),
        refund_public_key,
        pair_hash: None,
        referral_id: None,
        webhook: None,
    };

    let create_swap_response = boltz_api_v2.post_swap_req(&create_swap_req).await.unwrap();

    log::info!("Got Swap Response from Boltz server");

    create_swap_response
        .validate(
            &invoice,
            &refund_public_key,
            chain,
            &submarine_fees(&boltz_api_v2, chain).await,
        )
        .unwrap();
    create_swap_response
        .validate_timeout(chain, tip_height(chain_client, chain).await)
        .unwrap();
    log::info!("VALIDATED RESPONSE!");

    log::debug!("Swap Response: {create_swap_response:?}");

    let swap_script =
        SwapScript::submarine_from_swap_resp(chain, &create_swap_response, refund_public_key)
            .unwrap();
    let swap_id = create_swap_response.id.clone();
    log::debug!("Created Swap Script. : {swap_script:?}");

    let mut rx = ws_api.updates();
    ws_api.subscribe_swap(&swap_id).await.unwrap();

    next_status(&mut rx, "invoice.set").await.unwrap();

    log::info!(
        "Send {} sats to {} address {}",
        create_swap_response.expected_amount,
        chain,
        create_swap_response.address
    );

    let amount = match underpay {
        true => create_swap_response.expected_amount - 1,
        false => create_swap_response.expected_amount,
    };
    utils::send_to_address(chain, &create_swap_response.address, amount)
        .await
        .unwrap();

    if underpay {
        next_status(&mut rx, "transaction.lockupFailed")
            .await
            .unwrap();

        sleep(WAIT_TIME).await;

        // Refund through the wrapper with an extra fixed-amount output. The
        // refund stays cooperative (a script-path refund would need the
        // timelock matured), so Boltz partial-signs the multi-output refund.
        let additional_outputs = vec![(utils::generate_address(chain).await.unwrap(), 700)];
        let absolute_fee = 1000;
        let tx = swap_script
            .construct_refund(SwapTransactionParams {
                keys: our_keys,
                output_address: refund_address.clone(),
                fee: Fee::Absolute(absolute_fee),
                swap_id: swap_id.clone(),
                chain_client,
                boltz_client: &boltz_api_v2,
                options: Some(
                    TransactionOptions::default()
                        .with_additional_outputs(additional_outputs.clone()),
                ),
            })
            .await
            .unwrap();

        assert_multi_output_tx(
            &tx,
            chain,
            false,
            &refund_address,
            &additional_outputs,
            amount,
            absolute_fee,
        )
        .await;

        let txid = chain_client.broadcast_tx(&tx).await.unwrap();
        log::info!("Cooperative Refund Successfully broadcasted: {txid}");
    } else {
        next_status(&mut rx, "transaction.mempool").await.unwrap();
        utils::mine_blocks(1).await.unwrap();

        next_status(&mut rx, "transaction.claim.pending")
            .await
            .unwrap();
        let response = swap_script
            .submarine_cooperative_claim(
                &swap_id,
                &our_keys,
                &create_swap_req.invoice,
                &boltz_api_v2,
            )
            .await
            .unwrap();
        log::debug!("Received claim tx details : {response:?}");

        next_status(&mut rx, "transaction.claimed").await.unwrap();
        log::info!("Successfully completed submarine swap");
    }
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn bitcoin_v2_submarine_electrum() {
    utils::setup_logger();
    let chain_client =
        ChainClient::new().with_bitcoin(ElectrumBitcoinClient::default(BTC_CHAIN, None).unwrap());
    v2_submarine(&chain_client, false, Chain::Bitcoin(BTC_CHAIN)).await;
    v2_submarine(&chain_client, true, Chain::Bitcoin(BTC_CHAIN)).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn bitcoin_v2_submarine_esplora() {
    utils::setup_logger();
    let chain_client =
        ChainClient::new().with_bitcoin(EsploraBitcoinClient::default(BTC_CHAIN, None));
    v2_submarine(&chain_client, false, Chain::Bitcoin(BTC_CHAIN)).await;
    v2_submarine(&chain_client, true, Chain::Bitcoin(BTC_CHAIN)).await;
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn liquid_v2_submarine_electrum() {
    utils::setup_logger();
    let chain_client =
        ChainClient::new().with_liquid(ElectrumLiquidClient::default(LIQUID_CHAIN, None).unwrap());
    v2_submarine(&chain_client, false, Chain::Liquid(LIQUID_CHAIN)).await;
    v2_submarine(&chain_client, true, Chain::Liquid(LIQUID_CHAIN)).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn liquid_v2_submarine_esplora() {
    utils::setup_logger();
    let chain_client =
        ChainClient::new().with_liquid(EsploraLiquidClient::default(LIQUID_CHAIN, None));
    v2_submarine(&chain_client, false, Chain::Liquid(LIQUID_CHAIN)).await;
    v2_submarine(&chain_client, true, Chain::Liquid(LIQUID_CHAIN)).await;
}
