//! Real swap flows through `SubmarineSwap`, `ReverseSwap` and `ChainSwap`
//! against the Boltz regtest stack.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use bitcoin::key::rand::{thread_rng, RngCore};
use bitcoin::secp256k1::{Keypair, SecretKey};
use bitcoin::PublicKey;
use boltz_client::boltz::{
    BoltzApiClientV2, BoltzWsApi, BoltzWsConfig, ChainFees, CreateChainRequest,
    CreateReverseRequest, CreateSubmarineRequest, SwapRestoreResponse, SwapRestoreType, SwapStatus,
};
use boltz_client::error::Error;
use boltz_client::fees::Fee;
use boltz_client::network::{Chain, Network};
use boltz_client::swaps::magic_routing::{check_for_mrh, sign_address};
use boltz_client::swaps::{
    BtcLikeTransaction, ChainClaimParams, ChainClient, ChainSwap, ClaimParams, RefundParams,
    ReverseSwap, SubmarineSwap, TransactionOptions, VerifiedLockup, ZeroConfGuard,
};
use boltz_client::util::secrets::{Preimage, SwapMasterKey};
use boltz_client::util::{setup_logger, sleep};
use boltz_client::{Bolt11Invoice, Secp256k1};
use serial_test::serial;
use tokio::sync::broadcast::Receiver;

use crate::regtest::common::*;
use crate::utils;

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

const FEE_SAT: u64 = 1_000;
const BITCOIN: Chain = Chain::Bitcoin(BTC_CHAIN);
const LIQUID: Chain = Chain::Liquid(LBTC_CHAIN);

struct Stack {
    boltz: BoltzApiClientV2,
    ws: Arc<BoltzWsApi>,
    chain_client: ChainClient,
}

impl Stack {
    fn new(chain_client: ChainClient) -> Self {
        setup_logger();
        let boltz = create_boltz_api();
        let ws = Arc::new(boltz.ws(BoltzWsConfig::default()));
        utils::start_ws(ws.clone());
        Self {
            boltz,
            ws,
            chain_client,
        }
    }

    async fn watch(&self, swap_id: &str) -> Receiver<SwapStatus> {
        let updates = self.ws.updates();
        self.ws.subscribe_swap(swap_id).await.unwrap();
        updates
    }
}

fn new_keys() -> (Keypair, PublicKey) {
    let keys = Keypair::new(&Secp256k1::new(), &mut thread_rng());
    (keys, PublicKey::new(keys.public_key()))
}

fn other_chain(chain: Chain) -> Chain {
    match chain {
        Chain::Bitcoin(_) => LIQUID,
        Chain::Liquid(_) => BITCOIN,
    }
}

fn zero_conf_on(chain: Chain) -> ZeroConfGuard {
    ZeroConfGuard {
        bitcoin: matches!(chain, Chain::Bitcoin(_)),
        liquid: matches!(chain, Chain::Liquid(_)),
    }
}

fn not_yet_indexed(error: &Error) -> bool {
    matches!(error, Error::LockupNotConfirmed | Error::LockupNotVisible)
}

/// The chain client's indexer trails the node, so a lockup Boltz already
/// announced can take a moment to show up. Retries only on the errors that
/// mean "not there yet".
macro_rules! when_indexed {
    ($lockup:expr) => {{
        let mut attempts = 0;
        loop {
            match $lockup.await {
                Err(error) if not_yet_indexed(&error) && attempts < 40 => {
                    attempts += 1;
                    sleep(Duration::from_millis(500)).await;
                }
                result => break result,
            }
        }
    }};
}

/// Waits until the test's own chain client, whose indexer trails the node,
/// sees an output at `address`.
async fn wait_until_indexed(stack: &Stack, chain: Chain, address: &str) {
    for _ in 0..60 {
        let visible = match chain {
            Chain::Bitcoin(_) => {
                let address = bitcoin::Address::from_str(address)
                    .unwrap()
                    .assume_checked();
                stack
                    .chain_client
                    .bitcoin_client()
                    .unwrap()
                    .get_address_utxos(&address)
                    .await
                    .is_ok_and(|utxos| !utxos.is_empty())
            }
            Chain::Liquid(_) => {
                let address = elements::Address::from_str(address).unwrap();
                stack
                    .chain_client
                    .liquid_client()
                    .unwrap()
                    .get_address_utxo(&address)
                    .await
                    .is_ok_and(|utxo| utxo.is_some())
            }
        };
        if visible {
            return;
        }
        sleep(Duration::from_millis(500)).await;
    }
    panic!("Chain client never saw an output at {address}");
}

fn input_outpoints(tx: &BtcLikeTransaction) -> Vec<(String, u32)> {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx
            .input
            .iter()
            .map(|input| {
                (
                    input.previous_output.txid.to_string(),
                    input.previous_output.vout,
                )
            })
            .collect(),
        BtcLikeTransaction::Liquid(tx) => tx
            .input
            .iter()
            .map(|input| {
                (
                    input.previous_output.txid.to_string(),
                    input.previous_output.vout,
                )
            })
            .collect(),
    }
}

fn txid(tx: &BtcLikeTransaction) -> String {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.compute_txid().to_string(),
        BtcLikeTransaction::Liquid(tx) => tx.txid().to_string(),
    }
}

fn witness_len(tx: &BtcLikeTransaction) -> usize {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.input[0].witness.len(),
        BtcLikeTransaction::Liquid(tx) => tx.input[0].witness.script_witness.len(),
    }
}

const KEY_PATH_WITNESS: usize = 1;
const CLAIM_SCRIPT_WITNESS: usize = 4;
const REFUND_SCRIPT_WITNESS: usize = 3;

/// Mines the transaction and checks what the node holds afterwards: the
/// transaction is confirmed, its inputs are spent, and the wallet received
/// exactly `input_sat - FEE_SAT` at `destination`.
async fn assert_confirmed_payout(
    chain: Chain,
    tx: &BtcLikeTransaction,
    is_claim: bool,
    destination: &str,
    input_sat: u64,
) {
    assert_multi_output_tx(tx, chain, is_claim, destination, &[], input_sat, FEE_SAT).await;
    utils::mine_blocks(1).await.unwrap();

    assert!(utils::confirmations(chain, &txid(tx)).await.unwrap() >= 1);
    for (lockup_txid, vout) in input_outpoints(tx) {
        assert!(!utils::is_unspent(chain, &lockup_txid, vout).await.unwrap());
    }
    assert_eq!(
        utils::received_by_address(chain, destination)
            .await
            .unwrap(),
        input_sat - FEE_SAT
    );
}

/// Whether the chain client counts the lockup at `address` as unspent, the
/// mempool included.
async fn sees_unspent(stack: &Stack, address: &str, lockup: &VerifiedLockup) -> bool {
    match bitcoin::Address::from_str(address) {
        Ok(address) => {
            let outpoint = bitcoin::OutPoint::new(lockup.txid().parse().unwrap(), lockup.vout());
            let client = stack.chain_client.bitcoin_client().unwrap();
            client
                .is_unspent(&address.assume_checked(), outpoint)
                .await
                .unwrap()
        }
        Err(_) => {
            let address = elements::Address::from_str(address).unwrap();
            let outpoint = elements::OutPoint::new(lockup.txid().parse().unwrap(), lockup.vout());
            let client = stack.chain_client.liquid_client().unwrap();
            client.is_unspent(&address, outpoint).await.unwrap()
        }
    }
}

/// Waits until the chain client counts a spend of the lockup that no block
/// holds yet.
async fn wait_until_spend_is_seen(stack: &Stack, address: &str, lockup: &VerifiedLockup) {
    for _ in 0..60 {
        if !sees_unspent(stack, address, lockup).await {
            return;
        }
        sleep(Duration::from_millis(500)).await;
    }
    panic!("Chain client never saw the unconfirmed spend at {address}");
}

async fn assert_lockup_unspent(chain: Chain, lockup: &VerifiedLockup) {
    assert!(utils::is_unspent(chain, &lockup.txid(), lockup.vout())
        .await
        .unwrap());
}

struct Reverse {
    swap: ReverseSwap,
    keys: Keypair,
    preimage: Preimage,
    onchain_amount: u64,
    updates: Receiver<SwapStatus>,
}

impl Reverse {
    /// Creates a reverse swap through the handle, pays its invoice from LND
    /// and returns once Boltz's lockup is in the mempool.
    async fn paid(stack: &Stack, chain: Chain) -> Self {
        let (keys, claim_public_key) = new_keys();
        Self::paid_with(stack, chain, keys, claim_public_key, Preimage::random()).await
    }

    async fn paid_with(
        stack: &Stack,
        chain: Chain,
        keys: Keypair,
        claim_public_key: PublicKey,
        preimage: Preimage,
    ) -> Self {
        let request = CreateReverseRequest {
            from: "BTC".to_string(),
            to: chain.to_string(),
            claim_public_key,
            invoice: None,
            invoice_amount: Some(100_000),
            preimage_hash: Some(preimage.sha256),
            description: None,
            description_hash: None,
            address: None,
            address_signature: None,
            referral_id: None,
            webhook: None,
        };
        let fees = reverse_fees(&stack.boltz, chain).await;
        let swap =
            ReverseSwap::create(&stack.boltz, &stack.chain_client, request, &fees, &preimage)
                .await
                .unwrap();
        let onchain_amount = swap.response().unwrap().onchain_amount;

        let mut updates = stack.watch(swap.id()).await;
        wait_for_status(&mut updates, swap.id(), &["swap.created"]).await;
        utils::start_pay_invoice_lnd(swap.invoice().unwrap().to_string());
        wait_for_status(&mut updates, swap.id(), &["transaction.mempool"]).await;

        Self {
            swap,
            keys,
            preimage,
            onchain_amount,
            updates,
        }
    }

    async fn confirm_lockup(&mut self) {
        utils::mine_blocks(1).await.unwrap();
        wait_for_status(
            &mut self.updates,
            self.swap.id(),
            &["transaction.confirmed"],
        )
        .await;
    }

    async fn verify(
        &self,
        stack: &Stack,
        expected_amount_sat: u64,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        when_indexed!(self.swap.verify_server_lockup(
            &stack.chain_client,
            expected_amount_sat,
            options
        ))
    }

    /// Claims, broadcasts, waits for Boltz to settle the invoice and checks
    /// the payout on chain.
    async fn claim_and_settle(
        &mut self,
        stack: &Stack,
        chain: Chain,
        lockup: &VerifiedLockup,
        options: &TransactionOptions,
        expected_witness: usize,
    ) {
        let destination = utils::generate_address(chain).await.unwrap();
        let tx = self
            .swap
            .claim(
                lockup,
                ClaimParams {
                    keys: &self.keys,
                    preimage: &self.preimage,
                    destination: &destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options,
                },
                &stack.chain_client,
                &stack.boltz,
            )
            .await
            .unwrap();
        assert_eq!(witness_len(&tx), expected_witness);

        let address = self.swap.response().unwrap().lockup_address.clone();
        assert!(sees_unspent(stack, &address, lockup).await);
        stack.chain_client.broadcast_tx(&tx).await.unwrap();
        wait_until_spend_is_seen(stack, &address, lockup).await;
        assert_eq!(utils::confirmations(chain, &txid(&tx)).await.unwrap(), 0);
        wait_for_status(&mut self.updates, self.swap.id(), &["invoice.settled"]).await;
        assert_confirmed_payout(chain, &tx, true, &destination, lockup.amount_sat()).await;
    }
}

async fn reverse_confirmed_cooperative(stack: &Stack, chain: Chain) {
    let mut reverse = Reverse::paid(stack, chain).await;
    reverse.confirm_lockup().await;
    let options = TransactionOptions::default();

    let lockup = reverse
        .verify(stack, reverse.onchain_amount, &options)
        .await
        .unwrap();
    assert!(lockup.confirmed());
    assert_eq!(lockup.amount_sat(), reverse.onchain_amount);

    reverse
        .claim_and_settle(stack, chain, &lockup, &options, KEY_PATH_WITNESS)
        .await;
}

async fn reverse_zero_conf(stack: &Stack, chain: Chain) {
    let mut reverse = Reverse::paid(stack, chain).await;
    let own_chain = TransactionOptions::default().with_zero_conf(zero_conf_on(chain));
    let other_chain_only =
        TransactionOptions::default().with_zero_conf(zero_conf_on(other_chain(chain)));

    let lockup = reverse
        .verify(stack, reverse.onchain_amount, &own_chain)
        .await
        .unwrap();
    assert!(!lockup.confirmed());

    for options in [TransactionOptions::default(), other_chain_only] {
        let error = reverse
            .swap
            .verify_server_lockup(&stack.chain_client, reverse.onchain_amount, &options)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::LockupNotConfirmed), "{error:?}");

        let destination = utils::generate_address(chain).await.unwrap();
        let error = reverse
            .swap
            .claim(
                &lockup,
                ClaimParams {
                    keys: &reverse.keys,
                    preimage: &reverse.preimage,
                    destination: &destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &options,
                },
                &stack.chain_client,
                &stack.boltz,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::LockupNotConfirmed), "{error:?}");
    }
    assert_lockup_unspent(chain, &lockup).await;

    reverse
        .claim_and_settle(stack, chain, &lockup, &own_chain, KEY_PATH_WITNESS)
        .await;
}

async fn reverse_script_path(stack: &Stack, chain: Chain) {
    let mut reverse = Reverse::paid(stack, chain).await;
    reverse.confirm_lockup().await;
    let options = TransactionOptions::default().with_cooperative(false);

    let lockup = reverse
        .verify(stack, reverse.onchain_amount, &options)
        .await
        .unwrap();
    reverse
        .claim_and_settle(stack, chain, &lockup, &options, CLAIM_SCRIPT_WITNESS)
        .await;
}

/// A claimed lockup is listed as spent with the claim as its spender, and
/// once the claim is in a block the lockup check answers `LockupSpent`
/// where it used to answer the retryable "not there yet".
async fn reverse_claimed_lockup_reads_spent(stack: &Stack, chain: Chain) {
    let mut reverse = Reverse::paid(stack, chain).await;
    reverse.confirm_lockup().await;
    let options = TransactionOptions::default().with_cooperative(false);
    let lockup = reverse
        .verify(stack, reverse.onchain_amount, &options)
        .await
        .unwrap();
    assert!(reverse
        .swap
        .spent_outputs(&stack.chain_client)
        .await
        .unwrap()
        .is_empty());

    let destination = utils::generate_address(chain).await.unwrap();
    let tx = reverse
        .swap
        .claim(
            &lockup,
            ClaimParams {
                keys: &reverse.keys,
                preimage: &reverse.preimage,
                destination: &destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            },
            &stack.chain_client,
            &stack.boltz,
        )
        .await
        .unwrap();
    let address = reverse.swap.response().unwrap().lockup_address.clone();
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_until_spend_is_seen(stack, &address, &lockup).await;

    let mut spent = Vec::new();
    for _ in 0..60 {
        spent = reverse
            .swap
            .spent_outputs(&stack.chain_client)
            .await
            .unwrap();
        if !spent.is_empty() {
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(spent.len(), 1, "Chain client never listed the claim");

    assert_eq!(spent[0].txid(), lockup.txid());
    assert_eq!(spent[0].vout(), lockup.vout());
    assert_eq!(spent[0].amount_sat(), Some(reverse.onchain_amount));
    assert_eq!(spent[0].spending_txid(), txid(&tx));
    assert!(!spent[0].spend_confirmed());
    assert_eq!(spent[0].spend_height(), None);
    let unconfirmed_spend = reverse
        .swap
        .verify_server_lockup(
            &stack.chain_client,
            reverse.onchain_amount,
            &TransactionOptions::default(),
        )
        .await;
    assert!(
        !matches!(unconfirmed_spend, Err(Error::LockupSpent)),
        "{unconfirmed_spend:?}"
    );

    wait_for_status(
        &mut reverse.updates,
        reverse.swap.id(),
        &["invoice.settled"],
    )
    .await;
    utils::mine_blocks(1).await.unwrap();
    let mut confirmed = false;
    for _ in 0..60 {
        let spent = reverse
            .swap
            .spent_outputs(&stack.chain_client)
            .await
            .unwrap();
        if spent.first().is_some_and(|output| output.spend_confirmed()) {
            assert_eq!(spent.len(), 1);
            assert_eq!(spent[0].spending_txid(), txid(&tx));
            assert!(spent[0].spend_height().is_some_and(|height| height > 0));
            confirmed = true;
            break;
        }
        sleep(Duration::from_millis(500)).await;
    }
    assert!(confirmed, "Chain client never saw the claim in a block");

    for options in [
        TransactionOptions::default(),
        TransactionOptions::default().with_zero_conf(zero_conf_on(chain)),
    ] {
        let err = reverse
            .swap
            .verify_server_lockup(&stack.chain_client, reverse.onchain_amount, &options)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::LockupSpent), "{err:?}");
        let larger = reverse
            .swap
            .verify_server_lockup(&stack.chain_client, reverse.onchain_amount + 1, &options)
            .await
            .unwrap_err();
        assert!(not_yet_indexed(&larger), "{larger:?}");
    }
}

async fn reverse_underpaid_expectation(stack: &Stack, chain: Chain) {
    let mut reverse = Reverse::paid(stack, chain).await;
    reverse.confirm_lockup().await;
    let options = TransactionOptions::default();

    let lockup = reverse
        .verify(stack, reverse.onchain_amount, &options)
        .await
        .unwrap();
    let error = reverse
        .swap
        .verify_server_lockup(&stack.chain_client, reverse.onchain_amount + 1, &options)
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .starts_with("Lockup amount is below the expected amount"),
        "{error:?}"
    );
    assert_lockup_unspent(chain, &lockup).await;
    assert_eq!(
        stack
            .boltz
            .get_swap(reverse.swap.id())
            .await
            .unwrap()
            .status,
        "transaction.confirmed"
    );

    reverse
        .claim_and_settle(stack, chain, &lockup, &options, KEY_PATH_WITNESS)
        .await;
}

async fn reverse_foreign_lockup(stack: &Stack, chain: Chain) {
    let mut first = Reverse::paid(stack, chain).await;
    let mut second = Reverse::paid(stack, chain).await;
    utils::mine_blocks(1).await.unwrap();
    wait_for_status(
        &mut first.updates,
        first.swap.id(),
        &["transaction.confirmed"],
    )
    .await;
    wait_for_status(
        &mut second.updates,
        second.swap.id(),
        &["transaction.confirmed"],
    )
    .await;
    let options = TransactionOptions::default();

    let first_lockup = first
        .verify(stack, first.onchain_amount, &options)
        .await
        .unwrap();
    let second_lockup = second
        .verify(stack, second.onchain_amount, &options)
        .await
        .unwrap();

    let destination = utils::generate_address(chain).await.unwrap();
    let error = second
        .swap
        .claim(
            &first_lockup,
            ClaimParams {
                keys: &second.keys,
                preimage: &second.preimage,
                destination: &destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            },
            &stack.chain_client,
            &stack.boltz,
        )
        .await
        .unwrap_err();
    assert!(
        error.message().starts_with("Lockup was verified for swap"),
        "{error:?}"
    );
    for (reverse, lockup) in [(&first, &first_lockup), (&second, &second_lockup)] {
        assert_lockup_unspent(chain, lockup).await;
        assert_eq!(
            stack
                .boltz
                .get_swap(reverse.swap.id())
                .await
                .unwrap()
                .status,
            "transaction.confirmed"
        );
    }

    first
        .claim_and_settle(stack, chain, &first_lockup, &options, KEY_PATH_WITNESS)
        .await;
    second
        .claim_and_settle(stack, chain, &second_lockup, &options, KEY_PATH_WITNESS)
        .await;
}

fn script_pubkey_hex(chain: Chain, address: &str) -> String {
    match chain {
        Chain::Bitcoin(_) => bitcoin::Address::from_str(address)
            .unwrap()
            .assume_checked()
            .script_pubkey()
            .to_hex_string(),
        Chain::Liquid(_) => {
            use boltz_client::DisplayHex;
            elements::Address::from_str(address)
                .unwrap()
                .script_pubkey()
                .as_bytes()
                .to_lower_hex_string()
        }
    }
}

struct Submarine {
    swap: SubmarineSwap,
    keys: Keypair,
    invoice: String,
    chain: Chain,
    updates: Receiver<SwapStatus>,
}

impl Submarine {
    /// Creates a submarine swap through the handle for a fresh LND invoice.
    async fn created(stack: &Stack, chain: Chain) -> Self {
        let (keys, refund_public_key) = new_keys();
        Self::created_with(stack, chain, keys, refund_public_key).await
    }

    async fn created_with(
        stack: &Stack,
        chain: Chain,
        keys: Keypair,
        refund_public_key: PublicKey,
    ) -> Self {
        let invoice = utils::generate_invoice_lnd(50_000).await.unwrap();
        let request = CreateSubmarineRequest {
            from: chain.to_string(),
            to: "BTC".to_string(),
            invoice: invoice.clone(),
            refund_public_key,
            pair_hash: None,
            referral_id: None,
            webhook: None,
        };
        let fees = submarine_fees(&stack.boltz, chain).await;
        let swap = SubmarineSwap::create(&stack.boltz, &stack.chain_client, request, &fees)
            .await
            .unwrap();

        let mut updates = stack.watch(swap.id()).await;
        wait_for_status(&mut updates, swap.id(), &["invoice.set"]).await;
        Self {
            swap,
            keys,
            invoice,
            chain,
            updates,
        }
    }

    /// Pays `amount_sat` to the validated lockup address and returns the
    /// lockup outpoint.
    async fn fund(&self, amount_sat: u64) -> (String, u32) {
        let address = self.swap.address().unwrap();
        let lockup_txid = utils::send_to_address(self.chain, address, amount_sat)
            .await
            .unwrap();
        let vout = utils::output_index(
            self.chain,
            &lockup_txid,
            &script_pubkey_hex(self.chain, address),
        )
        .await
        .unwrap();
        (lockup_txid, vout)
    }

    /// Underpays the lockup by one satoshi, so Boltz fails the swap and never
    /// pays the invoice. Returns the amount locked.
    async fn fund_failing(&mut self, stack: &Stack) -> u64 {
        let amount = self.swap.expected_amount().unwrap() - 1;
        self.fund(amount).await;
        wait_for_status(
            &mut self.updates,
            self.swap.id(),
            &["transaction.lockupFailed"],
        )
        .await;
        wait_until_indexed(stack, self.chain, self.swap.address().unwrap()).await;
        amount
    }

    async fn refund(
        &self,
        stack: &Stack,
        destination: &str,
        options: &TransactionOptions,
    ) -> Result<BtcLikeTransaction, Error> {
        self.swap
            .refund(
                RefundParams {
                    keys: &self.keys,
                    destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options,
                },
                &stack.chain_client,
                &stack.boltz,
            )
            .await
    }
}

async fn submarine_cooperative_claim(stack: &Stack, chain: Chain) {
    let mut submarine = Submarine::created(stack, chain).await;
    let payment_hash = Bolt11Invoice::from_str(&submarine.invoice)
        .unwrap()
        .payment_hash()
        .to_string();
    assert_eq!(
        utils::invoice_state_lnd(&payment_hash).await.unwrap(),
        "OPEN"
    );

    let expected_amount = submarine.swap.expected_amount().unwrap();
    let (lockup_txid, vout) = submarine.fund(expected_amount).await;
    wait_for_status(
        &mut submarine.updates,
        submarine.swap.id(),
        &["transaction.mempool"],
    )
    .await;
    utils::mine_blocks(1).await.unwrap();
    wait_for_status(
        &mut submarine.updates,
        submarine.swap.id(),
        &["transaction.claim.pending"],
    )
    .await;
    assert!(utils::is_unspent(chain, &lockup_txid, vout).await.unwrap());

    submarine
        .swap
        .cooperative_claim(&submarine.keys, &submarine.invoice, &stack.boltz)
        .await
        .unwrap();
    wait_for_status(
        &mut submarine.updates,
        submarine.swap.id(),
        &["transaction.claimed"],
    )
    .await;

    assert_eq!(
        utils::invoice_state_lnd(&payment_hash).await.unwrap(),
        "SETTLED"
    );
    assert!(!utils::is_unspent(chain, &lockup_txid, vout).await.unwrap());
}

async fn submarine_cooperative_refund(stack: &Stack, chain: Chain) {
    let mut submarine = Submarine::created(stack, chain).await;
    let locked = submarine.fund_failing(stack).await;
    let destination = utils::generate_address(chain).await.unwrap();

    let tx = submarine
        .refund(stack, &destination, &TransactionOptions::default())
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    assert_confirmed_payout(chain, &tx, false, &destination, locked).await;
}

/// A script-path refund carries the timelock of the swap, so the chain does
/// not accept it before the timeout. Until then a failed swap is refunded
/// together with Boltz.
async fn submarine_script_path_refund_not_final(stack: &Stack, chain: Chain) {
    let mut submarine = Submarine::created(stack, chain).await;
    let timeout = submarine.swap.response().unwrap().timeout_block_height as u32;
    let locked = submarine.fund_failing(stack).await;
    let destination = utils::generate_address(chain).await.unwrap();
    let script_path = TransactionOptions::default().with_cooperative(false);

    let tx = submarine
        .refund(stack, &destination, &script_path)
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), REFUND_SCRIPT_WITNESS);
    assert!(utils::block_height(chain).await.unwrap() < timeout);
    let error = stack.chain_client.broadcast_tx(&tx).await.unwrap_err();
    assert!(error.message().contains("non-final"), "{error:?}");
    for (lockup_txid, vout) in input_outpoints(&tx) {
        assert!(utils::is_unspent(chain, &lockup_txid, vout).await.unwrap());
    }

    let tx = submarine
        .refund(stack, &destination, &TransactionOptions::default())
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    assert_confirmed_payout(chain, &tx, false, &destination, locked).await;
}

struct ChainFlow {
    swap: ChainSwap,
    claim_keys: Keypair,
    refund_keys: Keypair,
    preimage: Preimage,
    from: Chain,
    fees: ChainFees,
    updates: Receiver<SwapStatus>,
}

impl ChainFlow {
    /// Creates a chain swap through the handle, with the user's lockup amount
    /// or without amounts.
    async fn created(stack: &Stack, from: Chain, to: Chain, user_lock_amount: Option<u64>) -> Self {
        let (claim_keys, claim_public_key) = new_keys();
        let (refund_keys, refund_public_key) = new_keys();
        let preimage = Preimage::random();
        Self::created_with(
            stack,
            from,
            to,
            user_lock_amount,
            (claim_keys, claim_public_key),
            (refund_keys, refund_public_key),
            preimage,
        )
        .await
    }

    async fn created_with(
        stack: &Stack,
        from: Chain,
        to: Chain,
        user_lock_amount: Option<u64>,
        (claim_keys, claim_public_key): (Keypair, PublicKey),
        (refund_keys, refund_public_key): (Keypair, PublicKey),
        preimage: Preimage,
    ) -> Self {
        let request = CreateChainRequest {
            from: from.to_string(),
            to: to.to_string(),
            preimage_hash: preimage.sha256,
            claim_public_key: Some(claim_public_key),
            refund_public_key: Some(refund_public_key),
            user_lock_amount,
            server_lock_amount: None,
            pair_hash: None,
            referral_id: None,
            webhook: None,
        };
        let fees = chain_fees(&stack.boltz, from, to).await;
        let swap = ChainSwap::create(&stack.boltz, &stack.chain_client, request, &fees)
            .await
            .unwrap();

        let mut updates = stack.watch(swap.id()).await;
        wait_for_status(&mut updates, swap.id(), &["swap.created"]).await;
        Self {
            swap,
            claim_keys,
            refund_keys,
            preimage,
            from,
            fees,
            updates,
        }
    }

    fn lockup_address(&self) -> String {
        self.swap
            .response()
            .unwrap()
            .lockup_details
            .lockup_address
            .clone()
    }

    /// Pays `amount_sat` to the validated lockup address and returns the
    /// lockup outpoint.
    async fn fund(&self, amount_sat: u64) -> (String, u32) {
        let address = self.lockup_address();
        let lockup_txid = utils::send_to_address(self.from, &address, amount_sat)
            .await
            .unwrap();
        let vout = utils::output_index(
            self.from,
            &lockup_txid,
            &script_pubkey_hex(self.from, &address),
        )
        .await
        .unwrap();
        (lockup_txid, vout)
    }

    /// Mines the user's lockup and Boltz's, and returns once Boltz reports
    /// its lockup confirmed.
    async fn confirm_both_lockups(&mut self) {
        utils::mine_blocks(1).await.unwrap();
        wait_for_status(
            &mut self.updates,
            self.swap.id(),
            &["transaction.server.mempool"],
        )
        .await;
        utils::mine_blocks(1).await.unwrap();
        wait_for_status(
            &mut self.updates,
            self.swap.id(),
            &["transaction.server.confirmed"],
        )
        .await;
    }

    async fn verify(
        &self,
        stack: &Stack,
        expected_amount_sat: u64,
        options: &TransactionOptions,
    ) -> Result<VerifiedLockup, Error> {
        when_indexed!(self.swap.verify_server_lockup(
            &stack.chain_client,
            expected_amount_sat,
            options
        ))
    }

    /// Accepts Boltz's quote through the handle, which checks it against the
    /// lockup the test's own chain client sees.
    async fn accept_quote(&self, stack: &Stack) -> Result<u64, Error> {
        when_indexed!(self
            .swap
            .accept_quote(&stack.boltz, &stack.chain_client, &self.fees))
    }

    async fn claim(
        &self,
        stack: &Stack,
        lockup: &VerifiedLockup,
        refund_keys: Option<&Keypair>,
        destination: &str,
        options: &TransactionOptions,
    ) -> Result<BtcLikeTransaction, Error> {
        self.swap
            .claim(
                lockup,
                ChainClaimParams {
                    claim_keys: &self.claim_keys,
                    refund_keys,
                    preimage: &self.preimage,
                    destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options,
                },
                &stack.chain_client,
                &stack.boltz,
            )
            .await
    }
}

async fn chain_cooperative_claim(stack: &Stack, from: Chain, to: Chain) {
    let mut chain = ChainFlow::created(stack, from, to, Some(50_000)).await;
    let response = chain.swap.response().unwrap().clone();
    let user_lockup = chain.fund(response.lockup_details.amount).await;
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.mempool"],
    )
    .await;
    chain.confirm_both_lockups().await;
    let options = TransactionOptions::default();

    let lockup = chain
        .verify(stack, response.claim_details.amount, &options)
        .await
        .unwrap();
    assert_eq!(lockup.amount_sat(), response.claim_details.amount);
    assert!(utils::is_unspent(from, &user_lockup.0, user_lockup.1)
        .await
        .unwrap());

    let destination = utils::generate_address(to).await.unwrap();
    let tx = chain
        .claim(
            stack,
            &lockup,
            Some(&chain.refund_keys),
            &destination,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.claimed"],
    )
    .await;

    assert_confirmed_payout(to, &tx, true, &destination, lockup.amount_sat()).await;
    assert!(!utils::is_unspent(from, &user_lockup.0, user_lockup.1)
        .await
        .unwrap());
}

async fn chain_script_path_claim(stack: &Stack, from: Chain, to: Chain) {
    let mut chain = ChainFlow::created(stack, from, to, Some(50_000)).await;
    let response = chain.swap.response().unwrap().clone();
    chain.fund(response.lockup_details.amount).await;
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.mempool"],
    )
    .await;
    chain.confirm_both_lockups().await;
    let cooperative = TransactionOptions::default();
    let script_path = TransactionOptions::default().with_cooperative(false);

    let lockup = chain
        .verify(stack, response.claim_details.amount, &script_path)
        .await
        .unwrap();
    let destination = utils::generate_address(to).await.unwrap();

    let error = chain
        .claim(stack, &lockup, None, &destination, &cooperative)
        .await
        .unwrap_err();
    assert_eq!(
        error.message(),
        "Refund keys are needed to claim this chain swap cooperatively"
    );
    assert_lockup_unspent(to, &lockup).await;

    let tx = chain
        .claim(stack, &lockup, None, &destination, &script_path)
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), CLAIM_SCRIPT_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.claim.pending", "transaction.claimed"],
    )
    .await;
    assert_confirmed_payout(to, &tx, true, &destination, lockup.amount_sat()).await;
}

async fn chain_refund(stack: &Stack, from: Chain, to: Chain) {
    let mut chain = ChainFlow::created(stack, from, to, Some(50_000)).await;
    let locked = chain.swap.response().unwrap().lockup_details.amount / 2;
    chain.fund(locked).await;
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.lockupFailed"],
    )
    .await;
    wait_until_indexed(stack, from, &chain.lockup_address()).await;

    let destination = utils::generate_address(from).await.unwrap();
    let tx = chain
        .swap
        .refund(
            RefundParams {
                keys: &chain.refund_keys,
                destination: &destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &TransactionOptions::default(),
            },
            &stack.chain_client,
            &stack.boltz,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    assert_confirmed_payout(from, &tx, false, &destination, locked).await;
}

/// Others pay the swap address too, with small outputs the swap's blinding
/// key unblinds: Boltz knows the address and that key from the moment the swap
/// is created. The lockup stays the lockup: the refund spends it whether it
/// came first or not, and the quote is measured against it. Boltz quotes for
/// the first output at the address, so only a lockup that came first has a
/// quote to accept.
async fn chain_lockup_among_other_outputs(stack: &Stack, to: Chain) {
    let locked = 60_000;
    for amounts in [[locked, 2_000, 3_000], [2_000, locked, 3_000]] {
        let mut chain = ChainFlow::created(stack, LIQUID, to, None).await;
        let mut outputs = Vec::new();
        for amount in amounts {
            outputs.push(chain.fund(amount).await);
            utils::mine_blocks(1).await.unwrap();
        }
        let lockup_index = amounts.iter().position(|amount| *amount == locked).unwrap();
        let lockup = outputs[lockup_index].clone();
        let status = wait_for_status(
            &mut chain.updates,
            chain.swap.id(),
            &["transaction.lockupFailed"],
        )
        .await;
        let failure = status.failure_details.unwrap();
        assert_eq!((failure.expected, failure.actual), (0, amounts[0]));

        let address = elements::Address::from_str(&chain.lockup_address()).unwrap();
        let liquid_client = stack.chain_client.liquid_client().unwrap();
        let mut seen = Vec::new();
        for _ in 0..60 {
            seen = liquid_client.get_address_utxos(&address).await.unwrap();
            if seen.len() == outputs.len() {
                break;
            }
            sleep(Duration::from_millis(500)).await;
        }
        let mut seen: Vec<(String, u32)> = seen
            .into_iter()
            .map(|(outpoint, _)| (outpoint.txid.to_string(), outpoint.vout))
            .collect();
        seen.sort();
        outputs.sort();
        assert_eq!(seen, outputs);

        if lockup_index == 0 {
            let quote = chain.accept_quote(stack).await.unwrap();
            let fair = chain.fees.server_lock_amount(locked).unwrap();
            assert!(quote.abs_diff(fair) <= 1, "{quote} != {fair}");
        }

        let destination = utils::generate_address(LIQUID).await.unwrap();
        let tx = chain
            .swap
            .refund(
                RefundParams {
                    keys: &chain.refund_keys,
                    destination: &destination,
                    fee: Fee::Absolute(FEE_SAT),
                    options: &TransactionOptions::default().with_cooperative(false),
                },
                &stack.chain_client,
                &stack.boltz,
            )
            .await
            .unwrap();
        assert_eq!(input_outpoints(&tx), vec![lockup]);
    }
}

async fn chain_amountless_quote(stack: &Stack, from: Chain, to: Chain) {
    let mut chain = ChainFlow::created(stack, from, to, None).await;
    let response = chain.swap.response().unwrap();
    assert_eq!(response.lockup_details.amount, 0);
    assert_eq!(response.claim_details.amount, 0);

    let locked = 60_000;
    chain.fund(locked).await;
    let status = wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.lockupFailed"],
    )
    .await;
    let failure = status.failure_details.unwrap();
    assert_eq!((failure.expected, failure.actual), (0, locked));

    let quote = chain.accept_quote(stack).await.unwrap();
    let fair = chain.fees.server_lock_amount(locked).unwrap();
    assert!(quote.abs_diff(fair) <= 1, "{quote} != {fair}");
    chain.confirm_both_lockups().await;
    let options = TransactionOptions::default();

    let error = chain
        .swap
        .verify_server_lockup(&stack.chain_client, 0, &options)
        .await
        .unwrap_err();
    assert_eq!(
        error.message(),
        "Expected lockup amount has to be above zero"
    );
    let lockup = chain.verify(stack, quote, &options).await.unwrap();
    assert_eq!(lockup.amount_sat(), quote);

    let destination = utils::generate_address(to).await.unwrap();
    let tx = chain
        .claim(
            stack,
            &lockup,
            Some(&chain.refund_keys),
            &destination,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.claimed"],
    )
    .await;
    assert_confirmed_payout(to, &tx, true, &destination, quote).await;
}

async fn chain_renegotiated_lockup(stack: &Stack, from: Chain, to: Chain) {
    let mut chain = ChainFlow::created(stack, from, to, Some(50_000)).await;
    let response = chain.swap.response().unwrap().clone();
    let locked = response.lockup_details.amount + 10_000;
    chain.fund(locked).await;
    let status = wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.lockupFailed"],
    )
    .await;
    let failure = status.failure_details.unwrap();
    assert_eq!(
        (failure.expected, failure.actual),
        (response.lockup_details.amount, locked)
    );

    let quote = chain.accept_quote(stack).await.unwrap();
    let fair = chain.fees.server_lock_amount(locked).unwrap();
    assert!(quote.abs_diff(fair) <= 1, "{quote} != {fair}");
    assert!(quote > response.claim_details.amount);
    chain.confirm_both_lockups().await;
    let options = TransactionOptions::default();

    let lockup = chain.verify(stack, quote, &options).await.unwrap();
    assert_eq!(lockup.amount_sat(), quote);

    let destination = utils::generate_address(to).await.unwrap();
    let tx = chain
        .claim(
            stack,
            &lockup,
            Some(&chain.refund_keys),
            &destination,
            &options,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_for_status(
        &mut chain.updates,
        chain.swap.id(),
        &["transaction.claimed"],
    )
    .await;
    assert_confirmed_payout(to, &tx, true, &destination, quote).await;
}

/// A payer pays the receiver's Liquid address directly under the magic
/// routing hint, and the receiver verifies the payment on chain through the
/// handle.
async fn reverse_direct_payment(stack: &Stack) {
    let chain = LIQUID;
    let (keys, claim_public_key) = new_keys();
    let preimage = Preimage::random();
    let claim_address = utils::generate_address(chain).await.unwrap();
    let blinding_key = SecretKey::from_str(
        &utils::get_blinding_key(chain, &claim_address)
            .await
            .unwrap(),
    )
    .unwrap();
    let request = CreateReverseRequest {
        from: "BTC".to_string(),
        to: chain.to_string(),
        claim_public_key,
        invoice: None,
        invoice_amount: Some(100_000),
        preimage_hash: Some(preimage.sha256),
        description: None,
        description_hash: None,
        address: Some(claim_address.clone()),
        address_signature: Some(sign_address(&claim_address, &keys).unwrap().to_string()),
        referral_id: None,
        webhook: None,
    };
    let fees = reverse_fees(&stack.boltz, chain).await;
    let swap = ReverseSwap::create(&stack.boltz, &stack.chain_client, request, &fees, &preimage)
        .await
        .unwrap();
    let mut updates = stack.watch(swap.id()).await;
    wait_for_status(&mut updates, swap.id(), &["swap.created"]).await;

    let (address, amount) = check_for_mrh(&stack.boltz, swap.invoice().unwrap(), chain)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(address, claim_address);
    let expected = amount.to_sat();
    assert!(expected > 0 && expected <= swap.response().unwrap().onchain_amount);

    let txid = utils::send_to_address(chain, &address, expected)
        .await
        .unwrap();
    let status = wait_for_status(&mut updates, swap.id(), &["transaction.direct"]).await;
    assert_eq!(status.transaction.unwrap().id, txid);
    wait_until_indexed(stack, chain, &address).await;

    let confirmed_only = TransactionOptions::default();
    let zero_conf = TransactionOptions::default().with_zero_conf(zero_conf_on(chain));
    let verify = |txid: String, expected: u64, options: TransactionOptions| {
        let (swap, address) = (&swap, &address);
        async move {
            swap.verify_direct_payment(
                &stack.chain_client,
                &txid,
                address,
                Some(blinding_key),
                expected,
                &options,
            )
            .await
        }
    };

    let error = verify(txid.clone(), expected, confirmed_only.clone())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::LockupNotConfirmed), "{error:?}");
    let seen = verify(txid.clone(), expected, zero_conf.clone())
        .await
        .unwrap();
    assert!(!seen.confirmed());
    assert_eq!((seen.txid(), seen.amount_sat()), (txid.as_str(), expected));

    let error = verify(txid.clone(), expected + 1, zero_conf.clone())
        .await
        .unwrap_err();
    assert!(
        error
            .message()
            .starts_with("Amount received via direct transaction is less than expected"),
        "{error:?}"
    );
    let other_address = utils::generate_address(chain).await.unwrap();
    let error = swap
        .verify_direct_payment(
            &stack.chain_client,
            &txid,
            &other_address,
            None,
            expected,
            &zero_conf,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error.message(),
        "Address is not the address this swap was requested with"
    );

    utils::mine_blocks(1).await.unwrap();
    let seen = when_indexed!(verify(txid.clone(), expected, confirmed_only.clone())).unwrap();
    assert!(seen.confirmed());
    assert_eq!(seen.amount_sat(), expected);
    assert!(utils::is_unspent(chain, seen.txid(), seen.vout())
        .await
        .unwrap());
    assert_eq!(
        utils::received_by_address(chain, &address).await.unwrap(),
        expected
    );

    let underpaying_txid = utils::send_to_address(chain, &address, expected - 1)
        .await
        .unwrap();
    utils::mine_blocks(1).await.unwrap();
    let mut attempts = 0;
    let error = loop {
        match verify(underpaying_txid.clone(), expected, confirmed_only.clone()).await {
            Err(Error::Esplora(_)) if attempts < 40 => {
                attempts += 1;
                sleep(Duration::from_millis(500)).await;
            }
            result => break result.unwrap_err(),
        }
    };
    assert!(
        error
            .message()
            .starts_with("Amount received via direct transaction is less than expected"),
        "{error:?}"
    );
}

fn chain_of_symbol(symbol: &str) -> Chain {
    match symbol {
        "BTC" => BITCOIN,
        "L-BTC" => LIQUID,
        other => panic!("Unexpected currency {other}"),
    }
}

fn restored<'a>(entries: &'a [SwapRestoreResponse], swap_id: &str) -> &'a SwapRestoreResponse {
    let entry = entries.iter().find(|entry| entry.id == swap_id).unwrap();
    log::info!(
        "Restore entry {:?} status={} from={} to={} invoice={} claim={:?} refund={:?}",
        entry.swap_type,
        entry.status,
        entry.from,
        entry.to,
        entry.invoice.is_some(),
        entry.claim_details.as_ref().map(|details| (
            details.key_index,
            details.amount,
            details.transaction.is_some(),
            details.timeout_block_height,
            details.blinding_key.is_some()
        )),
        entry.refund_details.as_ref().map(|details| (
            details.key_index,
            details.amount,
            details.transaction.is_some(),
            details.timeout_block_height,
            details.blinding_key.is_some()
        )),
    );
    entry
}

/// A fresh swap master key, as its mnemonic: all that survives the loss of
/// local state.
fn new_mnemonic() -> String {
    let mut entropy = [0u8; 16];
    thread_rng().fill_bytes(&mut entropy);
    bip39::Mnemonic::from_entropy(&entropy).unwrap().to_string()
}

fn swap_keys(mnemonic: &str, index: u32) -> (Keypair, PublicKey) {
    let keys = SwapMasterKey::from_mnemonic(mnemonic, None, Network::Regtest)
        .unwrap()
        .derive_swapkey(u64::from(index))
        .unwrap();
    (keys, PublicKey::new(keys.public_key()))
}

/// What Boltz's restore endpoint returns for the swap master key of
/// `mnemonic`, and nothing else.
async fn restore_entries(stack: &Stack, mnemonic: &str) -> Vec<SwapRestoreResponse> {
    let master_key = SwapMasterKey::from_mnemonic(mnemonic, None, Network::Regtest).unwrap();
    stack
        .boltz
        .post_swap_restore(
            &master_key.get_master_xpub().to_string(),
            Some("m".to_string()),
            None,
        )
        .await
        .unwrap()
}

async fn restore_reverse_claim(stack: &Stack, chain: Chain) {
    let mnemonic = new_mnemonic();
    let (swap_id, onchain_amount) = {
        let (keys, public_key) = swap_keys(&mnemonic, 0);
        let preimage = Preimage::from_swap_key(&keys);
        let mut reverse = Reverse::paid_with(stack, chain, keys, public_key, preimage).await;
        reverse.confirm_lockup().await;
        (reverse.swap.id().to_string(), reverse.onchain_amount)
    };

    let entries = restore_entries(stack, &mnemonic).await;
    assert_eq!(entries.len(), 1);
    let entry = restored(&entries, &swap_id);
    assert!(matches!(entry.swap_type, SwapRestoreType::Reverse));
    assert_eq!(
        (entry.from.as_str(), entry.to.as_str()),
        ("BTC", chain.to_string().as_str())
    );
    assert!(entry.refund_details.is_none());
    let details = entry.claim_details.as_ref().unwrap();
    assert_eq!(details.key_index, 0);

    let (keys, public_key) = swap_keys(&mnemonic, details.key_index);
    let swap = ReverseSwap::from_restore(entry, public_key, chain_of_symbol(&entry.to)).unwrap();
    assert_eq!(swap.restored_amount_sat(), Some(onchain_amount));
    let options = TransactionOptions::default();
    let lockup = when_indexed!(swap.server_lockup(&stack.chain_client, &options)).unwrap();
    assert_eq!(lockup.amount_sat(), onchain_amount);

    let mut updates = stack.watch(swap.id()).await;
    let destination = utils::generate_address(chain).await.unwrap();
    let tx = swap
        .claim(
            &lockup,
            ClaimParams {
                keys: &keys,
                preimage: &Preimage::from_swap_key(&keys),
                destination: &destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            },
            &stack.chain_client,
            &stack.boltz,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_for_status(&mut updates, swap.id(), &["invoice.settled"]).await;
    assert_confirmed_payout(chain, &tx, true, &destination, onchain_amount).await;
}

async fn restore_submarine_refund(stack: &Stack, chain: Chain) {
    let mnemonic = new_mnemonic();
    let (swap_id, locked) = {
        let (keys, public_key) = swap_keys(&mnemonic, 0);
        let mut submarine = Submarine::created_with(stack, chain, keys, public_key).await;
        let locked = submarine.fund_failing(stack).await;
        (submarine.swap.id().to_string(), locked)
    };

    let entries = restore_entries(stack, &mnemonic).await;
    assert_eq!(entries.len(), 1);
    let entry = restored(&entries, &swap_id);
    assert!(matches!(entry.swap_type, SwapRestoreType::Submarine));
    assert_eq!(
        (entry.from.as_str(), entry.to.as_str()),
        (chain.to_string().as_str(), "BTC")
    );
    assert!(entry.claim_details.is_none());
    let details = entry.refund_details.as_ref().unwrap();
    assert_eq!(details.key_index, 0);

    let (keys, public_key) = swap_keys(&mnemonic, details.key_index);
    let swap =
        SubmarineSwap::from_restore(entry, public_key, chain_of_symbol(&entry.from)).unwrap();
    assert_eq!(swap.restored_amount_sat(), Some(locked));
    let destination = utils::generate_address(chain).await.unwrap();
    let tx = swap
        .refund(
            RefundParams {
                keys: &keys,
                destination: &destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &TransactionOptions::default(),
            },
            &stack.chain_client,
            &stack.boltz,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    assert_confirmed_payout(chain, &tx, false, &destination, locked).await;
}

async fn restore_chain_claim(stack: &Stack, from: Chain, to: Chain) {
    let mnemonic = new_mnemonic();
    let (swap_id, user_lock, server_lock) = {
        let claim = swap_keys(&mnemonic, 0);
        let preimage = Preimage::from_swap_key(&claim.0);
        let mut chain = ChainFlow::created_with(
            stack,
            from,
            to,
            Some(50_000),
            claim,
            swap_keys(&mnemonic, 1),
            preimage,
        )
        .await;
        let response = chain.swap.response().unwrap().clone();
        chain.fund(response.lockup_details.amount).await;
        wait_for_status(
            &mut chain.updates,
            chain.swap.id(),
            &["transaction.mempool"],
        )
        .await;
        chain.confirm_both_lockups().await;
        (
            chain.swap.id().to_string(),
            response.lockup_details.amount,
            response.claim_details.amount,
        )
    };

    let entries = restore_entries(stack, &mnemonic).await;
    assert_eq!(entries.len(), 1);
    let entry = restored(&entries, &swap_id);
    assert!(matches!(entry.swap_type, SwapRestoreType::Chain));
    assert_eq!(
        (entry.from.as_str(), entry.to.as_str()),
        (from.to_string().as_str(), to.to_string().as_str())
    );
    let claim_details = entry.claim_details.as_ref().unwrap();
    let refund_details = entry.refund_details.as_ref().unwrap();
    assert_eq!((claim_details.key_index, refund_details.key_index), (0, 1));

    let (claim_keys, claim_public_key) = swap_keys(&mnemonic, claim_details.key_index);
    let (refund_keys, refund_public_key) = swap_keys(&mnemonic, refund_details.key_index);
    let swap = ChainSwap::from_restore(
        entry,
        Some(claim_public_key),
        Some(refund_public_key),
        chain_of_symbol(&entry.from),
        chain_of_symbol(&entry.to),
    )
    .unwrap();
    assert_eq!(swap.restored_claim_amount_sat(), Some(server_lock));
    assert_eq!(swap.restored_lockup_amount_sat(), Some(user_lock));
    let options = TransactionOptions::default();
    let lockup = when_indexed!(swap.server_lockup(&stack.chain_client, &options)).unwrap();
    assert_eq!(lockup.amount_sat(), server_lock);

    let mut updates = stack.watch(swap.id()).await;
    let destination = utils::generate_address(to).await.unwrap();
    let tx = swap
        .claim(
            &lockup,
            ChainClaimParams {
                claim_keys: &claim_keys,
                refund_keys: Some(&refund_keys),
                preimage: &Preimage::from_swap_key(&claim_keys),
                destination: &destination,
                fee: Fee::Absolute(FEE_SAT),
                options: &options,
            },
            &stack.chain_client,
            &stack.boltz,
        )
        .await
        .unwrap();
    assert_eq!(witness_len(&tx), KEY_PATH_WITNESS);
    stack.chain_client.broadcast_tx(&tx).await.unwrap();
    wait_for_status(&mut updates, swap.id(), &["transaction.claimed"]).await;
    assert_confirmed_payout(to, &tx, true, &destination, server_lock).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_confirmed_cooperative_claim() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_confirmed_cooperative(&stack, BITCOIN).await;
    reverse_confirmed_cooperative(&stack, LIQUID).await;
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn handle_reverse_confirmed_cooperative_claim_electrum() {
    let stack = Stack::new(create_chain_client_electrum());
    reverse_confirmed_cooperative(&stack, BITCOIN).await;
    reverse_confirmed_cooperative(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_zero_conf_is_per_chain() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_zero_conf(&stack, BITCOIN).await;
    reverse_zero_conf(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_script_path_claim() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_script_path(&stack, BITCOIN).await;
    reverse_script_path(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_claimed_lockup_reads_spent() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_claimed_lockup_reads_spent(&stack, BITCOIN).await;
    reverse_claimed_lockup_reads_spent(&stack, LIQUID).await;
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn handle_reverse_claimed_lockup_reads_spent_electrum() {
    let stack = Stack::new(create_chain_client_electrum());
    reverse_claimed_lockup_reads_spent(&stack, BITCOIN).await;
    reverse_claimed_lockup_reads_spent(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_refuses_a_lockup_below_the_expected_amount() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_underpaid_expectation(&stack, BITCOIN).await;
    reverse_underpaid_expectation(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_refuses_the_lockup_of_another_swap() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_foreign_lockup(&stack, BITCOIN).await;
    reverse_foreign_lockup(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_submarine_cooperative_claim() {
    let stack = Stack::new(create_chain_client_esplora());
    submarine_cooperative_claim(&stack, BITCOIN).await;
    submarine_cooperative_claim(&stack, LIQUID).await;
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn handle_submarine_cooperative_claim_electrum() {
    let stack = Stack::new(create_chain_client_electrum());
    submarine_cooperative_claim(&stack, BITCOIN).await;
    submarine_cooperative_claim(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_submarine_cooperative_refund() {
    let stack = Stack::new(create_chain_client_esplora());
    submarine_cooperative_refund(&stack, BITCOIN).await;
    submarine_cooperative_refund(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_submarine_script_path_refund_is_not_final_before_the_timeout() {
    let stack = Stack::new(create_chain_client_esplora());
    submarine_script_path_refund_not_final(&stack, BITCOIN).await;
    submarine_script_path_refund_not_final(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_chain_cooperative_claim() {
    let stack = Stack::new(create_chain_client_esplora());
    chain_cooperative_claim(&stack, BITCOIN, LIQUID).await;
    chain_cooperative_claim(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn handle_chain_cooperative_claim_electrum() {
    let stack = Stack::new(create_chain_client_electrum());
    chain_cooperative_claim(&stack, BITCOIN, LIQUID).await;
    chain_cooperative_claim(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_chain_script_path_claim_without_refund_keys() {
    let stack = Stack::new(create_chain_client_esplora());
    chain_script_path_claim(&stack, BITCOIN, LIQUID).await;
    chain_script_path_claim(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_chain_refund_of_a_failed_lockup() {
    let stack = Stack::new(create_chain_client_esplora());
    chain_refund(&stack, BITCOIN, LIQUID).await;
    chain_refund(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_chain_lockup_on_liquid_is_found_among_other_outputs() {
    let stack = Stack::new(create_chain_client_esplora());
    chain_lockup_among_other_outputs(&stack, BITCOIN).await;
}

#[macros::async_test]
#[serial]
#[cfg(feature = "electrum")]
async fn handle_chain_lockup_on_liquid_is_found_among_other_outputs_electrum() {
    let stack = Stack::new(create_chain_client_electrum());
    chain_lockup_among_other_outputs(&stack, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_chain_amountless_swap_with_quote() {
    let stack = Stack::new(create_chain_client_esplora());
    chain_amountless_quote(&stack, BITCOIN, LIQUID).await;
    chain_amountless_quote(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_restore_reverse_claim() {
    let stack = Stack::new(create_chain_client_esplora());
    restore_reverse_claim(&stack, BITCOIN).await;
    restore_reverse_claim(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_restore_submarine_refund() {
    let stack = Stack::new(create_chain_client_esplora());
    restore_submarine_refund(&stack, BITCOIN).await;
    restore_submarine_refund(&stack, LIQUID).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_restore_chain_claim() {
    let stack = Stack::new(create_chain_client_esplora());
    restore_chain_claim(&stack, BITCOIN, LIQUID).await;
    restore_chain_claim(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_chain_renegotiates_a_lockup_of_another_amount() {
    let stack = Stack::new(create_chain_client_esplora());
    chain_renegotiated_lockup(&stack, BITCOIN, LIQUID).await;
    chain_renegotiated_lockup(&stack, LIQUID, BITCOIN).await;
}

#[macros::async_test_all]
#[serial]
#[cfg(feature = "esplora")]
async fn handle_reverse_direct_payment_is_verified_on_chain() {
    let stack = Stack::new(create_chain_client_esplora());
    reverse_direct_payment(&stack).await;
}
