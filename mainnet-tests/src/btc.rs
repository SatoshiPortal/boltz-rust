//! The bitcoin side of the test wallet: BIP84, kept in memory and scanned
//! from Electrum on every run.

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use bdk_electrum::electrum_client::ElectrumApi;
use bdk_electrum::{electrum_client, BdkElectrumClient};
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, Psbt, Transaction};
use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use bip39::Mnemonic;

use crate::shared::SignedTx;

const STOP_GAP: usize = 20;
const BATCH_SIZE: usize = 10;
const FEE_TARGET_BLOCKS: usize = 3;
const ELECTRUM_TIMEOUT_SECS: u64 = 30;
/// Any taproot address: a lockup address has the same size.
const TAPROOT_PLACEHOLDER: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

pub struct BtcWallet {
    wallet: Wallet,
    client: BdkElectrumClient<electrum_client::Client>,
}

impl BtcWallet {
    pub fn load(mnemonic: &Mnemonic, electrum_url: &str) -> Result<Self> {
        let xprv = Xpriv::new_master(Network::Bitcoin, &mnemonic.to_seed(""))?;
        let wallet = Wallet::create(
            Bip84(xprv, KeychainKind::External),
            Bip84(xprv, KeychainKind::Internal),
        )
        .network(Network::Bitcoin)
        .create_wallet_no_persist()?;
        let config = electrum_client::ConfigBuilder::new()
            .timeout(Some(std::time::Duration::from_secs(ELECTRUM_TIMEOUT_SECS)))
            .retry(2)
            .build();
        let client =
            BdkElectrumClient::new(electrum_client::Client::from_config(electrum_url, config)?);
        let mut loaded = Self { wallet, client };
        loaded.scan()?;
        Ok(loaded)
    }

    pub fn scan(&mut self) -> Result<()> {
        let request = self.wallet.start_full_scan().build();
        let update = self
            .client
            .full_scan(request, STOP_GAP, BATCH_SIZE, false)?;
        self.wallet.apply_update(update)?;
        Ok(())
    }

    pub fn confirmed_sat(&self) -> u64 {
        self.wallet.balance().confirmed.to_sat()
    }

    pub fn pending_sat(&self) -> u64 {
        let balance = self.wallet.balance();
        (balance.trusted_pending + balance.untrusted_pending + balance.immature).to_sat()
    }

    pub fn spendable_sat(&self) -> u64 {
        self.wallet.balance().trusted_spendable().to_sat()
    }

    pub fn new_address(&mut self) -> String {
        self.wallet
            .reveal_next_address(KeychainKind::External)
            .address
            .to_string()
    }

    /// Signs one transaction paying every `(address, amount)`. It is not
    /// sent.
    pub fn sign(&mut self, outputs: &[(String, u64)], fee_rate_sat_vb: f64) -> Result<SignedTx> {
        let fee_rate = fee_rate(fee_rate_sat_vb);
        let mut builder = self.wallet.build_tx();
        builder.fee_rate(fee_rate);
        for (address, amount_sat) in outputs {
            let address = Address::from_str(address)?.require_network(Network::Bitcoin)?;
            builder.add_recipient(address.script_pubkey(), Amount::from_sat(*amount_sat));
        }
        let psbt = builder.finish()?;
        self.signed(psbt)
    }

    fn signed(&self, mut psbt: Psbt) -> Result<SignedTx> {
        #[allow(deprecated)]
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            bail!("The bitcoin wallet could not sign its own transaction");
        }
        let fee_sat = psbt.fee()?.to_sat();
        let tx = psbt.extract_tx()?;
        Ok(SignedTx {
            txid: tx.compute_txid().to_string(),
            fee_sat,
            hex: serialize_hex(&tx),
        })
    }

    /// Takes in a transaction of this wallet that was broadcast.
    pub fn apply(&mut self, tx: &SignedTx) -> Result<()> {
        let tx: Transaction = deserialize_hex(&tx.hex)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        self.wallet.apply_unconfirmed_txs([(tx, now)]);
        Ok(())
    }

    /// The server's own fee estimate for the next few blocks, in sat/vB.
    pub fn estimated_fee_rate(&self) -> Option<f64> {
        let btc_per_kvb = self
            .client
            .inner
            .estimate_fee(FEE_TARGET_BLOCKS, None)
            .ok()?;
        (btc_per_kvb > 0.0).then_some(btc_per_kvb * 100_000.0)
    }

    /// What a transaction spending the whole wallet to one taproot output
    /// pays out, and its fee, without building it for real.
    pub fn drain_amount(&mut self, fee_rate_sat_vb: f64) -> Result<(u64, u64)> {
        self.drain_amount_to(TAPROOT_PLACEHOLDER, fee_rate_sat_vb)
    }

    /// What a transaction spending the whole wallet to `address` pays out,
    /// and its fee.
    pub fn drain_amount_to(&mut self, address: &str, fee_rate_sat_vb: f64) -> Result<(u64, u64)> {
        let psbt = self.drain_psbt(address, fee_rate_sat_vb)?;
        Ok((only_output_sat(&psbt)?, psbt.fee()?.to_sat()))
    }

    /// Signs a transaction spending the whole wallet to `address`, and only
    /// if that pays exactly `expected_sat`. It is not sent.
    pub fn sign_drain(
        &mut self,
        address: &str,
        fee_rate_sat_vb: f64,
        expected_sat: u64,
    ) -> Result<SignedTx> {
        let psbt = self.drain_psbt(address, fee_rate_sat_vb)?;
        let pays = only_output_sat(&psbt)?;
        if pays != expected_sat {
            bail!("Draining the wallet pays {pays} sat, the swap was created for {expected_sat}");
        }
        self.signed(psbt)
    }

    fn drain_psbt(&mut self, address: &str, fee_rate_sat_vb: f64) -> Result<Psbt> {
        let address = Address::from_str(address)?.require_network(Network::Bitcoin)?;
        let mut builder = self.wallet.build_tx();
        builder
            .fee_rate(fee_rate(fee_rate_sat_vb))
            .drain_wallet()
            .drain_to(address.script_pubkey());
        Ok(builder.finish()?)
    }

    /// Value the wallet received in `txid`, once the scan has seen it.
    pub fn received_in(&self, txid: &str) -> Result<Option<u64>> {
        let txid = bdk_wallet::bitcoin::Txid::from_str(txid)?;
        Ok(self.wallet.get_tx(txid).map(|tx| {
            let (_, received) = self.wallet.sent_and_received(&tx.tx_node.tx);
            received.to_sat()
        }))
    }

    /// Id and fee of the wallet's transaction that pays `address`.
    pub fn payment_to(&self, address: &str) -> Result<Option<(String, u64)>> {
        let script = Address::from_str(address)?
            .require_network(Network::Bitcoin)?
            .script_pubkey();
        self.wallet
            .transactions()
            .find(|tx| {
                tx.tx_node
                    .tx
                    .output
                    .iter()
                    .any(|output| output.script_pubkey == script)
            })
            .map(|tx| {
                let fee = self.wallet.calculate_fee(&tx.tx_node.tx)?;
                Ok((tx.tx_node.txid.to_string(), fee.to_sat()))
            })
            .transpose()
    }
}

fn fee_rate(sat_per_vb: f64) -> FeeRate {
    FeeRate::from_sat_per_kwu((sat_per_vb * 250.0).ceil() as u64)
}

fn only_output_sat(psbt: &Psbt) -> Result<u64> {
    match &psbt.unsigned_tx.output[..] {
        [output] => Ok(output.value.to_sat()),
        outputs => bail!("Draining the wallet makes {} outputs", outputs.len()),
    }
}
