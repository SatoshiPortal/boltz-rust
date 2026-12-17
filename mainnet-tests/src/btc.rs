//! The bitcoin side of the test wallet: BIP84, kept in memory and scanned
//! from Electrum on every run.

use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Result};
use bdk_electrum::{electrum_client, BdkElectrumClient};
use bdk_wallet::bitcoin::bip32::Xpriv;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, Psbt};
use bdk_wallet::template::Bip84;
use bdk_wallet::{KeychainKind, SignOptions, Wallet};
use bip39::Mnemonic;

const STOP_GAP: usize = 20;
const BATCH_SIZE: usize = 10;
const ELECTRUM_TIMEOUT_SECS: u64 = 30;
/// Any taproot address: a lockup address has the same size.
const TAPROOT_PLACEHOLDER: &str = "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr";

pub struct BtcWallet {
    wallet: Wallet,
    client: BdkElectrumClient<electrum_client::Client>,
}

pub struct Sent {
    pub txid: String,
    pub fee_sat: u64,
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

    /// Pays every `(address, amount)` in one transaction.
    pub fn send(&mut self, outputs: &[(String, u64)], fee_rate_sat_vb: f64) -> Result<Sent> {
        let fee_rate = FeeRate::from_sat_per_kwu((fee_rate_sat_vb * 250.0).ceil() as u64);
        let mut builder = self.wallet.build_tx();
        builder.fee_rate(fee_rate);
        for (address, amount_sat) in outputs {
            let address = Address::from_str(address)?.require_network(Network::Bitcoin)?;
            builder.add_recipient(address.script_pubkey(), Amount::from_sat(*amount_sat));
        }
        let mut psbt = builder.finish()?;
        #[allow(deprecated)]
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            bail!("The bitcoin wallet could not sign its own transaction");
        }
        let fee_sat = psbt.fee()?.to_sat();
        let tx = psbt.extract_tx()?;
        let txid = self.client.transaction_broadcast(&tx)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        self.wallet.apply_unconfirmed_txs([(tx, now)]);
        Ok(Sent {
            txid: txid.to_string(),
            fee_sat,
        })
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
        Ok((
            psbt.unsigned_tx.output[0].value.to_sat(),
            psbt.fee()?.to_sat(),
        ))
    }

    /// Spends the whole wallet to `address`, and only if that pays exactly
    /// `expected_sat`.
    pub fn drain(
        &mut self,
        address: &str,
        fee_rate_sat_vb: f64,
        expected_sat: u64,
    ) -> Result<Sent> {
        let mut psbt = self.drain_psbt(address, fee_rate_sat_vb)?;
        let pays = psbt.unsigned_tx.output[0].value.to_sat();
        if psbt.unsigned_tx.output.len() != 1 || pays != expected_sat {
            bail!("Draining the wallet pays {pays} sat, the swap was created for {expected_sat}");
        }
        #[allow(deprecated)]
        if !self.wallet.sign(&mut psbt, SignOptions::default())? {
            bail!("The bitcoin wallet could not sign its own transaction");
        }
        let fee_sat = psbt.fee()?.to_sat();
        let tx = psbt.extract_tx()?;
        let txid = self.client.transaction_broadcast(&tx)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        self.wallet.apply_unconfirmed_txs([(tx, now)]);
        Ok(Sent {
            txid: txid.to_string(),
            fee_sat,
        })
    }

    fn drain_psbt(&mut self, address: &str, fee_rate_sat_vb: f64) -> Result<Psbt> {
        let address = Address::from_str(address)?.require_network(Network::Bitcoin)?;
        let mut builder = self.wallet.build_tx();
        builder
            .fee_rate(FeeRate::from_sat_per_kwu(
                (fee_rate_sat_vb * 250.0).ceil() as u64
            ))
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
}
