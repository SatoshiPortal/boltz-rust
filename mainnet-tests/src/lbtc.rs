//! The Liquid side of the test wallet: singlesig with SLIP77 blinding, kept
//! in memory and scanned from Electrum on every run.

use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use bip39::Mnemonic;
use lwk_common::{singlesig_desc, DescriptorBlindingKey, Signer, Singlesig};
use lwk_signer::SwSigner;
use lwk_wollet::elements::encode::{deserialize, serialize_hex};
use lwk_wollet::elements::hex::FromHex;
use lwk_wollet::elements::pset::PartiallySignedTransaction;
use lwk_wollet::elements::secp256k1_zkp::{Keypair, Secp256k1, SecretKey};
use lwk_wollet::elements::{Address, AddressParams, Txid};
use lwk_wollet::{
    full_scan_with_electrum_client, ElectrumClient, ElectrumOptions, ElectrumUrl, Network, Wollet,
    WolletBuilder, WolletDescriptor,
};

use crate::shared::SignedTx;

pub struct LbtcWallet {
    wollet: Wollet,
    signer: SwSigner,
    client: ElectrumClient,
    next_address_index: u32,
}

impl LbtcWallet {
    pub fn load(mnemonic: &Mnemonic, electrum_host_port: &str) -> Result<Self> {
        let signer = SwSigner::new(&mnemonic.to_string(), true)?;
        let descriptor = singlesig_desc(&signer, Singlesig::Wpkh, DescriptorBlindingKey::Slip77)
            .map_err(|error| anyhow!(error))?;
        let descriptor = WolletDescriptor::from_str(&descriptor)?;
        let wollet = WolletBuilder::new(Network::Liquid, descriptor).build()?;
        let client = ElectrumClient::with_options(
            &ElectrumUrl::new(electrum_host_port, true, true)?,
            ElectrumOptions { timeout: Some(30) },
        )?;
        let mut loaded = Self {
            wollet,
            signer,
            client,
            next_address_index: 0,
        };
        loaded.scan()?;
        loaded.next_address_index = loaded.wollet.address(None)?.index();
        Ok(loaded)
    }

    pub fn scan(&mut self) -> Result<()> {
        full_scan_with_electrum_client(&mut self.wollet, &mut self.client)?;
        Ok(())
    }

    pub fn balance_sat(&self) -> Result<u64> {
        let balance = self.wollet.balance()?;
        Ok(balance
            .get(&self.wollet.policy_asset())
            .copied()
            .unwrap_or(0))
    }

    pub fn new_address(&mut self) -> Result<String> {
        let address = self.wollet.address(Some(self.next_address_index))?;
        self.next_address_index += 1;
        Ok(address.address().to_string())
    }

    /// The key that unblinds what `address` of this wallet receives.
    pub fn blinding_key(&self, address: &str) -> Result<SecretKey> {
        let script = Address::from_str(address)?.script_pubkey();
        let master = self
            .signer
            .slip77_master_blinding_key()
            .map_err(|error| anyhow!("{error:?}"))?;
        Ok(master.blinding_private_key(&script))
    }

    /// Signs one transaction paying every `(address, amount)`. It is not
    /// sent.
    pub fn sign(&mut self, outputs: &[(String, u64)]) -> Result<SignedTx> {
        let mut builder = self.wollet.tx_builder();
        for (address, amount_sat) in outputs {
            builder = builder.add_lbtc_recipient(&Address::from_str(address)?, *amount_sat)?;
        }
        let pset = builder.finish()?;
        let fee_sat = self
            .wollet
            .get_details(&pset)?
            .balance
            .fees_in(&self.wollet.policy_asset());
        self.signed(pset, fee_sat)
    }

    fn signed(&self, mut pset: PartiallySignedTransaction, fee_sat: u64) -> Result<SignedTx> {
        self.signer
            .sign(&mut pset)
            .map_err(|error| anyhow!("{error:?}"))?;
        let tx = self.wollet.finalize(&mut pset)?;
        Ok(SignedTx {
            txid: tx.txid().to_string(),
            fee_sat,
            hex: serialize_hex(&tx),
        })
    }

    /// Takes in a transaction of this wallet that was broadcast.
    pub fn apply(&mut self, tx: &SignedTx) -> Result<()> {
        let tx = deserialize(&Vec::<u8>::from_hex(&tx.hex).map_err(|error| anyhow!("{error}"))?)?;
        self.wollet.apply_transaction(tx)?;
        Ok(())
    }

    /// What a transaction spending all L-BTC of the wallet to one
    /// confidential taproot output pays out, and its fee, without building
    /// it for real.
    pub fn drain_amount(&mut self) -> Result<(u64, u64)> {
        let secp = Secp256k1::new();
        let keys = Keypair::from_seckey_slice(&secp, &[1u8; 32])?;
        let placeholder = Address::p2tr(
            &secp,
            keys.x_only_public_key().0,
            None,
            Some(keys.public_key()),
            &AddressParams::LIQUID,
        );
        let (_, amount_sat, fee_sat) = self.drain_pset(&placeholder)?;
        Ok((amount_sat, fee_sat))
    }

    /// Signs a transaction spending all L-BTC of the wallet to `address`,
    /// and only if that pays exactly `expected_sat`. It is not sent.
    pub fn sign_drain(&mut self, address: &str, expected_sat: u64) -> Result<SignedTx> {
        let (pset, pays, fee_sat) = self.drain_pset(&Address::from_str(address)?)?;
        if pays != expected_sat {
            return Err(anyhow!(
                "Draining the wallet pays {pays} sat, the swap was created for {expected_sat}"
            ));
        }
        self.signed(pset, fee_sat)
    }

    fn drain_pset(&self, address: &Address) -> Result<(PartiallySignedTransaction, u64, u64)> {
        let pset = self
            .wollet
            .tx_builder()
            .drain_lbtc_wallet()
            .drain_lbtc_to(address.clone())
            .finish()?;
        let policy_asset = self.wollet.policy_asset();
        let details = self.wollet.get_details(&pset)?;
        let fee_sat = details.balance.fees_in(&policy_asset);
        let spent = details
            .balance
            .balances
            .get(&policy_asset)
            .copied()
            .unwrap_or(0)
            .unsigned_abs();
        let pays = spent
            .checked_sub(fee_sat)
            .context("The wallet cannot pay the fee of draining it")?;
        Ok((pset, pays, fee_sat))
    }

    /// L-BTC the wallet received in `txid`, once the scan has seen it.
    pub fn received_in(&self, txid: &str) -> Result<Option<u64>> {
        let txid = Txid::from_str(txid)?;
        let policy_asset = self.wollet.policy_asset();
        Ok(self
            .wollet
            .transaction(&txid)?
            .map(|tx| tx.balance.get(&policy_asset).copied().unwrap_or(0).max(0) as u64))
    }

    /// Id and fee of the wallet's transaction that pays `address`.
    pub fn payment_to(&self, address: &str) -> Result<Option<(String, u64)>> {
        let script = Address::from_str(address)?.script_pubkey();
        Ok(self
            .wollet
            .transactions()?
            .into_iter()
            .find(|tx| {
                tx.tx
                    .output
                    .iter()
                    .any(|output| output.script_pubkey == script)
            })
            .map(|tx| (tx.txid.to_string(), tx.fee)))
    }
}
