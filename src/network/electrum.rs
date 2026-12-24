// use electrum_client::raw_client::RawClient;

use super::{
    pair_spenders, BitcoinChain, BitcoinClient, LiquidChain, LiquidClient, LockupStatus, Spend,
    SpentBitcoinOutput, SpentLiquidOutput,
};
use crate::error::Error;
use bitcoin::hashes::Hash as _;
use bitcoin::{Address, ScriptBuf, Transaction, Txid};
use electrum_client::{ElectrumApi, GetHistoryRes};
use elements::encode::{serialize, Decodable};
use std::collections::{HashMap, HashSet};

pub const DEFAULT_MAINNET_NODE: &str = "wes.bullbitcoin.com:50002";
pub const DEFAULT_TESTNET_NODE: &str = "electrum.blockstream.info:60002";
pub const DEFAULT_REGTEST_NODE: &str = "localhost:19001";
pub const DEFAULT_LIQUID_MAINNET_NODE: &str = "blockstream.info:995";
pub const DEFAULT_LIQUID_TESTNET_NODE: &str = "blockstream.info:465";
pub const DEFAULT_LIQUID_REGTEST_NODE: &str = "localhost:19002";

pub const DEFAULT_ELECTRUM_TIMEOUT: u8 = 10;

#[derive(Debug, Clone)]
enum ElectrumUrl {
    Tls(String, bool), // the bool value indicates if the domain name should be validated
    Plaintext(String),
}

impl ElectrumUrl {
    pub fn build_client(&self, timeout: u8) -> Result<electrum_client::Client, Error> {
        let builder = electrum_client::ConfigBuilder::new();
        let builder = builder.timeout(Some(std::time::Duration::from_secs(timeout as u64)));
        let (url, builder) = match self {
            ElectrumUrl::Tls(url, validate) => {
                (format!("ssl://{url}"), builder.validate_domain(*validate))
            }
            ElectrumUrl::Plaintext(url) => (format!("tcp://{url}"), builder),
        };
        Ok(electrum_client::Client::from_config(&url, builder.build())?)
    }
}

pub struct ElectrumBitcoinClient {
    inner: electrum_client::Client,
    network: BitcoinChain,
}

impl ElectrumBitcoinClient {
    pub fn default(network: BitcoinChain, regtest_url: Option<&str>) -> Result<Self, Error> {
        match network {
            BitcoinChain::Bitcoin => Self::new(
                network,
                DEFAULT_MAINNET_NODE,
                true,
                true,
                DEFAULT_ELECTRUM_TIMEOUT,
            ),
            BitcoinChain::BitcoinTestnet => Self::new(
                network,
                DEFAULT_TESTNET_NODE,
                true,
                true,
                DEFAULT_ELECTRUM_TIMEOUT,
            ),
            BitcoinChain::BitcoinRegtest => Self::new(
                network,
                regtest_url.unwrap_or(DEFAULT_REGTEST_NODE),
                false,
                false,
                DEFAULT_ELECTRUM_TIMEOUT,
            ),
        }
    }

    pub fn new(
        network: BitcoinChain,
        electrum_url: &str,
        tls: bool,
        validate_domain: bool,
        timeout: u8,
    ) -> Result<Self, Error> {
        let electrum_url = match tls {
            true => ElectrumUrl::Tls(electrum_url.into(), validate_domain),
            false => ElectrumUrl::Plaintext(electrum_url.into()),
        };
        Ok(Self {
            inner: electrum_url.build_client(timeout)?,
            network,
        })
    }

    fn address_utxos(
        &self,
        address: &Address,
        confirmed_only: bool,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        let spk = address.script_pubkey();
        let history: Vec<_> = self.inner.script_get_history(spk.as_script())?;

        let txs = self
            .inner
            .batch_transaction_get(&history.iter().map(|h| h.tx_hash).collect::<Vec<_>>())?;

        Ok(Self::extract_address_utxos(
            txs,
            &history,
            &spk,
            confirmed_only,
        ))
    }

    fn extract_address_utxos(
        txs: Vec<Transaction>,
        history: &[GetHistoryRes],
        spk: &ScriptBuf,
        confirmed_only: bool,
    ) -> Vec<(bitcoin::OutPoint, bitcoin::TxOut)> {
        let tx_is_confirmed_map: HashMap<_, _> =
            history.iter().map(|h| (h.tx_hash, h.height > 0)).collect();

        let mut spent_outputs = HashSet::new();
        for tx in &txs {
            for input in &tx.input {
                let outpoint = input.previous_output;
                let spending_tx_hash = tx.compute_txid();

                if tx_is_confirmed_map
                    .get(&spending_tx_hash)
                    .copied()
                    .unwrap_or(false)
                {
                    spent_outputs.insert(outpoint);
                }
            }
        }

        // Convert to the needed output format without cloning
        let mut result = Vec::new();
        for tx in txs.into_iter() {
            let txid = tx.compute_txid();
            if confirmed_only && !tx_is_confirmed_map.get(&txid).copied().unwrap_or(false) {
                continue;
            }
            for (vout, output) in tx.output.into_iter().enumerate() {
                if output.script_pubkey == *spk {
                    let outpoint = bitcoin::OutPoint::new(txid, vout as u32);
                    if !spent_outputs.contains(&outpoint) {
                        result.push((outpoint, output));
                    }
                }
            }
        }

        result
    }

    fn extract_spent_outputs(
        txs: &[Transaction],
        history: &[GetHistoryRes],
        spk: &ScriptBuf,
    ) -> Vec<SpentBitcoinOutput> {
        let mut heights: HashMap<Txid, i32> = HashMap::new();
        for entry in history {
            let height = heights.entry(entry.tx_hash).or_insert(entry.height);
            *height = (*height).max(entry.height);
        }
        let outputs = txs.iter().flat_map(|tx| {
            let txid = tx.compute_txid();
            tx.output
                .iter()
                .enumerate()
                .filter(|(_, output)| output.script_pubkey == *spk)
                .map(move |(vout, output)| {
                    (bitcoin::OutPoint::new(txid, vout as u32), output.clone())
                })
        });
        let spends = txs.iter().flat_map(|tx| {
            let txid = tx.compute_txid();
            let spend = spend_at(heights.get(&txid).copied().unwrap_or(0));
            tx.input
                .iter()
                .map(move |input| (input.previous_output, txid, spend))
        });
        pair_spenders(outputs, spends)
    }
}

/// Where a transaction is from its height in an Electrum history: above zero
/// is the block it is in, zero and below is the mempool.
fn spend_at(height: i32) -> Spend {
    match u32::try_from(height) {
        Ok(height) if height > 0 => Spend::InBlock(height),
        _ => Spend::Unconfirmed,
    }
}

#[macros::async_trait]
impl BitcoinClient for ElectrumBitcoinClient {
    async fn get_address_balance(&self, address: &Address) -> Result<(u64, i64), Error> {
        let spk = address.script_pubkey();
        let script_balance = self.inner.script_get_balance(spk.as_script())?;
        Ok((script_balance.confirmed, script_balance.unconfirmed))
    }

    async fn get_address_utxos(
        &self,
        address: &Address,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        self.address_utxos(address, false)
    }

    async fn get_confirmed_address_utxos(
        &self,
        address: &Address,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        self.address_utxos(address, true)
    }

    async fn get_tip_height(&self) -> Result<u32, Error> {
        tip_height(&self.inner)
    }

    async fn is_unspent(
        &self,
        address: &Address,
        outpoint: bitcoin::OutPoint,
    ) -> Result<bool, Error> {
        let unspent = self
            .inner
            .script_list_unspent(address.script_pubkey().as_script())?;
        Ok(unspent
            .iter()
            .any(|entry| entry.tx_hash == outpoint.txid && entry.tx_pos == outpoint.vout as usize))
    }

    async fn get_spent_address_outputs(
        &self,
        address: &Address,
    ) -> Result<Vec<SpentBitcoinOutput>, Error> {
        let spk = address.script_pubkey();
        let history: Vec<_> = self.inner.script_get_history(spk.as_script())?;
        let txs = self
            .inner
            .batch_transaction_get(&history.iter().map(|h| h.tx_hash).collect::<Vec<_>>())?;
        Ok(Self::extract_spent_outputs(&txs, &history, &spk))
    }

    async fn get_tx(&self, txid: Txid) -> Result<Transaction, Error> {
        let raw_tx = self.inner.transaction_get_raw(&txid)?;
        Ok(bitcoin::consensus::deserialize(&raw_tx)?)
    }

    async fn broadcast_tx(&self, signed_tx: &Transaction) -> Result<Txid, Error> {
        Ok(self.inner.transaction_broadcast(signed_tx)?)
    }

    fn network(&self) -> BitcoinChain {
        self.network
    }
}

fn confirmed_lockup_status(
    confirmed_txs: &[elements::Transaction],
    outpoint: elements::OutPoint,
) -> LockupStatus {
    let spent = confirmed_txs
        .iter()
        .flat_map(|tx| tx.input.iter())
        .any(|input| input.previous_output == outpoint);
    if spent {
        LockupStatus::Spent
    } else {
        LockupStatus::Confirmed
    }
}

/// The spent outputs at `script_pubkey` among `txs`, the transactions of its
/// history, each given with the height its history entry states.
fn spent_liquid_outputs(
    txs: &[(elements::Transaction, i32)],
    script_pubkey: &elements::Script,
) -> Vec<SpentLiquidOutput> {
    let outputs = txs.iter().flat_map(|(tx, _)| {
        let txid = tx.txid();
        tx.output
            .iter()
            .enumerate()
            .filter(|(_, output)| output.script_pubkey == *script_pubkey)
            .map(move |(vout, output)| (elements::OutPoint::new(txid, vout as u32), output.clone()))
    });
    let spends = txs.iter().flat_map(|(tx, height)| {
        let txid = tx.txid();
        let spend = spend_at(*height);
        tx.input
            .iter()
            .map(move |input| (input.previous_output, txid, spend))
    });
    pair_spenders(outputs, spends)
}

/// Fails unless `tx` is the transaction `txid` that was asked for. Without it
/// a server could pass off another transaction under the confirmation state
/// of the one requested.
fn require_liquid_txid(tx: &elements::Transaction, txid: &bitcoin::Txid) -> Result<(), Error> {
    if tx.txid().to_byte_array() != txid.to_byte_array() {
        return Err(Error::Protocol(format!(
            "Chain client returned another transaction for {txid}"
        )));
    }
    Ok(())
}

fn tip_height(client: &electrum_client::Client) -> Result<u32, Error> {
    let height = client.block_headers_subscribe_raw()?.height;
    u32::try_from(height).map_err(|_| Error::Protocol(format!("Tip height out of range: {height}")))
}

/// An entry of `blockchain.scripthash.listunspent` on Liquid. The value of a
/// confidential output is not a number there, so only the outpoint is read.
#[derive(serde::Deserialize)]
struct LiquidUnspent {
    tx_hash: bitcoin::Txid,
    tx_pos: usize,
}

pub struct ElectrumLiquidClient {
    inner: electrum_client::Client,
    network: LiquidChain,
}

impl ElectrumLiquidClient {
    pub fn default(network: LiquidChain, regtest_url: Option<&str>) -> Result<Self, Error> {
        match network {
            LiquidChain::Liquid => Self::new(
                network,
                DEFAULT_LIQUID_MAINNET_NODE,
                true,
                true,
                DEFAULT_ELECTRUM_TIMEOUT,
            ),
            LiquidChain::LiquidTestnet => Self::new(
                network,
                DEFAULT_LIQUID_TESTNET_NODE,
                true,
                true,
                DEFAULT_ELECTRUM_TIMEOUT,
            ),
            LiquidChain::LiquidRegtest => Self::new(
                network,
                regtest_url.unwrap_or(DEFAULT_LIQUID_REGTEST_NODE),
                false,
                false,
                DEFAULT_ELECTRUM_TIMEOUT,
            ),
        }
    }

    pub fn new(
        network: LiquidChain,
        electrum_url: &str,
        tls: bool,
        validate_domain: bool,
        timeout: u8,
    ) -> Result<Self, Error> {
        let electrum_url = match tls {
            true => ElectrumUrl::Tls(electrum_url.into(), validate_domain),
            false => ElectrumUrl::Plaintext(electrum_url.into()),
        };
        Ok(Self {
            inner: electrum_url.build_client(timeout)?,
            network,
        })
    }
}

impl ElectrumLiquidClient {
    /// Outputs at `script_pubkey` that no transaction spends, the mempool
    /// counted.
    fn list_unspent(&self, script_pubkey: &elements::Script) -> Result<Vec<LiquidUnspent>, Error> {
        let script_hash = bitcoin::hashes::sha256::Hash::hash(script_pubkey.as_bytes())
            .to_byte_array()
            .iter()
            .rev()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok(serde_json::from_value(self.inner.raw_call(
            "blockchain.scripthash.listunspent",
            [electrum_client::Param::String(script_hash)],
        )?)?)
    }
}

#[macros::async_trait]
impl LiquidClient for ElectrumLiquidClient {
    async fn get_lockup_status(
        &self,
        address: &elements::Address,
        outpoint: elements::OutPoint,
    ) -> Result<LockupStatus, Error> {
        let script = address.script_pubkey();
        let history = self
            .inner
            .script_get_history(bitcoin::Script::from_bytes(script.as_bytes()))?;
        let lockup = bitcoin::Txid::from_byte_array(outpoint.txid.to_byte_array());
        let confirmed: Vec<_> = history
            .iter()
            .filter(|entry| entry.height > 0)
            .map(|entry| entry.tx_hash)
            .collect();
        if !confirmed.contains(&lockup) {
            return Ok(LockupStatus::Unconfirmed);
        }
        let mut others = Vec::new();
        for txid in confirmed.iter().filter(|txid| **txid != lockup) {
            let raw_tx = self.inner.transaction_get_raw(txid)?;
            others.push(elements::encode::deserialize::<elements::Transaction>(
                &raw_tx,
            )?);
        }
        Ok(confirmed_lockup_status(&others, outpoint))
    }

    async fn get_address_utxo(
        &self,
        address: &elements::Address,
    ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error> {
        let history = self.inner.script_get_history(bitcoin::Script::from_bytes(
            address.to_unconfidential().script_pubkey().as_bytes(),
        ))?;
        let Some(last) = history.last() else {
            return Ok(None);
        };
        let bitcoin_txid = last.tx_hash;
        let raw_tx = self.inner.transaction_get_raw(&bitcoin_txid)?;
        let tx: elements::Transaction = elements::encode::deserialize(&raw_tx)?;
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
        let script_pubkey = address.script_pubkey();
        let unspent = self.list_unspent(&script_pubkey)?;
        let mut utxos = Vec::with_capacity(unspent.len());
        for entry in unspent {
            let raw_tx = self.inner.transaction_get_raw(&entry.tx_hash)?;
            let tx: elements::Transaction = elements::encode::deserialize(&raw_tx)?;
            let Some(output) = tx.output.get(entry.tx_pos) else {
                continue;
            };
            if output.script_pubkey == script_pubkey {
                utxos.push((
                    elements::OutPoint::new(tx.txid(), entry.tx_pos as u32),
                    output.clone(),
                ));
            }
        }
        Ok(utxos)
    }

    async fn get_tip_height(&self) -> Result<u32, Error> {
        tip_height(&self.inner)
    }

    async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error> {
        let response = self.inner.block_header_raw(0)?;
        let block_header = elements::BlockHeader::consensus_decode(&*response)?;
        Ok(block_header.block_hash())
    }

    async fn is_unspent(
        &self,
        address: &elements::Address,
        outpoint: elements::OutPoint,
    ) -> Result<bool, Error> {
        let txid = bitcoin::Txid::from_byte_array(outpoint.txid.to_byte_array());
        Ok(self
            .list_unspent(&address.script_pubkey())?
            .iter()
            .any(|entry| entry.tx_hash == txid && entry.tx_pos == outpoint.vout as usize))
    }

    async fn get_spent_address_outputs(
        &self,
        address: &elements::Address,
    ) -> Result<Vec<SpentLiquidOutput>, Error> {
        let script_pubkey = address.script_pubkey();
        let history = self
            .inner
            .script_get_history(bitcoin::Script::from_bytes(script_pubkey.as_bytes()))?;
        let mut txs = Vec::with_capacity(history.len());
        for entry in &history {
            let raw_tx = self.inner.transaction_get_raw(&entry.tx_hash)?;
            let tx = elements::encode::deserialize::<elements::Transaction>(&raw_tx)?;
            require_liquid_txid(&tx, &entry.tx_hash)?;
            txs.push((tx, entry.height));
        }
        Ok(spent_liquid_outputs(&txs, &script_pubkey))
    }

    async fn get_tx(&self, txid: elements::Txid) -> Result<elements::Transaction, Error> {
        let bitcoin_txid = bitcoin::Txid::from_byte_array(txid.to_byte_array());
        let raw_tx = self.inner.transaction_get_raw(&bitcoin_txid)?;
        Ok(elements::encode::deserialize(&raw_tx)?)
    }

    async fn broadcast_tx(&self, signed_tx: &elements::Transaction) -> Result<String, Error> {
        let serialized = serialize(signed_tx);
        Ok(self
            .inner
            .transaction_broadcast_raw(&serialized)?
            .to_string())
    }

    fn network(&self) -> LiquidChain {
        self.network
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::network::BitcoinChain::BitcoinTestnet;
    use bitcoin::absolute::LockTime;
    use bitcoin::blockdata::transaction::Transaction;
    use bitcoin::transaction::Version;
    use bitcoin::{Amount, OutPoint, ScriptBuf, TxIn, TxOut};
    use electrum_client::ElectrumApi;
    use electrum_client::GetHistoryRes;

    fn liquid_tx_spending(outpoint: elements::OutPoint) -> elements::Transaction {
        elements::Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![elements::TxIn {
                previous_output: outpoint,
                is_pegin: false,
                script_sig: elements::Script::new(),
                sequence: elements::Sequence::MAX,
                asset_issuance: elements::AssetIssuance::default(),
                witness: elements::TxInWitness::default(),
            }],
            output: vec![],
        }
    }

    #[test]
    fn confirmed_lockup_without_a_confirmed_spend_is_confirmed() {
        let lockup = elements::OutPoint::new(elements::Txid::from_byte_array([1; 32]), 0);
        let sibling = elements::OutPoint::new(lockup.txid, 1);

        assert_eq!(
            confirmed_lockup_status(&[], lockup),
            LockupStatus::Confirmed
        );
        assert_eq!(
            confirmed_lockup_status(&[liquid_tx_spending(sibling)], lockup),
            LockupStatus::Confirmed
        );
    }

    #[test]
    fn confirmed_lockup_with_a_confirmed_spend_is_spent() {
        let lockup = elements::OutPoint::new(elements::Txid::from_byte_array([1; 32]), 0);

        assert_eq!(
            confirmed_lockup_status(&[liquid_tx_spending(lockup)], lockup),
            LockupStatus::Spent
        );
    }

    #[ignore = "contacts public mainnet servers; run with --ignored"]
    #[test]
    fn test_electrum_default_clients() {
        let electrum_client = ElectrumBitcoinClient::default(BitcoinChain::Bitcoin, None).unwrap();
        assert!(electrum_client.inner.ping().is_ok());

        let electrum_client = ElectrumLiquidClient::default(LiquidChain::Liquid, None).unwrap();
        assert!(electrum_client.inner.ping().is_ok());
    }

    #[test]
    #[ignore]
    fn test_blockstream_electrum() {
        let electrum_client = ElectrumBitcoinClient::default(BitcoinTestnet, None).unwrap();
        assert!(electrum_client.inner.ping().is_ok());

        let electrum_client =
            ElectrumLiquidClient::default(LiquidChain::LiquidTestnet, None).unwrap();
        assert!(electrum_client.inner.ping().is_ok());
    }
    #[test]
    #[ignore]
    fn test_raw_electrum_calls() {
        let electrum_client = ElectrumLiquidClient::default(LiquidChain::Liquid, None).unwrap();
        let numblocks = "blockchain.numblocks.subscribe";
        let blockheight = electrum_client.inner.raw_call(numblocks, []).unwrap();
        println!("blockheight: {blockheight}");
    }

    #[test]
    fn test_extract_address_utxos() {
        let our_script = ScriptBuf::from_hex("aaaa").unwrap();
        let other_script = ScriptBuf::from_hex("bbbb").unwrap();

        // Pending tx with unspent output
        let tx1 = Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(1000),
                script_pubkey: our_script.clone(),
            }],
        };

        let tx1_id = tx1.compute_txid();

        // Confirmed tx with unspent output
        let tx2 = Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(2000),
                script_pubkey: our_script.clone(),
            }],
        };

        let tx2_id = tx2.compute_txid();

        // Confirmed tx with unconfirmed spend
        let tx3 = Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(5000),
                script_pubkey: our_script.clone(),
            }],
        };

        let tx3_id = tx3.compute_txid();

        // Confirmed tx with confirmed spend
        let tx4 = Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(4500),
                script_pubkey: our_script.clone(),
            }],
        };

        let tx4_id = tx4.compute_txid();

        // Confirmed spending tx for tx4's output
        let spending_tx = Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(tx4_id, 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(1500),
                script_pubkey: other_script.clone(),
            }],
        };

        let spending_tx_id = spending_tx.compute_txid();

        // Pending spending tx for tx3's output
        let pending_spending_tx = Transaction {
            version: Version(1),
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(tx3_id, 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::from_sat(500),
                script_pubkey: other_script.clone(),
            }],
        };

        let pending_spending_tx_id = pending_spending_tx.compute_txid();

        // Transaction history
        let history = vec![
            GetHistoryRes {
                tx_hash: tx1_id,
                height: 0, // Pending
                fee: None,
            },
            GetHistoryRes {
                tx_hash: tx2_id,
                height: 100, // Confirmed
                fee: None,
            },
            GetHistoryRes {
                tx_hash: tx3_id,
                height: 101, // Confirmed
                fee: None,
            },
            GetHistoryRes {
                tx_hash: tx4_id,
                height: 102, // Confirmed
                fee: None,
            },
            GetHistoryRes {
                tx_hash: spending_tx_id,
                height: 103, // Confirmed
                fee: None,
            },
            GetHistoryRes {
                tx_hash: pending_spending_tx_id,
                height: 0, // Pending
                fee: None,
            },
        ];

        let txs = vec![tx1, tx2, tx3, tx4, spending_tx, pending_spending_tx];

        let confirmed_pairs =
            ElectrumBitcoinClient::extract_address_utxos(txs.clone(), &history, &our_script, true);

        assert_eq!(confirmed_pairs.len(), 2);
        assert!(confirmed_pairs
            .iter()
            .all(|(outpoint, _)| outpoint.txid == tx2_id || outpoint.txid == tx3_id));

        let utxo_pairs =
            ElectrumBitcoinClient::extract_address_utxos(txs, &history, &our_script, false);

        assert_eq!(utxo_pairs.len(), 3);

        // Pending tx with unspent output
        assert!(utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid == tx1_id));

        // Confirmed tx with unspent output
        assert!(utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid == tx2_id));

        // Confirmed tx with unconfirmed spend
        assert!(utxo_pairs
            .iter()
            .any(|(outpoint, _)| outpoint.txid == tx3_id));
    }

    #[test]
    fn spent_outputs_are_listed_with_their_spender() {
        let our_script = ScriptBuf::from_hex("aaaa").unwrap();
        let other_script = ScriptBuf::from_hex("bbbb").unwrap();
        let tx = |spends: Vec<OutPoint>, pays: Vec<(&ScriptBuf, u64)>| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: spends
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    ..Default::default()
                })
                .collect(),
            output: pays
                .into_iter()
                .map(|(script, sat)| TxOut {
                    value: Amount::from_sat(sat),
                    script_pubkey: script.clone(),
                })
                .collect(),
        };
        let entry = |tx: &Transaction, height| GetHistoryRes {
            tx_hash: tx.compute_txid(),
            height,
            fee: None,
        };

        let claimed = tx(vec![], vec![(&other_script, 5), (&our_script, 1000)]);
        let spent_in_mempool = tx(vec![], vec![(&our_script, 2000)]);
        let unspent = tx(vec![], vec![(&our_script, 3000)]);
        let replaced = tx(vec![], vec![(&our_script, 4000)]);
        let claim = tx(
            vec![
                OutPoint::new(claimed.compute_txid(), 1),
                OutPoint::new(claimed.compute_txid(), 0),
            ],
            vec![(&other_script, 900)],
        );
        let pending = tx(
            vec![OutPoint::new(spent_in_mempool.compute_txid(), 0)],
            vec![(&other_script, 1900)],
        );
        let dropped = tx(
            vec![OutPoint::new(replaced.compute_txid(), 0)],
            vec![(&other_script, 3800)],
        );
        let mined = tx(
            vec![OutPoint::new(replaced.compute_txid(), 0)],
            vec![(&other_script, 3900)],
        );
        let history = vec![
            entry(&claimed, 100),
            entry(&spent_in_mempool, 100),
            entry(&unspent, 100),
            entry(&replaced, 100),
            entry(&claim, 101),
            entry(&claim, 0),
            entry(&pending, 0),
            entry(&mined, 102),
            entry(&dropped, -1),
        ];
        let txs = [
            claimed.clone(),
            spent_in_mempool.clone(),
            unspent,
            replaced.clone(),
            claim.clone(),
            claim.clone(),
            pending.clone(),
            mined.clone(),
            dropped,
        ];

        let spent = ElectrumBitcoinClient::extract_spent_outputs(&txs, &history, &our_script);

        let seen: Vec<_> = spent
            .iter()
            .map(|spent| {
                (
                    spent.outpoint,
                    spent.output.value.to_sat(),
                    spent.spending_txid,
                    spent.spend.confirmed(),
                    spent.spend.height(),
                )
            })
            .collect();
        assert_eq!(
            seen,
            [
                (
                    OutPoint::new(claimed.compute_txid(), 1),
                    1000,
                    claim.compute_txid(),
                    true,
                    Some(101)
                ),
                (
                    OutPoint::new(spent_in_mempool.compute_txid(), 0),
                    2000,
                    pending.compute_txid(),
                    false,
                    None
                ),
                (
                    OutPoint::new(replaced.compute_txid(), 0),
                    4000,
                    mined.compute_txid(),
                    true,
                    Some(102)
                ),
            ]
        );
    }

    #[test]
    fn spent_liquid_outputs_are_listed_with_their_spender() {
        let our_script = elements::Script::from(vec![0xaa, 0xaa]);
        let lockup = elements::Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![],
            output: vec![
                elements::TxOut::default(),
                elements::TxOut {
                    script_pubkey: our_script.clone(),
                    ..Default::default()
                },
                elements::TxOut {
                    script_pubkey: our_script.clone(),
                    ..Default::default()
                },
            ],
        };
        let claimed = elements::OutPoint::new(lockup.txid(), 1);
        let claim = liquid_tx_spending(claimed);

        for (height, confirmed, spend_height) in
            [(9, true, Some(9)), (0, false, None), (-1, false, None)]
        {
            let spent =
                spent_liquid_outputs(&[(lockup.clone(), 5), (claim.clone(), height)], &our_script);

            assert_eq!(spent.len(), 1);
            assert_eq!(spent[0].outpoint, claimed);
            assert_eq!(spent[0].output.script_pubkey, our_script);
            assert_eq!(spent[0].spending_txid, claim.txid());
            assert_eq!(spent[0].spend.confirmed(), confirmed);
            assert_eq!(spent[0].spend.height(), spend_height);
        }
        assert!(spent_liquid_outputs(&[(lockup.clone(), 5)], &our_script).is_empty());

        let asked = bitcoin::Txid::from_byte_array(claim.txid().to_byte_array());
        require_liquid_txid(&claim, &asked).unwrap();
        assert!(require_liquid_txid(&lockup, &asked)
            .unwrap_err()
            .message()
            .contains("another transaction"));
    }
}
