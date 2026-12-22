use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::key::rand::rngs::OsRng;
use bitcoin::key::rand::RngCore;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
use bitcoin::sighash::Prevouts;
use bitcoin::taproot::{LeafVersion, Signature, TaprootBuilder, TaprootSpendInfo};
use bitcoin::transaction::Version;
use bitcoin::{
    blockdata::script::{Builder, Instruction, ScriptBuf},
    opcodes::{all::*, OP_0},
    Address, OutPoint, PublicKey,
};
use bitcoin::{sighash::SighashCache, Network, Sequence, Transaction, TxIn, TxOut, Witness};
use bitcoin::{Amount, Script, TapLeafHash, TapSighashType, Txid, XOnlyPublicKey};
use elements::pset::serialize::Serialize;
use secp256k1_musig::{
    musig::{self},
    Scalar,
};
use std::str::FromStr;

use crate::util::secrets::rng_32b;
use crate::util::{hex_to_bytes32, script_num_to_u32};
use crate::{error::Error, util::secrets::Preimage};

use bitcoin::{blockdata::locktime::absolute::LockTime, hashes::hash160};

use super::boltz::{
    BoltzApiClientV2, ChainSwapDetails, Cooperative, CreateReverseResponse,
    CreateSubmarineResponse, Side, SwapTxKind, SwapType, ToSign,
};
use super::validations::{self, TimeoutGuard};
use super::wrappers::SwapScriptCommon;

use crate::network::{BitcoinChain, BitcoinClient};
use crate::util::fees::{create_tx_with_fee, Fee};

pub(crate) fn find_utxo(tx: &Transaction, script_pubkey: &Script) -> Option<(OutPoint, TxOut)> {
    for (vout, output) in tx.clone().output.into_iter().enumerate() {
        if output.script_pubkey == *script_pubkey {
            let outpoint = OutPoint::new(tx.compute_txid(), vout as u32);
            return Some((outpoint, output));
        }
    }
    None
}

pub(crate) fn parse_output_address(address: &str, network: BitcoinChain) -> Result<Address, Error> {
    let address = Address::from_str(address)?;
    validations::validate_bitcoin_address_network(address, network.into())
}

/// Bitcoin v2 swap script helper.
// TODO: This should encode the network at global level.
#[derive(Debug, PartialEq, Clone)]
pub struct BtcSwapScript {
    pub swap_type: SwapType,
    // pub swap_id: String,
    pub side: Option<Side>,
    pub funding_addrs: Option<Address>, // we should not store this as a field, since we have a method
    // if we are using it just to recognize regtest, we should consider another strategy
    pub hashlock: hash160::Hash,
    pub receiver_pubkey: PublicKey,
    pub locktime: LockTime,
    pub sender_pubkey: PublicKey,
}

impl BtcSwapScript {
    /// Create the struct for a submarine swap from boltz create swap response.
    pub fn submarine_from_swap_resp(
        create_swap_response: &CreateSubmarineResponse,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let claim_script = ScriptBuf::from_hex(&create_swap_response.swap_tree.claim_leaf.output)?;
        let refund_script =
            ScriptBuf::from_hex(&create_swap_response.swap_tree.refund_leaf.output)?;

        let claim_instructions = claim_script.instructions();
        let refund_instructions = refund_script.instructions();

        let mut last_op = OP_0;
        let mut hashlock = None;
        let mut timelock = None;

        for instruction in claim_instructions {
            match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.len() == 20 {
                        hashlock = Some(hash160::Hash::from_slice(bytes.as_bytes())?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        for instruction in refund_instructions {
            match instruction {
                Ok(Instruction::Op(opcode)) => last_op = opcode,
                Ok(Instruction::PushBytes(bytes)) => {
                    if last_op == OP_CHECKSIGVERIFY {
                        timelock =
                            Some(LockTime::from_height(script_num_to_u32(bytes.as_bytes())?)?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        let hashlock =
            hashlock.ok_or_else(|| Error::Protocol("No hashlock provided".to_string()))?;

        let timelock =
            timelock.ok_or_else(|| Error::Protocol("No timelock provided".to_string()))?;
        validations::validate_timelock(
            timelock.to_consensus_u32(),
            create_swap_response.timeout_block_height,
        )?;

        let funding_addrs = Address::from_str(&create_swap_response.address)?.assume_checked();

        Ok(BtcSwapScript {
            swap_type: SwapType::Submarine,
            // swap_id: create_swap_response.id.clone(),
            side: None,
            funding_addrs: Some(funding_addrs),
            hashlock,
            receiver_pubkey: create_swap_response.claim_public_key,
            locktime: timelock,
            sender_pubkey: our_pubkey,
        })
    }

    /// Height at which the timelock of this script expires, if it is a
    /// block height.
    pub fn timeout_height(&self) -> Option<u32> {
        self.locktime
            .is_block_height()
            .then(|| self.locktime.to_consensus_u32())
    }

    pub fn musig_keyagg_cache(&self) -> musig::KeyAggCache {
        match (self.swap_type, self.side.clone()) {
            (SwapType::ReverseSubmarine, _) | (SwapType::Chain, Some(Side::Claim)) => {
                let pubkeys = [self.sender_pubkey.inner, self.receiver_pubkey.inner];
                let [a, b] = convert_pubkeys_for_musig(&pubkeys);
                musig::KeyAggCache::new(&[&a, &b])
            }

            (SwapType::Submarine, _) | (SwapType::Chain, _) => {
                let pubkeys = [self.receiver_pubkey.inner, self.sender_pubkey.inner];
                let [a, b] = convert_pubkeys_for_musig(&pubkeys);
                musig::KeyAggCache::new(&[&a, &b])
            }
        }
    }

    /// Create the struct for a reverse swap from a boltz create response.
    pub fn reverse_from_swap_resp(
        reverse_response: &CreateReverseResponse,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let claim_script = ScriptBuf::from_hex(&reverse_response.swap_tree.claim_leaf.output)?;
        let refund_script = ScriptBuf::from_hex(&reverse_response.swap_tree.refund_leaf.output)?;

        let claim_instructions = claim_script.instructions();
        let refund_instructions = refund_script.instructions();

        let mut last_op = OP_0;
        let mut hashlock = None;
        let mut timelock = None;

        for instruction in claim_instructions {
            match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.len() == 20 {
                        hashlock = Some(hash160::Hash::from_slice(bytes.as_bytes())?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        for instruction in refund_instructions {
            match instruction {
                Ok(Instruction::Op(opcode)) => last_op = opcode,
                Ok(Instruction::PushBytes(bytes)) => {
                    if last_op == OP_CHECKSIGVERIFY {
                        timelock =
                            Some(LockTime::from_height(script_num_to_u32(bytes.as_bytes())?)?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        let hashlock =
            hashlock.ok_or_else(|| Error::Protocol("No hashlock provided".to_string()))?;

        let timelock =
            timelock.ok_or_else(|| Error::Protocol("No timelock provided".to_string()))?;
        validations::validate_timelock(
            timelock.to_consensus_u32(),
            u64::from(reverse_response.timeout_block_height),
        )?;

        let funding_addrs = Address::from_str(&reverse_response.lockup_address)?.assume_checked();

        Ok(BtcSwapScript {
            swap_type: SwapType::ReverseSubmarine,
            // swap_id: reverse_response.id.clone(),
            side: None,
            funding_addrs: Some(funding_addrs),
            hashlock,
            receiver_pubkey: our_pubkey,
            locktime: timelock,
            sender_pubkey: reverse_response.refund_public_key,
        })
    }

    /// Create the struct for a chain swap from a boltz create response.
    pub fn chain_from_swap_resp(
        side: Side,
        chain_swap_details: ChainSwapDetails,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let claim_script = ScriptBuf::from_hex(&chain_swap_details.swap_tree.claim_leaf.output)?;
        let refund_script = ScriptBuf::from_hex(&chain_swap_details.swap_tree.refund_leaf.output)?;

        let claim_instructions = claim_script.instructions();
        let refund_instructions = refund_script.instructions();

        let mut last_op = OP_0;
        let mut hashlock = None;
        let mut timelock = None;

        for instruction in claim_instructions {
            match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.len() == 20 {
                        hashlock = Some(hash160::Hash::from_slice(bytes.as_bytes())?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        for instruction in refund_instructions {
            match instruction {
                Ok(Instruction::Op(opcode)) => last_op = opcode,
                Ok(Instruction::PushBytes(bytes)) => {
                    if last_op == OP_CHECKSIGVERIFY {
                        timelock =
                            Some(LockTime::from_height(script_num_to_u32(bytes.as_bytes())?)?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        let hashlock =
            hashlock.ok_or_else(|| Error::Protocol("No hashlock provided".to_string()))?;

        let timelock =
            timelock.ok_or_else(|| Error::Protocol("No timelock provided".to_string()))?;
        validations::validate_timelock(
            timelock.to_consensus_u32(),
            u64::from(chain_swap_details.timeout_block_height),
        )?;

        let funding_addrs = Address::from_str(&chain_swap_details.lockup_address)?.assume_checked();

        let (sender_pubkey, receiver_pubkey) = match side {
            Side::Lockup => (our_pubkey, chain_swap_details.server_public_key),
            Side::Claim => (chain_swap_details.server_public_key, our_pubkey),
        };

        Ok(BtcSwapScript {
            swap_type: SwapType::Chain,
            // swap_id: reverse_response.id.clone(),
            side: Some(side),
            funding_addrs: Some(funding_addrs),
            hashlock,
            receiver_pubkey,
            locktime: timelock,
            sender_pubkey,
        })
    }

    fn claim_script(&self) -> ScriptBuf {
        match self.swap_type {
            SwapType::Submarine => Builder::new()
                .push_opcode(OP_HASH160)
                .push_slice(self.hashlock.to_byte_array())
                .push_opcode(OP_EQUALVERIFY)
                .push_x_only_key(&self.receiver_pubkey.inner.x_only_public_key().0)
                .push_opcode(OP_CHECKSIG)
                .into_script(),

            SwapType::ReverseSubmarine | SwapType::Chain => Builder::new()
                .push_opcode(OP_SIZE)
                .push_int(32)
                .push_opcode(OP_EQUALVERIFY)
                .push_opcode(OP_HASH160)
                .push_slice(self.hashlock.to_byte_array())
                .push_opcode(OP_EQUALVERIFY)
                .push_x_only_key(&self.receiver_pubkey.inner.x_only_public_key().0)
                .push_opcode(OP_CHECKSIG)
                .into_script(),
        }
    }

    fn refund_script(&self) -> ScriptBuf {
        // Refund scripts are same for all swap types
        Builder::new()
            .push_x_only_key(&self.sender_pubkey.inner.x_only_public_key().0)
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_lock_time(self.locktime)
            .push_opcode(OP_CLTV)
            .into_script()
    }

    /// Internally used to convert struct into a bitcoin::Script type
    fn taproot_spendinfo(&self) -> Result<TaprootSpendInfo, Error> {
        let secp = Secp256k1::new();

        // Setup Key Aggregation cache
        // let pubkeys = [self.receiver_pubkey.inner, self.sender_pubkey.inner];

        let key_agg_cache = self.musig_keyagg_cache();

        // Construct the Taproot
        let internal_key = key_agg_cache.agg_pk();

        let taproot_builder = TaprootBuilder::new();

        let taproot_builder =
            taproot_builder.add_leaf_with_ver(1, self.claim_script(), LeafVersion::TapScript)?;
        let taproot_builder =
            taproot_builder.add_leaf_with_ver(1, self.refund_script(), LeafVersion::TapScript)?;

        let taproot_spend_info =
            match taproot_builder.finalize(&secp, convert_xonly_key(internal_key)) {
                Ok(r) => r,
                Err(e) => {
                    return Err(Error::Taproot(format!(
                        "Could not finalize taproot constructions: {e:?}"
                    )))
                }
            };

        // Verify taproot construction, only if we have funding address previously known.
        // Which will be None only for regtest integration tests, so verification will be skipped for them.
        if let Some(funding_address) = &self.funding_addrs {
            let claim_key = taproot_spend_info.output_key();

            let lockup_spk = funding_address.script_pubkey();

            let pubkey_instruction = lockup_spk
                .instructions()
                .last()
                .ok_or(Error::Protocol(
                    "Script should contain at least one instruction".to_string(),
                ))?
                .map_err(|_| Error::Protocol("Failed to parse script instruction".to_string()))?;

            let lockup_xonly_pubkey_bytes = pubkey_instruction.push_bytes().ok_or(
                Error::Protocol("Expected push bytes instruction for pubkey".to_string()),
            )?;

            let lockup_xonly_pubkey =
                XOnlyPublicKey::from_slice(lockup_xonly_pubkey_bytes.as_bytes())?;

            validations::validate_taproot_claim_key(
                &lockup_xonly_pubkey,
                &claim_key.to_x_only_public_key(),
                &claim_key.to_string(),
            )?;

            log::info!("Taproot creation and verification success!");
        }

        Ok(taproot_spend_info)
    }

    /// Get taproot address for the swap script.
    pub fn to_address(&self, network: BitcoinChain) -> Result<Address, Error> {
        let spend_info = self.taproot_spendinfo()?;
        let output_key = spend_info.output_key();

        let network = match network {
            BitcoinChain::Bitcoin => Network::Bitcoin,
            BitcoinChain::BitcoinRegtest => Network::Regtest,
            BitcoinChain::BitcoinTestnet => Network::Testnet,
        };

        Ok(Address::p2tr_tweaked(output_key, network))
    }

    pub fn validate_address(&self, chain: BitcoinChain, address: String) -> Result<(), Error> {
        validations::validate_lockup_address(&self.to_address(chain)?.to_string(), &address)
    }

    /// Get the balance of the script
    pub async fn get_balance<BC: BitcoinClient + ?Sized>(
        &self,
        bitcoin_client: &BC,
    ) -> Result<(u64, i64), Error> {
        bitcoin_client
            .get_address_balance(&self.to_address(bitcoin_client.network())?)
            .await
    }

    /// Fetch (utxo,amount) pairs for all utxos of the script_pubkey of this swap.
    pub async fn fetch_utxos<BC: BitcoinClient + ?Sized>(
        &self,
        bitcoin_client: &BC,
    ) -> Result<Vec<(OutPoint, TxOut)>, Error> {
        bitcoin_client
            .get_address_utxos(&self.to_address(bitcoin_client.network())?)
            .await
    }

    /// Fetch (utxo,amount) pairs for the utxos of confirmed transactions of
    /// the script_pubkey of this swap.
    pub async fn fetch_confirmed_utxos<BC: BitcoinClient + ?Sized>(
        &self,
        bitcoin_client: &BC,
    ) -> Result<Vec<(OutPoint, TxOut)>, Error> {
        bitcoin_client
            .get_confirmed_address_utxos(&self.to_address(bitcoin_client.network())?)
            .await
    }

    pub(crate) async fn fetch_swap_utxo<BC: BitcoinClient + ?Sized>(
        &self,
        lockup_tx: Option<&Transaction>,
        bitcoin_client: &BC,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
        tx_kind: SwapTxKind,
    ) -> Result<(OutPoint, TxOut), Error> {
        let outpoint = match lockup_tx {
            Some(tx) => self.find_utxo(tx, bitcoin_client.network()),
            None => match (self.fetch_utxos(bitcoin_client).await, &tx_kind) {
                (Ok(v), _) => Ok(v.first().cloned()),
                (Err(e), SwapTxKind::Claim) => Err(e),
                (Err(_), SwapTxKind::Refund) => self
                    .fetch_confirmed_lockup_utxo_boltz(bitcoin_client, boltz_client, swap_id)
                    .await
                    .map(Some),
            },
        }?;

        outpoint.ok_or(match (lockup_tx, tx_kind) {
            (None, SwapTxKind::Claim) => Error::LockupNotVisible,
            _ => Error::Protocol("No Bitcoin UTXO detected for this script".to_string()),
        })
    }

    pub(crate) fn find_utxo(
        &self,
        tx: &Transaction,
        network: BitcoinChain,
    ) -> Result<Option<(OutPoint, TxOut)>, Error> {
        let address = self.to_address(network)?;
        Ok(find_utxo(tx, &address.script_pubkey()))
    }

    /// Fetch utxo for script from BoltzApi
    pub async fn fetch_lockup_utxo_boltz(
        &self,
        network: BitcoinChain,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
        tx_kind: SwapTxKind,
    ) -> Result<Option<(OutPoint, TxOut)>, Error> {
        let tx = self
            .fetch_lockup_tx_boltz(boltz_client, swap_id, tx_kind)
            .await?;
        self.find_utxo(&tx, network)
    }

    pub(crate) async fn fetch_confirmed_lockup_utxo_boltz<BC: BitcoinClient + ?Sized>(
        &self,
        bitcoin_client: &BC,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
    ) -> Result<(OutPoint, TxOut), Error> {
        let boltz_tx = self
            .fetch_lockup_tx_boltz(boltz_client, swap_id, SwapTxKind::Refund)
            .await?;
        self.confirm_lockup_tx(&boltz_tx, bitcoin_client).await
    }

    pub(crate) async fn confirm_lockup_tx<BC: BitcoinClient + ?Sized>(
        &self,
        boltz_tx: &Transaction,
        bitcoin_client: &BC,
    ) -> Result<(OutPoint, TxOut), Error> {
        let txid = boltz_tx.compute_txid();
        let tx = bitcoin_client.get_tx(txid).await?;
        validations::validate_chain_lockup_txid(&tx.compute_txid(), &txid)?;
        self.find_utxo(&tx, bitcoin_client.network())?
            .ok_or(Error::Protocol(
                "No Bitcoin UTXO detected for this script".to_string(),
            ))
    }

    async fn fetch_lockup_tx_boltz(
        &self,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
        tx_kind: SwapTxKind,
    ) -> Result<Transaction, Error> {
        let (expected_txid, hex) = match self.swap_type {
            SwapType::Chain => match tx_kind {
                SwapTxKind::Claim => {
                    let chain_txs = boltz_client.get_chain_txs(swap_id).await?;
                    let transaction = chain_txs
                        .server_lock
                        .ok_or(Error::Protocol(
                            "No server_lock transaction for Chain Swap available".to_string(),
                        ))?
                        .transaction;
                    (transaction.id, transaction.hex)
                }
                SwapTxKind::Refund => {
                    let chain_txs = boltz_client.get_chain_txs(swap_id).await?;
                    let transaction = chain_txs
                        .user_lock
                        .ok_or(Error::Protocol(
                            "No user_lock transaction for Chain Swap available".to_string(),
                        ))?
                        .transaction;
                    (transaction.id, transaction.hex)
                }
            },
            SwapType::ReverseSubmarine => {
                let transaction = boltz_client.get_reverse_tx(swap_id).await?;
                (transaction.id, transaction.hex)
            }
            SwapType::Submarine => {
                let transaction = boltz_client.get_submarine_tx(swap_id).await?;
                (transaction.id, transaction.hex)
            }
        };
        let hex = hex.ok_or(Error::Hex(
            "No transaction hex found in boltz response".to_string(),
        ))?;
        let expected_txid = Txid::from_str(&expected_txid)
            .map_err(|e| Error::Protocol(format!("Invalid lockup transaction ID: {e}")))?;
        let tx: Transaction = deserialize(&hex::decode(hex)?)?;
        let actual_txid = tx.compute_txid();
        validations::validate_boltz_lockup_txid(&actual_txid, &expected_txid)?;
        Ok(tx)
    }
}

/// A structure representing either a Claim or a Refund Tx.
/// This Tx spends from the HTLC.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct BtcSwapTx {
    pub kind: SwapTxKind, // These fields needs to be public to do manual creation in IT.
    pub swap_script: BtcSwapScript,
    pub output_address: Address,
    /// Extra fixed-amount outputs paid in addition to `output_address`.
    /// `output_address` receives the remainder (input - fee - sum of these)
    /// and always stays at output index 0.
    pub additional_outputs: Vec<(Address, u64)>,
    /// All utxos for the script_pubkey of this swap, at this point in time:
    /// - the initial lockup utxo, if not yet spent (claimed or refunded)
    /// - any further utxos, if not yet spent
    pub utxos: Vec<(OutPoint, TxOut)>,
    /// Chain tip, margin and opt-in that keep signing away from the lockup
    /// timeout.
    pub timeout_guard: TimeoutGuard,
}

impl BtcSwapTx {
    /// Checks that the first lockup UTXO holds exactly `expected_amount`
    /// satoshis.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::verify_server_lockup`](crate::ReverseSwap::verify_server_lockup)
    /// or [`ChainSwap::verify_server_lockup`](crate::ChainSwap::verify_server_lockup).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::verify_server_lockup or ChainSwap::verify_server_lockup"
    )]
    pub fn validate_lockup_amount(&self, expected_amount: u64) -> Result<(), Error> {
        let actual_amount = self
            .utxos
            .first()
            .ok_or(Error::Protocol(
                "No Bitcoin UTXO available for amount validation".to_string(),
            ))?
            .1
            .value;
        validations::validate_exact_lockup_amount(actual_amount, Amount::from_sat(expected_amount))
    }

    /// Craft a new ClaimTx. Only works for Reverse and Chain Swaps.
    /// Returns None, if the HTLC utxo doesn't exist for the swap.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    #[allow(deprecated)]
    pub async fn new_claim<BC: BitcoinClient + ?Sized>(
        swap_script: BtcSwapScript,
        claim_address: String,
        bitcoin_client: &BC,
        boltz_client: &BoltzApiClientV2,
        swap_id: String,
    ) -> Result<BtcSwapTx, Error> {
        let utxo = swap_script
            .fetch_swap_utxo(
                None,
                bitcoin_client,
                boltz_client,
                &swap_id,
                SwapTxKind::Claim,
            )
            .await?;
        let tip_height = bitcoin_client.get_tip_height().await?;
        Ok(
            Self::new_claim_with_utxo(swap_script, claim_address, bitcoin_client, utxo)?
                .with_tip_height(tip_height),
        )
    }

    /// Craft a new ClaimTx from a confirmed lockup only, so Boltz cannot
    /// double-spend the lockup after a claim reveals the preimage. Fails with
    /// [`Error::LockupNotConfirmed`], for the caller to retry, until the chain
    /// client sees an output at the script confirmed. Takes the largest
    /// confirmed output, and has no amount to compare it with: check it with
    /// [`Self::validate_lockup_amount`] before signing.
    /// Only works for Reverse and Chain Swaps.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    #[allow(deprecated)]
    pub async fn new_claim_confirmed<BC: BitcoinClient + ?Sized>(
        swap_script: BtcSwapScript,
        claim_address: String,
        bitcoin_client: &BC,
    ) -> Result<BtcSwapTx, Error> {
        let utxo = swap_script
            .fetch_confirmed_utxos(bitcoin_client)
            .await?
            .into_iter()
            .max_by_key(|utxo| utxo.1.value)
            .ok_or(Error::LockupNotConfirmed)?;
        let tip_height = bitcoin_client.get_tip_height().await?;
        Ok(
            Self::new_claim_with_utxo(swap_script, claim_address, bitcoin_client, utxo)?
                .with_tip_height(tip_height),
        )
    }

    /// Craft a new ClaimTx from a caller-provided lockup UTXO, without any Boltz
    /// API access. Obtain the UTXO from the Electrum-only [`Self::fetch_utxos`].
    /// Only works for Reverse and Chain Swaps.
    /// The chain tip is not queried: set it with [`Self::with_tip_height`].
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    pub fn new_claim_with_utxo<BC: BitcoinClient + ?Sized>(
        swap_script: BtcSwapScript,
        claim_address: String,
        bitcoin_client: &BC,
        utxo: (OutPoint, TxOut),
    ) -> Result<BtcSwapTx, Error> {
        if swap_script.swap_type == SwapType::Submarine {
            return Err(Error::Protocol(
                "Claim transactions cannot be constructed for Submarine swaps.".to_string(),
            ));
        }

        let address = parse_output_address(&claim_address, bitcoin_client.network())?;

        Ok(BtcSwapTx {
            kind: SwapTxKind::Claim,
            swap_script,
            output_address: address,
            additional_outputs: Vec::new(),
            utxos: vec![utxo], // When claiming, we only consider the first utxo
            timeout_guard: TimeoutGuard::default(),
        })
    }

    /// Set the timeout margin in blocks, 1 to 255 (default 3). Zero is
    /// rejected. Within the margin of the lockup timeout (`tip + margin >=
    /// timeout`) nothing is signed together with Boltz: the transaction is
    /// built on the script path instead.
    pub fn with_timeout_margin(mut self, blocks: u8) -> Result<Self, Error> {
        self.timeout_guard = self.timeout_guard.with_margin(blocks)?;
        Ok(self)
    }

    /// Set the height of the chain tip the lockup timeout is compared with.
    /// The constructors that query the chain client set it themselves;
    /// [`Self::new_claim_with_utxo`] and
    /// [`Self::new_refund_with_utxo`] do not, so call this after them.
    /// While it is not set, cooperative signing is refused with an error and
    /// script-path signing proceeds without any timeout check.
    pub fn with_tip_height(mut self, tip_height: u32) -> Self {
        self.timeout_guard = self.timeout_guard.with_tip_height(tip_height);
        self
    }

    /// Allow signing a claim at or after the lockup timeout, which otherwise
    /// fails with [`Error::LockupTimeoutReached`]. Only for when the preimage
    /// is already public: Boltz's refund is valid by then, so the claim races
    /// it.
    pub fn with_claim_after_timeout(mut self, claim_after_timeout: bool) -> Self {
        self.timeout_guard = self
            .timeout_guard
            .with_claim_after_timeout(claim_after_timeout);
        self
    }

    /// Add fixed-amount outputs (in satoshis) paid in addition to the primary
    /// output address. The primary output receives the remainder
    /// (input - fee - sum of additional outputs) and stays at output index 0,
    /// with the additional outputs following in the given order.
    ///
    /// Calling this again replaces the previously set list. Construction
    /// enforces balance (no overflow, no overspend) and rejects any output —
    /// including the computed primary remainder — below the dust threshold
    /// for its script type: a transaction that cannot be relayed cannot
    /// confirm before the swap timeout. Cooperative signing commits to every
    /// output, including the additional ones.
    pub fn with_additional_outputs(mut self, additional_outputs: Vec<(Address, u64)>) -> Self {
        self.additional_outputs = additional_outputs;
        self
    }

    /// Construct a RefundTX corresponding to the swap_script. Only works for Submarine and Chain Swaps.
    /// Returns None, if the HTLC UTXO for the swap doesn't exist in blockhcian.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::refund`](crate::SubmarineSwap::refund) or
    /// [`ChainSwap::refund`](crate::ChainSwap::refund).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::refund or ChainSwap::refund"
    )]
    pub async fn new_refund<BC: BitcoinClient + ?Sized>(
        swap_script: BtcSwapScript,
        refund_address: &str,
        bitcoin_client: &BC,
        boltz_client: &BoltzApiClientV2,
        swap_id: String,
    ) -> Result<BtcSwapTx, Error> {
        if swap_script.swap_type == SwapType::ReverseSubmarine {
            return Err(Error::Protocol(
                "Refund Txs cannot be constructed for Reverse Submarine Swaps.".to_string(),
            ));
        }

        let address = parse_output_address(refund_address, bitcoin_client.network())?;

        let utxos = match swap_script.fetch_utxos(bitcoin_client).await {
            Ok(r) => r,
            Err(_) => vec![
                swap_script
                    .fetch_confirmed_lockup_utxo_boltz(bitcoin_client, boltz_client, &swap_id)
                    .await?,
            ],
        };

        match utxos.is_empty() {
            true => Err(Error::Protocol(
                "No Bitcoin UTXO detected for this script".to_string(),
            )),
            false => Ok(BtcSwapTx {
                kind: SwapTxKind::Refund,
                swap_script,
                output_address: address,
                additional_outputs: Vec::new(),
                utxos,
                timeout_guard: TimeoutGuard::default()
                    .with_tip_height(bitcoin_client.get_tip_height().await?),
            }),
        }
    }

    /// Construct a RefundTx from caller-provided lockup UTXOs, without any Boltz
    /// API access. Obtain the UTXOs from the Electrum-only [`Self::fetch_utxos`].
    /// Only works for Submarine and Chain Swaps.
    /// The chain tip is not queried: set it with [`Self::with_tip_height`].
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::refund`](crate::SubmarineSwap::refund) or
    /// [`ChainSwap::refund`](crate::ChainSwap::refund).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::refund or ChainSwap::refund"
    )]
    pub fn new_refund_with_utxo<BC: BitcoinClient + ?Sized>(
        swap_script: BtcSwapScript,
        refund_address: &str,
        bitcoin_client: &BC,
        utxos: Vec<(OutPoint, TxOut)>,
    ) -> Result<BtcSwapTx, Error> {
        if swap_script.swap_type == SwapType::ReverseSubmarine {
            return Err(Error::Protocol(
                "Refund Txs cannot be constructed for Reverse Submarine Swaps.".to_string(),
            ));
        }

        if utxos.is_empty() {
            return Err(Error::Protocol(
                "No Bitcoin UTXO detected for this script".to_string(),
            ));
        }

        let address = parse_output_address(refund_address, bitcoin_client.network())?;

        Ok(BtcSwapTx {
            kind: SwapTxKind::Refund,
            swap_script,
            output_address: address,
            additional_outputs: Vec::new(),
            utxos,
            timeout_guard: TimeoutGuard::default(),
        })
    }

    /// Compute the Musig partial signature.
    /// This is used to cooperatively settle a Submarine or Chain Swap.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::cooperative_claim`](crate::SubmarineSwap::cooperative_claim)
    /// or [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::cooperative_claim or ChainSwap::claim"
    )]
    pub fn partial_sign(
        &self,
        keys: &Keypair,
        pub_nonce: &str,
        transaction_hash: &str,
    ) -> Result<(musig::PartialSignature, musig::PublicNonce), Error> {
        self.swap_script
            .partial_sign(keys, pub_nonce, transaction_hash)
    }

    /// Sign a claim transaction.
    /// Errors if called on a Submarine Swap or Refund Tx.
    /// If the claim is cooperative, provide the other party's partial sigs.
    /// If this is None, transaction will be claimed via taproot script path.
    /// Fails, before anything is signed or sent to Boltz, unless the lockup
    /// holds exactly `expected_amount` satoshis.
    ///
    /// Within the timeout margin of the lockup timeout a cooperative claim is
    /// built on the script path instead, without contacting Boltz. At or after
    /// the timeout the claim fails with [`Error::LockupTimeoutReached`] unless
    /// [`Self::with_claim_after_timeout`] allows it. A cooperative claim
    /// without a known chain tip is refused.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    #[allow(deprecated)]
    pub async fn sign_claim(
        &self,
        keys: &Keypair,
        preimage: &Preimage,
        expected_amount: u64,
        fee: Fee,
        is_cooperative: Option<Cooperative<'_>>,
    ) -> Result<Transaction, Error> {
        if self.swap_script.swap_type == SwapType::Submarine {
            return Err(Error::Protocol(
                "Claim Tx signing is not applicable for Submarine Swaps".to_string(),
            ));
        }

        if self.kind == SwapTxKind::Refund {
            return Err(Error::Protocol(
                "Cannot sign claim with refund-type BtcSwapTx".to_string(),
            ));
        }

        if self.utxos.is_empty() {
            return Err(Error::Protocol(
                "No Bitcoin UTXO available for claim transaction".to_string(),
            ));
        }

        validations::validate_preimage_hashlock(
            preimage,
            &self.swap_script.hashlock,
            "No preimage provided while signing.",
        )?;
        self.validate_lockup_amount(expected_amount)?;

        let is_cooperative = match self
            .timeout_guard
            .claim_cooperative(self.swap_script.timeout_height(), is_cooperative.is_some())?
        {
            true => is_cooperative,
            false => None,
        };

        let mut claim_tx = create_tx_with_fee(
            fee,
            |fee| self.create_claim(keys, preimage, fee, is_cooperative.is_some()),
            |tx| tx.vsize(),
        )?;

        // If it's a cooperative claim, compute the Musig2 Aggregate Signature and use Keypath spending
        if let Some(Cooperative {
            boltz_api,
            swap_id,
            signature,
        }) = is_cooperative
        {
            let secp = Secp256k1::new();

            // Start the Musig session
            // Step 1: Get the sighash
            let claim_tx_taproot_hash = SighashCache::new(claim_tx.clone())
                .taproot_key_spend_signature_hash(
                    0,
                    &Prevouts::All(&[&self.utxos.first().unwrap().1]),
                    bitcoin::TapSighashType::Default,
                )?;

            let msg = *claim_tx_taproot_hash.as_byte_array();

            // Step 2: Get the Public and Secret nonces
            let mut key_agg_cache = self.swap_script.musig_keyagg_cache();

            let tweak = Scalar::from_be_bytes(
                *self
                    .swap_script
                    .taproot_spendinfo()?
                    .tap_tweak()
                    .as_byte_array(),
            )?;

            let _ = key_agg_cache.pubkey_xonly_tweak_add(&tweak)?;

            let mut extra_rand = [0u8; 32];
            OsRng.fill_bytes(&mut extra_rand);

            let musig_keys = convert_keypair(keys);
            let (claim_sec_nonce, claim_pub_nonce) = musig::new_nonce_pair(
                musig::SessionSecretRand::assume_uniformly_random(rng_32b()),
                Some(&key_agg_cache),
                Some(musig_keys.secret_key()),
                convert_public_key(keys.public_key()),
                Some(&msg),
                Some(extra_rand),
            );

            // Step 7: Get boltz's partial sig
            let claim_tx_hex = claim_tx.serialize().to_lower_hex_string();
            let witness = async {
                let partial_sig_resp = match self.swap_script.swap_type {
                    SwapType::Chain => {
                        boltz_api
                            .post_chain_claim_tx_details(
                                &swap_id,
                                preimage,
                                signature,
                                ToSign {
                                    pub_nonce: claim_pub_nonce.serialize().to_lower_hex_string(),
                                    transaction: claim_tx_hex,
                                    index: 0,
                                },
                            )
                            .await
                    }
                    SwapType::ReverseSubmarine => {
                        boltz_api
                            .get_reverse_partial_sig(
                                &swap_id,
                                preimage,
                                &claim_pub_nonce,
                                &claim_tx_hex,
                            )
                            .await
                    }
                    _ => Err(Error::Protocol(format!(
                        "Cannot get partial sig for {:?} Swap",
                        self.swap_script.swap_type
                    ))),
                }?;

                let boltz_public_nonce = musig::PublicNonce::from_str(&partial_sig_resp.pub_nonce)?;

                let boltz_partial_sig =
                    musig::PartialSignature::from_str(&partial_sig_resp.partial_signature)?;

                // Aggregate Our's and Other's Nonce and start the Musig session.
                let agg_nonce =
                    musig::AggregatedNonce::new(&[&boltz_public_nonce, &claim_pub_nonce]);

                let musig_session = musig::Session::new(&key_agg_cache, agg_nonce, &msg);

                // Verify the Boltz's sig.
                let boltz_partial_sig_verify = musig_session.partial_verify(
                    &key_agg_cache,
                    &boltz_partial_sig,
                    &boltz_public_nonce,
                    convert_public_key(self.swap_script.sender_pubkey.inner),
                );

                validations::validate_boltz_partial_signature_bitcoin(boltz_partial_sig_verify)?;

                let our_partial_sig = musig_session.partial_sign(
                    claim_sec_nonce,
                    &convert_keypair(keys),
                    &key_agg_cache,
                );

                let schnorr_sig = musig_session
                    .partial_sig_agg(&[&boltz_partial_sig, &our_partial_sig])
                    .assume_valid();

                let final_schnorr_sig = Signature {
                    signature: convert_schnorr_signature(schnorr_sig),
                    sighash_type: TapSighashType::Default,
                };

                let output_key = self.swap_script.taproot_spendinfo()?.output_key();

                secp.verify_schnorr(
                    &final_schnorr_sig.signature,
                    &bitcoin::secp256k1::Message::from_digest_slice(&msg)?,
                    &output_key.to_x_only_public_key(),
                )?;

                let mut witness = Witness::new();
                witness.push(final_schnorr_sig.to_vec());
                Ok(witness)
            }
            .await
            .map_err(Error::preimage_sent)?;

            claim_tx.input[0].witness = witness;
        }

        Ok(claim_tx)
    }

    /// Build the payment outputs: the primary output (which receives the
    /// remainder) at index 0, followed by any additional fixed-amount outputs.
    ///
    /// Zero-valued outputs are consensus-valid and accepted here; construction
    /// rejects any output, including the computed primary remainder, below
    /// the dust threshold for its script type.
    fn create_payment_outputs(
        &self,
        input_value: Amount,
        absolute_fees: u64,
    ) -> Result<Vec<TxOut>, Error> {
        let total_additional =
            self.additional_outputs
                .iter()
                .try_fold(0u64, |sum, (_, amount)| {
                    sum.checked_add(*amount).ok_or(Error::Protocol(
                        "Additional output amounts overflow.".to_string(),
                    ))
                })?;

        let primary_value = input_value
            .checked_sub(Amount::from_sat(absolute_fees))
            .and_then(|value| value.checked_sub(Amount::from_sat(total_additional)))
            .ok_or(Error::Protocol(format!(
                "Output value {} is less than fees {absolute_fees} plus additional outputs {total_additional}",
                input_value.to_sat()
            )))?;

        let mut outputs = Vec::with_capacity(1 + self.additional_outputs.len());
        let primary_spk = self.output_address.script_pubkey();
        let primary_dust = primary_spk.minimal_non_dust();
        if primary_value < primary_dust {
            return Err(Error::Protocol(format!(
                "Primary output of {} sat is below the {} sat dust threshold; a dust output cannot be relayed and a swap transaction that cannot confirm risks the timeout",
                primary_value.to_sat(),
                primary_dust.to_sat()
            )));
        }
        outputs.push(TxOut {
            script_pubkey: primary_spk,
            value: primary_value,
        });
        for (address, amount) in &self.additional_outputs {
            let script_pubkey = address.script_pubkey();
            let dust = script_pubkey.minimal_non_dust();
            let value = Amount::from_sat(*amount);
            if value < dust {
                return Err(Error::Protocol(format!(
                    "Additional output of {amount} sat to {address} is below the {} sat dust threshold",
                    dust.to_sat()
                )));
            }
            outputs.push(TxOut {
                script_pubkey,
                value,
            });
        }

        Ok(outputs)
    }

    fn create_claim(
        &self,
        keys: &Keypair,
        preimage: &Preimage,
        absolute_fees: u64,
        is_cooperative: bool,
    ) -> Result<Transaction, Error> {
        let preimage_bytes = preimage.bytes.ok_or(Error::Protocol(
            "No preimage provided while signing.".to_string(),
        ))?;

        // For claim, we only consider 1 utxo
        let utxo = self.utxos.first().ok_or(Error::Protocol(
            "No Bitcoin UTXO detected for this script".to_string(),
        ))?;

        let txin = TxIn {
            previous_output: utxo.0,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            script_sig: ScriptBuf::new(),
            witness: Witness::new(),
        };

        let output = self.create_payment_outputs(utxo.1.value, absolute_fees)?;

        let mut claim_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![txin],
            output,
        };

        if is_cooperative {
            claim_tx.input[0].witness = Self::stubbed_cooperative_witness();
        } else {
            let secp = Secp256k1::new();

            // If Non-Cooperative claim use the Script Path spending
            claim_tx.input[0].sequence = Sequence::ZERO;

            let leaf_hash =
                TapLeafHash::from_script(&self.swap_script.claim_script(), LeafVersion::TapScript);

            let sighash = SighashCache::new(claim_tx.clone()).taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[&utxo.1]),
                leaf_hash,
                TapSighashType::Default,
            )?;

            let msg = Message::from_digest_slice(sighash.as_byte_array())?;

            let signature = secp.sign_schnorr(&msg, keys);

            let final_sig = Signature {
                signature,
                sighash_type: TapSighashType::Default,
            };

            let control_block = self
                .swap_script
                .taproot_spendinfo()?
                .control_block(&(self.swap_script.claim_script(), LeafVersion::TapScript))
                .ok_or(Error::Taproot(
                    "Control block calculation failed".to_string(),
                ))?;

            let mut witness = Witness::new();

            witness.push(final_sig.to_vec());
            witness.push(preimage_bytes);
            witness.push(self.swap_script.claim_script().as_bytes());
            witness.push(control_block.serialize());

            claim_tx.input[0].witness = witness;
        }

        Ok(claim_tx)
    }

    /// Sign a refund transaction.
    /// Errors if called for a Reverse Swap.
    ///
    /// Within the timeout margin of the lockup timeout, and after it, a
    /// cooperative refund is built on the script path instead, without
    /// contacting Boltz. A cooperative refund without a known chain tip is
    /// refused.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::refund`](crate::SubmarineSwap::refund) or
    /// [`ChainSwap::refund`](crate::ChainSwap::refund).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::refund or ChainSwap::refund"
    )]
    pub async fn sign_refund(
        &self,
        keys: &Keypair,
        fee: Fee,
        is_cooperative: Option<Cooperative<'_>>,
    ) -> Result<Transaction, Error> {
        if self.swap_script.swap_type == SwapType::ReverseSubmarine {
            return Err(Error::Protocol(
                "Refund Tx signing is not applicable for Reverse Submarine Swaps".to_string(),
            ));
        }

        if self.kind == SwapTxKind::Claim {
            return Err(Error::Protocol(
                "Cannot sign refund with a claim-type BtcSwapTx".to_string(),
            ));
        }

        let is_cooperative = match self
            .timeout_guard
            .refund_cooperative(self.swap_script.timeout_height(), is_cooperative.is_some())?
        {
            true => is_cooperative,
            false => None,
        };

        let mut refund_tx = create_tx_with_fee(
            fee,
            |fee| self.create_refund(keys, fee, is_cooperative.is_some()),
            |tx| tx.vsize(),
        )?;

        if let Some(Cooperative {
            boltz_api, swap_id, ..
        }) = is_cooperative
        {
            let secp = Secp256k1::new();

            // Start the Musig session
            refund_tx.lock_time = LockTime::ZERO; // No locktime for cooperative spend

            for input_index in 0..refund_tx.input.len() {
                // Step 1: Get the sighash
                let tx_outs: Vec<&TxOut> = self.utxos.iter().map(|(_, out)| out).collect();
                let refund_tx_taproot_hash = SighashCache::new(refund_tx.clone())
                    .taproot_key_spend_signature_hash(
                        input_index,
                        &Prevouts::All(&tx_outs),
                        bitcoin::TapSighashType::Default,
                    )?;

                let msg = *refund_tx_taproot_hash.as_byte_array();

                // Step 2: Get the Public and Secret nonces
                let mut key_agg_cache = self.swap_script.musig_keyagg_cache();

                let tweak = Scalar::from_be_bytes(
                    *self
                        .swap_script
                        .taproot_spendinfo()?
                        .tap_tweak()
                        .as_byte_array(),
                )?;

                let _ = key_agg_cache.pubkey_xonly_tweak_add(&tweak)?;

                let mut extra_rand = [0u8; 32];
                OsRng.fill_bytes(&mut extra_rand);

                let musig_keys = convert_keypair(keys);
                let (sec_nonce, pub_nonce) = musig::new_nonce_pair(
                    musig::SessionSecretRand::assume_uniformly_random(rng_32b()),
                    Some(&key_agg_cache),
                    Some(musig_keys.secret_key()),
                    convert_public_key(keys.public_key()),
                    Some(&msg),
                    Some(extra_rand),
                );

                // Step 7: Get boltz's partial sig
                let refund_tx_hex = refund_tx.serialize().to_lower_hex_string();
                let partial_sig_resp = match self.swap_script.swap_type {
                    SwapType::Chain => {
                        boltz_api
                            .get_chain_partial_sig(
                                &swap_id,
                                input_index,
                                &pub_nonce,
                                &refund_tx_hex,
                            )
                            .await
                    }
                    SwapType::Submarine => {
                        boltz_api
                            .get_submarine_partial_sig(
                                &swap_id,
                                input_index,
                                &pub_nonce,
                                &refund_tx_hex,
                            )
                            .await
                    }
                    _ => Err(Error::Protocol(format!(
                        "Cannot get partial sig for {:?} Swap",
                        self.swap_script.swap_type
                    ))),
                }?;

                let boltz_public_nonce = musig::PublicNonce::from_str(&partial_sig_resp.pub_nonce)?;

                let boltz_partial_sig =
                    musig::PartialSignature::from_str(&partial_sig_resp.partial_signature)?;

                // Aggregate Our's and Other's Nonce and start the Musig session.
                let agg_nonce = musig::AggregatedNonce::new(&[&boltz_public_nonce, &pub_nonce]);

                let musig_session = musig::Session::new(&key_agg_cache, agg_nonce, &msg);

                // Verify the Boltz's sig.
                let boltz_partial_sig_verify = musig_session.partial_verify(
                    &key_agg_cache,
                    &boltz_partial_sig,
                    &boltz_public_nonce,
                    convert_public_key(self.swap_script.receiver_pubkey.inner), //boltz key
                );

                validations::validate_boltz_partial_signature_bitcoin(boltz_partial_sig_verify)?;

                let our_partial_sig =
                    musig_session.partial_sign(sec_nonce, &convert_keypair(keys), &key_agg_cache);

                let schnorr_sig = musig_session
                    .partial_sig_agg(&[&boltz_partial_sig, &our_partial_sig])
                    .assume_valid();

                let final_schnorr_sig = Signature {
                    signature: convert_schnorr_signature(schnorr_sig),
                    sighash_type: TapSighashType::Default,
                };

                let output_key = self.swap_script.taproot_spendinfo()?.output_key();

                secp.verify_schnorr(
                    &final_schnorr_sig.signature,
                    &bitcoin::secp256k1::Message::from_digest_slice(&msg)?,
                    &output_key.to_x_only_public_key(),
                )?;

                let mut witness = Witness::new();
                witness.push(final_schnorr_sig.to_vec());
                refund_tx.input[input_index].witness = witness;
            }
        }

        Ok(refund_tx)
    }

    fn create_refund(
        &self,
        keys: &Keypair,
        absolute_fees: u64,
        is_cooperative: bool,
    ) -> Result<Transaction, Error> {
        let utxos_amount = self
            .utxos
            .iter()
            .fold(Amount::ZERO, |acc, (_, txo)| acc + txo.value);
        let output = self.create_payment_outputs(utxos_amount, absolute_fees)?;

        let unsigned_inputs = self
            .utxos
            .iter()
            .map(|(outpoint, _txo)| TxIn {
                previous_output: *outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            })
            .collect();

        let mut refund_tx = Transaction {
            version: Version::TWO,
            lock_time: self.swap_script.locktime,
            input: unsigned_inputs,
            output,
        };

        let tx_outs: Vec<&TxOut> = self.utxos.iter().map(|(_, out)| out).collect();

        if is_cooperative {
            for index in 0..refund_tx.input.len() {
                refund_tx.input[index].witness = Self::stubbed_cooperative_witness();
            }
        } else {
            let leaf_hash =
                TapLeafHash::from_script(&self.swap_script.refund_script(), LeafVersion::TapScript);

            let control_block = self
                .swap_script
                .taproot_spendinfo()?
                .control_block(&(
                    self.swap_script.refund_script().clone(),
                    LeafVersion::TapScript,
                ))
                .ok_or(Error::Protocol(
                    "Control block calculation failed".to_string(),
                ))?;

            // Input sequence has to be set for all inputs before signing
            for input_index in 0..refund_tx.input.len() {
                refund_tx.input[input_index].sequence = Sequence::ZERO;
            }

            for input_index in 0..refund_tx.input.len() {
                let sighash = SighashCache::new(refund_tx.clone())
                    .taproot_script_spend_signature_hash(
                        input_index,
                        &Prevouts::All(&tx_outs),
                        leaf_hash,
                        TapSighashType::Default,
                    )?;

                let msg = Message::from_digest_slice(sighash.as_byte_array())?;

                let signature = Secp256k1::new().sign_schnorr(&msg, keys);

                let final_sig = Signature {
                    signature,
                    sighash_type: TapSighashType::Default,
                };

                let mut witness = Witness::new();
                witness.push(final_sig.to_vec());
                witness.push(self.swap_script.refund_script().as_bytes());
                witness.push(control_block.serialize());
                refund_tx.input[input_index].witness = witness;
            }
        }

        Ok(refund_tx)
    }

    fn stubbed_cooperative_witness() -> Witness {
        let mut witness = Witness::new();
        // Stub because we don't want to create cooperative signatures here
        // but still be able to have an accurate size estimation
        witness.push([0; 64]);
        witness
    }

    /// Calculate the size of a transaction.
    /// Use this before calling drain to help calculate the absolute fees.
    /// Multiply the size by the fee_rate to get the absolute fees.
    ///
    /// Stays public, without a deprecation, until the swap handles offer a
    /// size estimate.
    pub fn size(&self, keys: &Keypair, is_cooperative: bool) -> Result<usize, Error> {
        let dummy_abs_fee = 1;
        let tx = match self.kind {
            SwapTxKind::Claim => {
                let preimage = Preimage::from_vec([0; 32].to_vec())?;
                self.create_claim(keys, &preimage, dummy_abs_fee, is_cooperative)?
            }
            SwapTxKind::Refund => self.create_refund(keys, dummy_abs_fee, is_cooperative)?,
        };
        Ok(tx.vsize())
    }

    /// Broadcast transaction to the network.
    ///
    /// Deprecated: this will become private. Use
    /// [`ChainClient::broadcast_tx`](crate::swaps::ChainClient::broadcast_tx).
    #[deprecated(note = "low-level, will become private; use ChainClient::broadcast_tx")]
    pub async fn broadcast<BC: BitcoinClient + ?Sized>(
        &self,
        signed_tx: &Transaction,
        bitcoin_client: &BC,
    ) -> Result<Txid, Error> {
        bitcoin_client.broadcast_tx(signed_tx).await
    }
}

impl SwapScriptCommon for BtcSwapScript {
    fn swap_type(&self) -> SwapType {
        self.swap_type
    }

    fn receiver_pubkey(&self) -> PublicKey {
        self.receiver_pubkey
    }

    /// Compute the Musig partial signature.
    /// This is used to cooperatively settle a Submarine or Chain Swap.
    fn partial_sign(
        &self,
        keys: &Keypair,
        pub_nonce: &str,
        transaction_hash: &str,
    ) -> Result<(musig::PartialSignature, musig::PublicNonce), Error> {
        // Step 1: Start with a Musig KeyAgg Cache

        let mut key_agg_cache = self.musig_keyagg_cache();

        let tweak = Scalar::from_be_bytes(*self.taproot_spendinfo()?.tap_tweak().as_byte_array())?;

        let _ = key_agg_cache.pubkey_xonly_tweak_add(&tweak)?;

        let msg = hex_to_bytes32(transaction_hash)?;

        // Step 4: Start the Musig2 Signing session
        let mut extra_rand = [0u8; 32];
        OsRng.fill_bytes(&mut extra_rand);

        let musig_keys = convert_keypair(keys);
        let (gen_sec_nonce, gen_pub_nonce) = musig::new_nonce_pair(
            musig::SessionSecretRand::assume_uniformly_random(rng_32b()),
            Some(&key_agg_cache),
            Some(musig_keys.secret_key()),
            convert_public_key(keys.public_key()),
            Some(&msg),
            Some(extra_rand),
        );

        let boltz_nonce = musig::PublicNonce::from_str(pub_nonce)?;

        let agg_nonce = musig::AggregatedNonce::new(&[&boltz_nonce, &gen_pub_nonce]);

        let musig_session = musig::Session::new(&key_agg_cache, agg_nonce, &msg);

        let partial_sig =
            musig_session.partial_sign(gen_sec_nonce, &convert_keypair(keys), &key_agg_cache);

        Ok((partial_sig, gen_pub_nonce))
    }
}

fn convert_pubkeys_for_musig(
    pubkeys: &[bitcoin::secp256k1::PublicKey; 2],
) -> [secp256k1_musig::PublicKey; 2] {
    [
        convert_public_key(pubkeys[0]),
        convert_public_key(pubkeys[1]),
    ]
}

fn convert_xonly_key(key: secp256k1_musig::XOnlyPublicKey) -> bitcoin::XOnlyPublicKey {
    bitcoin::XOnlyPublicKey::from_slice(&key.to_byte_array()[..]).expect("xonly key size matches")
}

fn convert_public_key(key: bitcoin::secp256k1::PublicKey) -> secp256k1_musig::PublicKey {
    secp256k1_musig::PublicKey::from_slice(&key.serialize()[..]).expect("public key size matches")
}

fn convert_keypair(keys: &bitcoin::secp256k1::Keypair) -> secp256k1_musig::Keypair {
    secp256k1_musig::Keypair::from_secret_bytes(keys.secret_bytes()).expect("keypair size matches")
}

fn convert_schnorr_signature(
    schnorr_sig: secp256k1_musig::schnorr::Signature,
) -> bitcoin::secp256k1::schnorr::Signature {
    bitcoin::secp256k1::schnorr::Signature::from_slice(schnorr_sig.as_byte_array())
        .expect("signature size matches")
}

#[cfg(test)]
#[allow(deprecated)]
pub(crate) mod tests {
    use super::*;
    use crate::util::secrets::Preimage;
    use bitcoin::key::rand::thread_rng;
    use bitcoin::{CompressedPublicKey, Network, TxOut};

    const FUNDING_SAT: u64 = 100_000;
    const FEE_SAT: u64 = 500;

    fn p2wpkh_address(secp: &Secp256k1<bitcoin::secp256k1::All>) -> Address {
        let keypair = Keypair::new(secp, &mut thread_rng());
        Address::p2wpkh(&CompressedPublicKey(keypair.public_key()), Network::Bitcoin)
    }

    fn swap_tx_fixture(swap_type: SwapType, kind: SwapTxKind) -> (BtcSwapTx, Keypair, Preimage) {
        let secp = Secp256k1::new();
        let preimage = Preimage::random();
        let recvr_keypair = Keypair::new(&secp, &mut thread_rng());
        let sender_keypair = Keypair::new(&secp, &mut thread_rng());

        let swap_script = BtcSwapScript {
            swap_type,
            side: None,
            funding_addrs: None,
            hashlock: preimage.hash160,
            receiver_pubkey: PublicKey {
                compressed: true,
                inner: recvr_keypair.public_key(),
            },
            locktime: LockTime::from_height(200).unwrap(),
            sender_pubkey: PublicKey {
                compressed: true,
                inner: sender_keypair.public_key(),
            },
        };

        let utxo = (
            OutPoint::default(),
            TxOut {
                value: Amount::from_sat(FUNDING_SAT),
                script_pubkey: ScriptBuf::new(),
            },
        );

        let signing_keys = match kind {
            SwapTxKind::Claim => recvr_keypair,
            SwapTxKind::Refund => sender_keypair,
        };

        let swap_tx = BtcSwapTx {
            kind,
            swap_script,
            output_address: p2wpkh_address(&secp),
            additional_outputs: Vec::new(),
            utxos: vec![utxo],
            timeout_guard: TimeoutGuard::default(),
        };

        (swap_tx, signing_keys, preimage)
    }

    #[macros::test_all]
    fn test_claim_single_output() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);

        let tx = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap();

        assert_eq!(tx.output.len(), 1);
        assert_eq!(tx.output[0].value.to_sat(), FUNDING_SAT - FEE_SAT);
        assert_eq!(
            tx.output[0].script_pubkey,
            swap_tx.output_address.script_pubkey()
        );
    }

    #[macros::test_all]
    fn test_claim_with_additional_outputs() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let secp = Secp256k1::new();

        let extra_address_1 = p2wpkh_address(&secp);
        let extra_address_2 = p2wpkh_address(&secp);

        let swap_tx = swap_tx.with_additional_outputs(vec![
            (extra_address_1.clone(), 800),
            (extra_address_2.clone(), 1_200),
        ]);

        let tx = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap();

        assert_eq!(tx.output.len(), 3);

        // Primary output keeps index 0 and receives the remainder.
        assert_eq!(
            tx.output[0].value.to_sat(),
            FUNDING_SAT - FEE_SAT - 800 - 1_200
        );
        assert_eq!(
            tx.output[0].script_pubkey,
            swap_tx.output_address.script_pubkey()
        );

        assert_eq!(tx.output[1].value.to_sat(), 800);
        assert_eq!(tx.output[1].script_pubkey, extra_address_1.script_pubkey());
        assert_eq!(tx.output[2].value.to_sat(), 1_200);
        assert_eq!(tx.output[2].script_pubkey, extra_address_2.script_pubkey());
    }

    #[macros::test_all]
    fn test_refund_with_additional_outputs() {
        let (swap_tx, keys, _) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let secp = Secp256k1::new();

        let extra_address = p2wpkh_address(&secp);
        let swap_tx = swap_tx.with_additional_outputs(vec![(extra_address.clone(), 700)]);

        let tx = swap_tx.create_refund(&keys, FEE_SAT, false).unwrap();

        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value.to_sat(), FUNDING_SAT - FEE_SAT - 700);
        assert_eq!(
            tx.output[0].script_pubkey,
            swap_tx.output_address.script_pubkey()
        );
        assert_eq!(tx.output[1].value.to_sat(), 700);
        assert_eq!(tx.output[1].script_pubkey, extra_address.script_pubkey());
    }

    #[macros::test_all]
    fn test_claim_additional_outputs_exceed_input() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let secp = Secp256k1::new();

        let extra_address = p2wpkh_address(&secp);
        let swap_tx = swap_tx.with_additional_outputs(vec![(extra_address, FUNDING_SAT)]);

        let err = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("less than fees"));
    }

    #[macros::test_all]
    fn test_additional_output_below_dust_rejected() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let secp = Secp256k1::new();

        for amount in [0, 1] {
            let err = swap_tx
                .clone()
                .with_additional_outputs(vec![(p2wpkh_address(&secp), amount)])
                .create_claim(&keys, &preimage, FEE_SAT, false)
                .unwrap_err();
            assert!(err.message().contains("dust"));
        }
    }

    #[macros::test_all]
    fn test_additional_output_at_dust_threshold_allowed() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let secp = Secp256k1::new();

        let extra_address = p2wpkh_address(&secp);
        let dust = extra_address.script_pubkey().minimal_non_dust().to_sat();
        let tx = swap_tx
            .with_additional_outputs(vec![(extra_address.clone(), dust)])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap();

        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[0].value.to_sat(), FUNDING_SAT - FEE_SAT - dust);
        assert_eq!(tx.output[1].value.to_sat(), dust);
    }

    #[macros::test_all]
    fn test_dust_primary_remainder_rejected() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let secp = Secp256k1::new();

        let err = swap_tx
            .with_additional_outputs(vec![(p2wpkh_address(&secp), FUNDING_SAT - FEE_SAT)])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("dust"));
    }

    #[macros::test_all]
    fn test_additional_outputs_overflow() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let secp = Secp256k1::new();

        let err = swap_tx
            .with_additional_outputs(vec![
                (p2wpkh_address(&secp), u64::MAX),
                (p2wpkh_address(&secp), 1),
            ])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("overflow"));
    }

    use crate::network::Chain;
    use crate::swaps::boltz::{
        ChainFees, ChainMinerFees, ChainSwapDetails, CreateChainRequest, CreateChainResponse, Leaf,
        PairMinerFees, SwapTree,
    };

    pub(crate) fn public_key(keypair: &Keypair) -> PublicKey {
        PublicKey {
            compressed: true,
            inner: keypair.public_key(),
        }
    }

    pub(crate) fn chain_details(
        side: Side,
        preimage: &Preimage,
        our_keypair: &Keypair,
        server_keypair: &Keypair,
        timeout_block_height: u32,
    ) -> ChainSwapDetails {
        let (sender_pubkey, receiver_pubkey) = match side {
            Side::Lockup => (public_key(our_keypair), public_key(server_keypair)),
            Side::Claim => (public_key(server_keypair), public_key(our_keypair)),
        };
        let script = BtcSwapScript {
            swap_type: SwapType::Chain,
            side: Some(side),
            funding_addrs: None,
            hashlock: preimage.hash160,
            receiver_pubkey,
            locktime: LockTime::from_consensus(timeout_block_height),
            sender_pubkey,
        };

        ChainSwapDetails {
            swap_tree: SwapTree {
                claim_leaf: Leaf {
                    output: script.claim_script().as_bytes().to_lower_hex_string(),
                    version: 0xc0,
                },
                refund_leaf: Leaf {
                    output: script.refund_script().as_bytes().to_lower_hex_string(),
                    version: 0xc0,
                },
            },
            lockup_address: script
                .to_address(BitcoinChain::BitcoinRegtest)
                .unwrap()
                .to_string(),
            server_public_key: public_key(server_keypair),
            timeout_block_height,
            amount: 10_000,
            blinding_key: None,
            refund_address: None,
            claim_address: None,
            bip21: None,
        }
    }

    #[test]
    fn chain_response_rejects_hashlock_mismatch() {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let refund_keys = Keypair::new(&secp, &mut rng);
        let claim_keys = Keypair::new(&secp, &mut rng);
        let lockup_server_keys = Keypair::new(&secp, &mut rng);
        let claim_server_keys = Keypair::new(&secp, &mut rng);
        let preimage = Preimage::random();
        let response = CreateChainResponse {
            id: "test".to_string(),
            lockup_details: chain_details(
                Side::Lockup,
                &preimage,
                &refund_keys,
                &lockup_server_keys,
                200,
            ),
            claim_details: chain_details(
                Side::Claim,
                &preimage,
                &claim_keys,
                &claim_server_keys,
                300,
            ),
        };
        let chain = Chain::Bitcoin(BitcoinChain::BitcoinRegtest);

        response
            .validate(
                &public_key(&claim_keys),
                &public_key(&refund_keys),
                chain,
                chain,
                &chain_request(&preimage, Some(10_000), None),
                &chain_fees(0.0, 0),
            )
            .unwrap();

        let wrong_preimage = Preimage::random();
        assert!(response
            .validate(
                &public_key(&claim_keys),
                &public_key(&refund_keys),
                chain,
                chain,
                &chain_request(&wrong_preimage, Some(10_000), None),
                &chain_fees(0.0, 0),
            )
            .is_err());
    }

    fn validate_chain_bip21(lockup_bip21: Option<&str>, claim_bip21: Option<&str>) -> Error {
        match try_validate_chain_bip21(lockup_bip21, claim_bip21) {
            Ok(()) => panic!("chain response accepted"),
            Err(err) => err,
        }
    }

    fn try_validate_chain_bip21(
        lockup_bip21: Option<&str>,
        claim_bip21: Option<&str>,
    ) -> Result<(), Error> {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let refund_keys = Keypair::new(&secp, &mut rng);
        let claim_keys = Keypair::new(&secp, &mut rng);
        let server_keys = Keypair::new(&secp, &mut rng);
        let preimage = Preimage::random();
        let mut lockup_details =
            chain_details(Side::Lockup, &preimage, &refund_keys, &server_keys, 200);
        let address = lockup_details.lockup_address.clone();
        lockup_details.bip21 = lockup_bip21.map(|uri| uri.replace("{address}", &address));
        let mut claim_details =
            chain_details(Side::Claim, &preimage, &claim_keys, &server_keys, 300);
        claim_details.bip21 = claim_bip21.map(str::to_string);
        let chain = Chain::Bitcoin(BitcoinChain::BitcoinRegtest);

        CreateChainResponse {
            id: "test".to_string(),
            lockup_details,
            claim_details,
        }
        .validate(
            &public_key(&claim_keys),
            &public_key(&refund_keys),
            chain,
            chain,
            &chain_request(&preimage, Some(10_000), None),
            &chain_fees(0.0, 0),
        )
    }

    #[test]
    fn chain_lockup_bip21_of_boltz_is_accepted() {
        let uri = "bitcoin:{address}?amount=0.0001&label=Send%20to%20L-BTC%20address";
        try_validate_chain_bip21(Some(uri), None).unwrap();
    }

    #[test]
    fn chain_lockup_bip21_binds_address_and_amount() {
        for (uri, what) in [
            ("bitcoin:bcrt1qother?amount=0.0001", "address"),
            ("bitcoin:{address}?amount=0.0002", "amount"),
            ("bitcoin:{address}?amount=0.0001&amount=0.0001", "parameter"),
            (
                "bitcoin:{address}?amount=0.0001&lightning=lnbc1boltz",
                "parameter",
            ),
            ("liquidnetwork:{address}?amount=0.0001", "scheme"),
            (":{address}?amount=0.0001", "scheme"),
            ("bitcoin:{address}", "amount"),
            (
                "bitcoin:{address}?amount=0.0001&assetid=6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d",
                "asset",
            ),
        ] {
            let err = validate_chain_bip21(Some(uri), None);
            assert!(
                err.message().starts_with(&format!("BIP21 {what} mismatch")),
                "{uri}: {err:?}"
            );
        }
    }

    #[test]
    fn chain_claim_bip21_is_ignored() {
        try_validate_chain_bip21(None, Some("bitcoin:bcrt1qother?amount=21")).unwrap();
        try_validate_chain_bip21(None, Some("not a uri")).unwrap();
    }

    fn chain_request(
        preimage: &Preimage,
        user_lock_amount: Option<u64>,
        server_lock_amount: Option<u64>,
    ) -> CreateChainRequest {
        CreateChainRequest {
            from: "BTC".to_string(),
            to: "BTC".to_string(),
            preimage_hash: preimage.sha256,
            claim_public_key: None,
            refund_public_key: None,
            user_lock_amount,
            server_lock_amount,
            pair_hash: None,
            referral_id: None,
            webhook: None,
        }
    }

    fn chain_fees(percentage: f64, server: u64) -> ChainFees {
        ChainFees {
            percentage,
            miner_fees: ChainMinerFees {
                server,
                user: PairMinerFees {
                    lockup: 0,
                    claim: 0,
                },
            },
        }
    }

    fn validate_chain_amounts(
        user_lock: u64,
        server_lock: u64,
        requested_user_lock: Option<u64>,
        requested_server_lock: Option<u64>,
        fees: &ChainFees,
    ) -> Result<(), Error> {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let refund_keys = Keypair::new(&secp, &mut rng);
        let claim_keys = Keypair::new(&secp, &mut rng);
        let server_keys = Keypair::new(&secp, &mut rng);
        let preimage = Preimage::random();
        let mut lockup_details =
            chain_details(Side::Lockup, &preimage, &refund_keys, &server_keys, 200);
        lockup_details.amount = user_lock;
        let mut claim_details =
            chain_details(Side::Claim, &preimage, &claim_keys, &server_keys, 300);
        claim_details.amount = server_lock;
        let chain = Chain::Bitcoin(BitcoinChain::BitcoinRegtest);

        CreateChainResponse {
            id: "test".to_string(),
            lockup_details,
            claim_details,
        }
        .validate(
            &public_key(&claim_keys),
            &public_key(&refund_keys),
            chain,
            chain,
            &chain_request(&preimage, requested_user_lock, requested_server_lock),
            fees,
        )
    }

    #[test]
    fn chain_response_binds_user_lock_amount() {
        let fees = chain_fees(0.25, 300);

        validate_chain_amounts(100_000, 99_450, Some(100_000), None, &fees).unwrap();
        validate_chain_amounts(100_000, 100_000, Some(100_000), None, &fees).unwrap();
        assert!(validate_chain_amounts(100_001, 99_450, Some(100_000), None, &fees).is_err());
        assert!(validate_chain_amounts(99_999, 99_450, Some(100_000), None, &fees).is_err());
    }

    #[test]
    fn chain_response_fee_bound_is_exact() {
        let fees = chain_fees(0.25, 300);

        validate_chain_amounts(100_000, 99_450, Some(100_000), None, &fees).unwrap();
        validate_chain_amounts(100_000, 99_449, Some(100_000), None, &fees).unwrap();
        let err = validate_chain_amounts(100_000, 99_448, Some(100_000), None, &fees).unwrap_err();
        assert!(err.message().starts_with("Server lock amount is below"));
    }

    #[test]
    fn chain_response_binds_server_lock_amount() {
        let fees = chain_fees(0.25, 300);

        validate_chain_amounts(100_552, 100_000, None, Some(100_000), &fees).unwrap();
        assert!(validate_chain_amounts(100_552, 99_999, None, Some(100_000), &fees).is_err());
        assert!(validate_chain_amounts(100_552, 100_001, None, Some(100_000), &fees).is_err());
        validate_chain_amounts(100_553, 100_000, None, Some(100_000), &fees).unwrap();
        let err = validate_chain_amounts(100_554, 100_000, None, Some(100_000), &fees).unwrap_err();
        assert!(err.message().starts_with("Server lock amount is below"));
    }

    #[test]
    fn chain_response_binds_both_requested_amounts() {
        let fees = chain_fees(0.25, 300);

        validate_chain_amounts(100_000, 90_000, Some(100_000), Some(90_000), &fees).unwrap();
        assert!(
            validate_chain_amounts(100_000, 89_999, Some(100_000), Some(90_000), &fees).is_err()
        );
        assert!(
            validate_chain_amounts(100_001, 90_000, Some(100_000), Some(90_000), &fees).is_err()
        );
    }

    #[test]
    fn chain_response_amounts_are_zero_only_without_requested_amounts() {
        let fees = chain_fees(0.25, 300);

        validate_chain_amounts(0, 0, None, None, &fees).unwrap();
        for (user_lock, server_lock) in [(100_000, 0), (0, 99_450), (100_000, 99_450)] {
            let err =
                validate_chain_amounts(user_lock, server_lock, None, None, &fees).unwrap_err();
            assert_eq!(
                err.message(),
                format!(
                    "Amounts set for a chain swap requested without amounts: {user_lock},{server_lock}"
                )
            );
        }
        for (user_lock, server_lock, requested_user_lock, requested_server_lock) in [
            (0, 0, Some(100_000), None),
            (100_000, 0, Some(100_000), None),
            (0, 0, Some(0), None),
            (0, 100_000, None, Some(100_000)),
        ] {
            let err = validate_chain_amounts(
                user_lock,
                server_lock,
                requested_user_lock,
                requested_server_lock,
                &fees,
            )
            .unwrap_err();
            assert_eq!(
                err.message(),
                format!(
                    "Zero amount for a chain swap requested with amounts: {user_lock},{server_lock}"
                )
            );
        }
    }

    #[test]
    fn chain_response_fee_overflow_is_an_error() {
        let amount = Some(100_000);

        assert!(
            validate_chain_amounts(100_000, 1, amount, None, &chain_fees(0.25, u64::MAX)).is_err()
        );
        assert!(
            validate_chain_amounts(100_000, 1, amount, None, &chain_fees(f64::MAX, 0)).is_err()
        );
        assert!(
            validate_chain_amounts(100_000, 1, amount, None, &chain_fees(f64::NAN, 0)).is_err()
        );
        assert!(validate_chain_amounts(
            u64::MAX,
            u64::MAX,
            Some(u64::MAX),
            None,
            &chain_fees(-100.0, 0)
        )
        .is_err());
        assert!(validate_chain_amounts(
            u64::MAX,
            u64::MAX,
            Some(u64::MAX),
            None,
            &chain_fees(0.0, 0),
        )
        .is_err());
        validate_chain_amounts(1 << 53, 1 << 53, Some(1 << 53), None, &chain_fees(0.0, 0)).unwrap();
    }

    #[test]
    fn chain_script_rejects_timeout_mismatch() {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let our_keys = Keypair::new(&secp, &mut rng);
        let server_keys = Keypair::new(&secp, &mut rng);
        let mut details = chain_details(
            Side::Claim,
            &Preimage::random(),
            &our_keys,
            &server_keys,
            200,
        );
        details.timeout_block_height += 1;

        assert!(
            BtcSwapScript::chain_from_swap_resp(Side::Claim, details, public_key(&our_keys))
                .is_err()
        );
    }

    #[test]
    fn chain_script_rejects_timestamp_timelock() {
        let secp = Secp256k1::new();
        let mut rng = thread_rng();
        let our_keys = Keypair::new(&secp, &mut rng);
        let server_keys = Keypair::new(&secp, &mut rng);
        let timestamp = 500_000_000;
        let details = chain_details(
            Side::Claim,
            &Preimage::random(),
            &our_keys,
            &server_keys,
            timestamp,
        );

        assert!(
            BtcSwapScript::chain_from_swap_resp(Side::Claim, details, public_key(&our_keys))
                .is_err()
        );
    }

    #[test]
    fn output_address_rejects_wrong_network() {
        let secp = Secp256k1::new();
        let keypair = Keypair::new(&secp, &mut thread_rng());
        let address = Address::p2tr(&secp, keypair.x_only_public_key().0, None, Network::Bitcoin);

        assert!(parse_output_address(&address.to_string(), BitcoinChain::BitcoinRegtest).is_err());
    }

    #[macros::async_test_all]
    async fn sign_claim_rejects_an_unexpected_lockup_amount() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let locked = swap_tx.utxos[0].1.value.to_sat();

        for wrong in [0, locked - 1, locked + 1] {
            let err = swap_tx
                .sign_claim(&keys, &preimage, wrong, Fee::Absolute(500), None)
                .await
                .unwrap_err();
            assert!(err.message().starts_with("Lockup amount mismatch"));
        }
    }

    #[macros::async_test_all]
    async fn sign_claim_accepts_the_expected_lockup_amount() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let locked = swap_tx.utxos[0].1.value.to_sat();

        swap_tx
            .sign_claim(&keys, &preimage, locked, Fee::Absolute(500), None)
            .await
            .unwrap();
    }

    #[macros::async_test_all]
    async fn claim_rejects_preimage_hashlock_mismatch() {
        let secp = Secp256k1::new();
        let receiver_keys = Keypair::new(&secp, &mut thread_rng());
        let sender_keys = Keypair::new(&secp, &mut thread_rng());
        let expected_preimage = Preimage::random();
        let wrong_preimage = Preimage::random();
        let output_address = Address::p2tr(
            &secp,
            receiver_keys.x_only_public_key().0,
            None,
            Network::Regtest,
        );
        let tx = BtcSwapTx {
            kind: SwapTxKind::Claim,
            additional_outputs: Vec::new(),
            swap_script: BtcSwapScript {
                swap_type: SwapType::ReverseSubmarine,
                side: None,
                funding_addrs: None,
                hashlock: expected_preimage.hash160,
                receiver_pubkey: public_key(&receiver_keys),
                locktime: LockTime::from_consensus(200),
                sender_pubkey: public_key(&sender_keys),
            },
            output_address,
            utxos: vec![(
                OutPoint::default(),
                TxOut {
                    value: Amount::from_sat(FUNDING_SAT),
                    script_pubkey: ScriptBuf::new(),
                },
            )],
            timeout_guard: TimeoutGuard::default(),
        };

        let sign = |preimage| {
            tx.sign_claim(
                &receiver_keys,
                preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                None,
            )
        };
        assert_eq!(
            sign(&wrong_preimage).await.unwrap_err().message(),
            format!(
                "Preimage hashlock mismatch: {},{}",
                wrong_preimage.hash160, expected_preimage.hash160
            )
        );
        sign(&expected_preimage).await.unwrap();
    }

    #[test]
    fn lockup_amount_validation_rejects_mismatch() {
        let secp = Secp256k1::new();
        let receiver_keys = Keypair::new(&secp, &mut thread_rng());
        let sender_keys = Keypair::new(&secp, &mut thread_rng());
        let tx = BtcSwapTx {
            kind: SwapTxKind::Claim,
            additional_outputs: Vec::new(),
            swap_script: BtcSwapScript {
                swap_type: SwapType::ReverseSubmarine,
                side: None,
                funding_addrs: None,
                hashlock: Preimage::random().hash160,
                receiver_pubkey: public_key(&receiver_keys),
                locktime: LockTime::from_height(200).unwrap(),
                sender_pubkey: public_key(&sender_keys),
            },
            output_address: Address::p2tr(
                &secp,
                receiver_keys.x_only_public_key().0,
                None,
                Network::Regtest,
            ),
            utxos: vec![
                (
                    OutPoint::default(),
                    TxOut {
                        value: Amount::from_sat(10_000),
                        script_pubkey: ScriptBuf::new(),
                    },
                ),
                (
                    OutPoint::default(),
                    TxOut {
                        value: Amount::from_sat(1),
                        script_pubkey: ScriptBuf::new(),
                    },
                ),
            ],
            timeout_guard: TimeoutGuard::default(),
        };

        tx.validate_lockup_amount(10_000).unwrap();
        assert!(tx.validate_lockup_amount(10_001).is_err());
    }

    struct StubBitcoinClient {
        utxos_error: Option<String>,
        tx: Option<Transaction>,
    }

    #[macros::async_trait]
    impl BitcoinClient for StubBitcoinClient {
        async fn get_address_balance(&self, _address: &Address) -> Result<(u64, i64), Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            _address: &Address,
        ) -> Result<Vec<(OutPoint, TxOut)>, Error> {
            match &self.utxos_error {
                Some(message) => Err(Error::Protocol(message.clone())),
                None => Ok(Vec::new()),
            }
        }

        async fn get_tx(&self, _txid: Txid) -> Result<Transaction, Error> {
            self.tx
                .clone()
                .ok_or(Error::Protocol("transaction not found".to_string()))
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<Txid, Error> {
            unreachable!()
        }

        fn network(&self) -> BitcoinChain {
            BitcoinChain::Bitcoin
        }
    }

    fn unreachable_boltz() -> BoltzApiClientV2 {
        BoltzApiClientV2::new(
            "http://127.0.0.1:9".to_string(),
            Some(std::time::Duration::from_secs(1)),
        )
    }

    #[macros::async_test_all]
    async fn claim_without_visible_lockup_does_not_use_boltz_lockup() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let client = StubBitcoinClient {
            utxos_error: None,
            tx: None,
        };

        let err = swap_tx
            .swap_script
            .fetch_swap_utxo(None, &client, &unreachable_boltz(), "id", SwapTxKind::Claim)
            .await
            .unwrap_err();

        assert!(matches!(err, Error::LockupNotVisible), "{err:?}");
    }

    #[macros::async_test_all]
    async fn claim_propagates_chain_client_error() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let client = StubBitcoinClient {
            utxos_error: Some("electrum unavailable".to_string()),
            tx: None,
        };

        let err = swap_tx
            .swap_script
            .fetch_swap_utxo(None, &client, &unreachable_boltz(), "id", SwapTxKind::Claim)
            .await
            .unwrap_err();

        assert_eq!(err.message(), "electrum unavailable");
    }

    struct ConfirmingBitcoinClient {
        confirmed: bool,
        tip_height: Option<u32>,
    }

    #[macros::async_trait]
    impl BitcoinClient for ConfirmingBitcoinClient {
        async fn get_address_balance(&self, _address: &Address) -> Result<(u64, i64), Error> {
            unreachable!()
        }

        async fn get_address_utxos(
            &self,
            address: &Address,
        ) -> Result<Vec<(OutPoint, TxOut)>, Error> {
            Ok(vec![lockup_utxo(address)])
        }

        async fn get_confirmed_address_utxos(
            &self,
            address: &Address,
        ) -> Result<Vec<(OutPoint, TxOut)>, Error> {
            Ok(match self.confirmed {
                true => vec![lockup_utxo(address)],
                false => Vec::new(),
            })
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            self.tip_height
                .ok_or(Error::Protocol("tip unavailable".to_string()))
        }

        async fn get_tx(&self, _txid: Txid) -> Result<Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<Txid, Error> {
            unreachable!()
        }

        fn network(&self) -> BitcoinChain {
            BitcoinChain::Bitcoin
        }
    }

    fn lockup_utxo(address: &Address) -> (OutPoint, TxOut) {
        (
            OutPoint::default(),
            TxOut {
                value: Amount::from_sat(FUNDING_SAT),
                script_pubkey: address.script_pubkey(),
            },
        )
    }

    #[macros::async_test_all]
    async fn confirmed_claim_waits_for_a_confirmed_lockup() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let claim_address = swap_tx
            .swap_script
            .to_address(BitcoinChain::Bitcoin)
            .unwrap()
            .to_string();

        let err = BtcSwapTx::new_claim_confirmed(
            swap_tx.swap_script.clone(),
            claim_address.clone(),
            &ConfirmingBitcoinClient {
                confirmed: false,
                tip_height: Some(100),
            },
        )
        .await
        .unwrap_err();
        assert!(matches!(err, Error::LockupNotConfirmed), "{err:?}");

        let claim = BtcSwapTx::new_claim_confirmed(
            swap_tx.swap_script,
            claim_address,
            &ConfirmingBitcoinClient {
                confirmed: true,
                tip_height: Some(100),
            },
        )
        .await
        .unwrap();
        assert_eq!(claim.utxos.len(), 1);
    }

    fn lockup_tx_paying(script_pubkey: ScriptBuf) -> Transaction {
        Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_sat(FUNDING_SAT),
                script_pubkey,
            }],
        }
    }

    fn swap_lockup_tx(swap_script: &BtcSwapScript) -> Transaction {
        lockup_tx_paying(
            swap_script
                .to_address(BitcoinChain::Bitcoin)
                .unwrap()
                .script_pubkey(),
        )
    }

    #[macros::async_test_all]
    async fn refund_accepts_boltz_lockup_confirmed_by_chain_client() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz_tx = swap_lockup_tx(&swap_tx.swap_script);
        let client = StubBitcoinClient {
            utxos_error: None,
            tx: Some(boltz_tx.clone()),
        };

        let (outpoint, txout) = swap_tx
            .swap_script
            .confirm_lockup_tx(&boltz_tx, &client)
            .await
            .unwrap();

        assert_eq!(outpoint, OutPoint::new(boltz_tx.compute_txid(), 0));
        assert_eq!(txout, boltz_tx.output[0]);
    }

    #[macros::async_test_all]
    async fn refund_rejects_boltz_lockup_unknown_to_chain_client() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz_tx = swap_lockup_tx(&swap_tx.swap_script);
        let client = StubBitcoinClient {
            utxos_error: None,
            tx: None,
        };

        let err = swap_tx
            .swap_script
            .confirm_lockup_tx(&boltz_tx, &client)
            .await
            .unwrap_err();

        assert_eq!(err.message(), "transaction not found");
    }

    #[macros::async_test_all]
    async fn refund_rejects_boltz_lockup_differing_from_chain_client() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz_tx = swap_lockup_tx(&swap_tx.swap_script);
        let mut other_tx = boltz_tx.clone();
        other_tx.output[0].value = Amount::from_sat(FUNDING_SAT + 1);
        let client = StubBitcoinClient {
            utxos_error: None,
            tx: Some(other_tx),
        };

        let err = swap_tx
            .swap_script
            .confirm_lockup_tx(&boltz_tx, &client)
            .await
            .unwrap_err();

        assert!(err
            .message()
            .starts_with("Chain client returned a different transaction for lockup"));
    }

    #[macros::async_test_all]
    async fn refund_rejects_boltz_lockup_not_paying_swap_script() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz_tx = lockup_tx_paying(ScriptBuf::new());
        let client = StubBitcoinClient {
            utxos_error: None,
            tx: Some(boltz_tx.clone()),
        };

        let err = swap_tx
            .swap_script
            .confirm_lockup_tx(&boltz_tx, &client)
            .await
            .unwrap_err();

        assert_eq!(err.message(), "No Bitcoin UTXO detected for this script");
    }

    use crate::swaps::boltz::{
        CreateReverseRequest, CreateReverseResponse, CreateSubmarineResponse, ReverseFees,
        SubmarineFees,
    };
    use crate::swaps::{ChainClient, SwapScript, SwapTransactionParams, TransactionOptions};

    pub(crate) fn test_invoice(preimage: &Preimage, amount_msat: Option<u64>) -> String {
        test_invoice_with_hints(preimage, amount_msat, &[])
    }

    /// An invoice carrying one magic routing hint per key of `hint_keys`.
    pub(crate) fn test_invoice_with_hints(
        preimage: &Preimage,
        amount_msat: Option<u64>,
        hint_keys: &[bitcoin::secp256k1::PublicKey],
    ) -> String {
        TestInvoice {
            amount_msat,
            hint_keys: hint_keys.to_vec(),
            ..TestInvoice::of(preimage)
        }
        .signed()
    }

    /// What an invoice of Boltz says. By default it is a regtest invoice made
    /// now, without an amount.
    #[derive(Clone)]
    pub(crate) struct TestInvoice {
        pub(crate) currency: lightning_invoice::Currency,
        pub(crate) payment_hash: bitcoin::hashes::sha256::Hash,
        pub(crate) amount_msat: Option<u64>,
        pub(crate) hint_keys: Vec<bitcoin::secp256k1::PublicKey>,
        pub(crate) description: lightning_invoice::Bolt11InvoiceDescription,
        pub(crate) created_at: std::time::Duration,
        pub(crate) expiry: std::time::Duration,
    }

    impl TestInvoice {
        pub(crate) fn of(preimage: &Preimage) -> Self {
            Self {
                currency: lightning_invoice::Currency::Regtest,
                payment_hash: preimage.sha256,
                amount_msat: None,
                hint_keys: Vec::new(),
                description: Self::text("Send to BTC address"),
                created_at: crate::util::invoice::unix_time(),
                expiry: std::time::Duration::from_secs(3_600),
            }
        }

        pub(crate) fn text(text: &str) -> lightning_invoice::Bolt11InvoiceDescription {
            lightning_invoice::Bolt11InvoiceDescription::Direct(
                lightning_invoice::Description::new(text.to_string()).unwrap(),
            )
        }

        pub(crate) fn hash_of(text: &str) -> lightning_invoice::Bolt11InvoiceDescription {
            lightning_invoice::Bolt11InvoiceDescription::Hash(lightning_invoice::Sha256(
                bitcoin::hashes::sha256::Hash::hash(text.as_bytes()),
            ))
        }

        pub(crate) fn signed(self) -> String {
            use crate::swaps::magic_routing::MAGIC_ROUTING_HINT_CONSTANT;
            use lightning_invoice::{
                InvoiceBuilder, PaymentSecret, RouteHint, RouteHintHop, RoutingFees,
            };

            let secp = Secp256k1::new();
            let key = bitcoin::secp256k1::SecretKey::from_slice(&[41u8; 32]).unwrap();
            let mut builder = InvoiceBuilder::new(self.currency)
                .invoice_description(self.description)
                .payment_hash(self.payment_hash)
                .payment_secret(PaymentSecret([7u8; 32]))
                .duration_since_epoch(self.created_at)
                .expiry_time(self.expiry)
                .min_final_cltv_expiry_delta(144);
            for hint_key in self.hint_keys {
                builder = builder.private_route(RouteHint(vec![RouteHintHop {
                    src_node_id: hint_key,
                    short_channel_id: MAGIC_ROUTING_HINT_CONSTANT,
                    fees: RoutingFees {
                        base_msat: 0,
                        proportional_millionths: 0,
                    },
                    cltv_expiry_delta: 0,
                    htlc_minimum_msat: None,
                    htlc_maximum_msat: None,
                }]));
            }
            match self.amount_msat {
                Some(amount_msat) => builder.amount_milli_satoshis(amount_msat),
                None => builder,
            }
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
            .unwrap()
            .to_string()
        }
    }

    /// The key aggregate, tweaked to the output key, that the key path of
    /// `script` is signed for.
    pub(crate) fn key_path_aggregate(script: &BtcSwapScript) -> musig::KeyAggCache {
        let mut aggregate = script.musig_keyagg_cache();
        let tweak = script.taproot_spendinfo().unwrap().tap_tweak();
        aggregate
            .pubkey_xonly_tweak_add(&Scalar::from_be_bytes(tweak.to_byte_array()).unwrap())
            .unwrap();
        aggregate
    }

    pub(crate) fn swap_tree(script: &BtcSwapScript) -> SwapTree {
        SwapTree {
            claim_leaf: Leaf {
                output: script.claim_script().as_bytes().to_lower_hex_string(),
                version: 0xc0,
            },
            refund_leaf: Leaf {
                output: script.refund_script().as_bytes().to_lower_hex_string(),
                version: 0xc0,
            },
        }
    }

    fn reverse_fees(percentage: f64, lockup: u64) -> ReverseFees {
        ReverseFees {
            percentage,
            miner_fees: PairMinerFees { lockup, claim: 0 },
        }
    }

    fn reverse_request(preimage: &Preimage, invoice_amount: Option<u64>) -> CreateReverseRequest {
        CreateReverseRequest {
            from: "BTC".to_string(),
            to: "BTC".to_string(),
            claim_public_key: public_key(&Keypair::new(&Secp256k1::new(), &mut thread_rng())),
            invoice: None,
            invoice_amount,
            preimage_hash: Some(preimage.sha256),
            description: None,
            description_hash: None,
            address: None,
            address_signature: None,
            referral_id: None,
            webhook: None,
        }
    }

    fn validate_reverse_amounts(
        invoice_msat: Option<u64>,
        onchain_amount: u64,
        requested_sat: Option<u64>,
        fees: &ReverseFees,
    ) -> Result<(), Error> {
        let secp = Secp256k1::new();
        let our_keys = Keypair::new(&secp, &mut thread_rng());
        let server_keys = Keypair::new(&secp, &mut thread_rng());
        let preimage = Preimage::random();
        let script = BtcSwapScript {
            swap_type: SwapType::ReverseSubmarine,
            side: None,
            funding_addrs: None,
            hashlock: preimage.hash160,
            receiver_pubkey: public_key(&our_keys),
            locktime: LockTime::from_consensus(200),
            sender_pubkey: public_key(&server_keys),
        };

        CreateReverseResponse {
            id: "test".to_string(),
            invoice: Some(test_invoice(&preimage, invoice_msat)),
            swap_tree: swap_tree(&script),
            lockup_address: script
                .to_address(BitcoinChain::BitcoinRegtest)
                .unwrap()
                .to_string(),
            refund_public_key: public_key(&server_keys),
            timeout_block_height: 200,
            onchain_amount,
            blinding_key: None,
        }
        .validate(
            &preimage,
            &public_key(&our_keys),
            Chain::Bitcoin(BitcoinChain::BitcoinRegtest),
            &reverse_request(&preimage, requested_sat),
            fees,
        )
    }

    #[test]
    fn reverse_response_rejects_low_onchain_amount() {
        let fees = reverse_fees(0.5, 300);

        let err =
            validate_reverse_amounts(Some(100_000_000), 1_000, Some(100_000), &fees).unwrap_err();
        assert!(err.message().starts_with("Onchain amount is below"));
    }

    #[test]
    fn reverse_response_fee_bound_is_exact() {
        let fees = reverse_fees(0.5, 300);

        validate_reverse_amounts(Some(100_000_000), 99_200, Some(100_000), &fees).unwrap();
        validate_reverse_amounts(Some(100_000_000), 100_000, Some(100_000), &fees).unwrap();
        validate_reverse_amounts(Some(100_000_000), 99_199, Some(100_000), &fees).unwrap();
        let err =
            validate_reverse_amounts(Some(100_000_000), 99_198, Some(100_000), &fees).unwrap_err();
        assert!(err.message().starts_with("Onchain amount is below"));
    }

    #[test]
    fn reverse_response_rejects_invoice_amount_mismatch() {
        let fees = reverse_fees(0.5, 300);

        for invoice_msat in [Some(100_001_000), Some(99_999_000), Some(100_000_001), None] {
            assert!(
                validate_reverse_amounts(invoice_msat, 99_200, Some(100_000), &fees).is_err(),
                "{invoice_msat:?}"
            );
        }
        let err =
            validate_reverse_amounts(Some(200_000_000), 99_200, Some(100_000), &fees).unwrap_err();
        assert!(err.message().starts_with("Invoice amount mismatch"));
    }

    #[test]
    fn reverse_response_rejects_request_without_amount() {
        let fees = reverse_fees(0.5, 300);

        let err = validate_reverse_amounts(Some(100_000_000), 99_200, None, &fees).unwrap_err();
        assert_eq!(err.message(), "Reverse swap request carries no amount");
    }

    #[test]
    fn reverse_response_negative_fee_raises_the_bound() {
        let fees = reverse_fees(-0.5, 300);

        validate_reverse_amounts(Some(100_000_000), 100_200, Some(100_000), &fees).unwrap();
        validate_reverse_amounts(Some(100_000_000), 100_199, Some(100_000), &fees).unwrap();
        assert!(
            validate_reverse_amounts(Some(100_000_000), 100_198, Some(100_000), &fees).is_err()
        );
    }

    #[test]
    fn reverse_response_fee_overflow_is_an_error() {
        let amount = Some(100_000);
        let invoice = Some(100_000_000);

        assert!(
            validate_reverse_amounts(invoice, 99_200, amount, &reverse_fees(0.5, u64::MAX))
                .is_err()
        );
        assert!(
            validate_reverse_amounts(invoice, 99_200, amount, &reverse_fees(f64::MAX, 0)).is_err()
        );
        assert!(
            validate_reverse_amounts(invoice, 99_200, amount, &reverse_fees(f64::NAN, 0)).is_err()
        );
        assert!(validate_reverse_amounts(
            invoice,
            99_200,
            amount,
            &reverse_fees(f64::NEG_INFINITY, 0)
        )
        .is_err());
        assert!(
            validate_reverse_amounts(invoice, 99_200, Some(u64::MAX), &reverse_fees(0.5, 300))
                .is_err()
        );
        assert!(validate_reverse_amounts(
            invoice,
            99_200,
            Some(u64::MAX / 1000),
            &reverse_fees(-100.0, u64::MAX)
        )
        .is_err());
    }

    fn validate_submarine_amount(
        invoice_msat: Option<u64>,
        expected_amount: u64,
        fees: &SubmarineFees,
    ) -> Result<(), Error> {
        let secp = Secp256k1::new();
        let our_keys = Keypair::new(&secp, &mut thread_rng());
        let server_keys = Keypair::new(&secp, &mut thread_rng());
        let preimage = Preimage::random();
        let script = BtcSwapScript {
            swap_type: SwapType::Submarine,
            side: None,
            funding_addrs: None,
            hashlock: preimage.hash160,
            receiver_pubkey: public_key(&server_keys),
            locktime: LockTime::from_consensus(200),
            sender_pubkey: public_key(&our_keys),
        };
        let address = script
            .to_address(BitcoinChain::BitcoinRegtest)
            .unwrap()
            .to_string();

        CreateSubmarineResponse {
            accept_zero_conf: false,
            address: address.clone(),
            bip21: format!(
                "bitcoin:{address}?amount={}&label=Send%20to%20BTC%20lightning",
                Amount::from_sat(expected_amount).to_btc()
            ),
            claim_public_key: public_key(&server_keys),
            expected_amount,
            id: "test".to_string(),
            referral_id: None,
            swap_tree: swap_tree(&script),
            timeout_block_height: 200,
            blinding_key: None,
        }
        .validate(
            &test_invoice(&preimage, invoice_msat),
            &public_key(&our_keys),
            Chain::Bitcoin(BitcoinChain::BitcoinRegtest),
            fees,
        )
    }

    fn submarine_fees(percentage: f64, miner_fees: u64) -> SubmarineFees {
        SubmarineFees {
            percentage,
            miner_fees,
        }
    }

    #[test]
    fn submarine_response_rejects_inflated_expected_amount() {
        let fees = submarine_fees(0.5, 300);

        let err = validate_submarine_amount(Some(100_000_000), 200_000, &fees).unwrap_err();
        assert!(err.message().starts_with("Expected amount exceeds"));
    }

    #[test]
    fn response_amounts_follow_the_documented_examples() {
        validate_submarine_amount(Some(100_000_000), 104_479, &submarine_fees(0.1, 4_379)).unwrap();
        assert!(
            validate_submarine_amount(Some(100_000_000), 104_481, &submarine_fees(0.1, 4_379))
                .is_err()
        );

        let reverse = reverse_fees(0.5, 2_772);
        validate_reverse_amounts(Some(100_000_000), 96_728, Some(100_000), &reverse).unwrap();
        assert!(
            validate_reverse_amounts(Some(100_000_000), 96_726, Some(100_000), &reverse).is_err()
        );

        let chain = chain_fees(0.5, 7_035);
        validate_chain_amounts(100_000, 92_465, Some(100_000), None, &chain).unwrap();
        validate_chain_amounts(100_000, 92_465, None, Some(92_465), &chain).unwrap();
        assert!(validate_chain_amounts(100_000, 92_463, Some(100_000), None, &chain).is_err());
        assert!(validate_chain_amounts(100_003, 92_465, None, Some(92_465), &chain).is_err());
    }

    #[test]
    fn submarine_response_fee_bound_is_exact() {
        let fees = submarine_fees(0.5, 300);

        validate_submarine_amount(Some(100_000_000), 100_800, &fees).unwrap();
        validate_submarine_amount(Some(100_000_000), 100_000, &fees).unwrap();
        validate_submarine_amount(Some(100_000_000), 100_801, &fees).unwrap();
        let err = validate_submarine_amount(Some(100_000_000), 100_802, &fees).unwrap_err();
        assert!(err.message().starts_with("Expected amount exceeds"));
    }

    #[test]
    fn submarine_response_rejects_invoice_without_amount() {
        let fees = submarine_fees(0.5, 300);

        let err = validate_submarine_amount(None, 100_800, &fees).unwrap_err();
        assert_eq!(err.message(), "Invoice carries no amount");
    }

    #[test]
    fn submarine_response_fee_overflow_is_an_error() {
        let invoice = Some(100_000_000);

        assert!(
            validate_submarine_amount(invoice, 100_800, &submarine_fees(0.5, u64::MAX)).is_err()
        );
        assert!(validate_submarine_amount(invoice, 100_800, &submarine_fees(f64::MAX, 0)).is_err());
        assert!(validate_submarine_amount(invoice, 100_800, &submarine_fees(f64::NAN, 0)).is_err());
        assert!(
            validate_submarine_amount(invoice, 100_800, &submarine_fees(f64::INFINITY, 0)).is_err()
        );
        assert!(validate_submarine_amount(invoice, 0, &submarine_fees(-200.0, 0)).is_err());
    }

    fn claim_params<'a>(
        keys: Keypair,
        chain_client: &'a ChainClient,
        boltz_client: &'a BoltzApiClientV2,
        options: TransactionOptions,
    ) -> SwapTransactionParams<'a> {
        SwapTransactionParams {
            keys,
            output_address: p2wpkh_address(&Secp256k1::new()).to_string(),
            fee: Fee::Absolute(FEE_SAT),
            swap_id: "id".to_string(),
            chain_client,
            boltz_client,
            options: Some(options),
        }
    }

    const NO_EXPECTED_AMOUNT: &str = "Expected lockup amount is not set for this claim";

    #[macros::async_test_all]
    async fn claim_without_expected_amount_refuses_before_contacting_boltz() {
        let (swap_tx, keys, preimage) = swap_tx_fixture(SwapType::Chain, SwapTxKind::Claim);
        let chain_client = ChainClient::new().with_bitcoin(ConfirmingBitcoinClient {
            confirmed: true,
            tip_height: Some(150),
        });
        let boltz_client = unreachable_boltz();
        let script = SwapScript::from_bitcoin(swap_tx.swap_script.clone());
        let options = TransactionOptions::default().with_chain_claim(keys, script.clone());

        let err = script
            .construct_claim(
                &preimage,
                claim_params(keys, &chain_client, &boltz_client, options.clone()),
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), NO_EXPECTED_AMOUNT);

        let err = script
            .with_expected_lockup_amount(Amount::from_sat(FUNDING_SAT))
            .construct_claim(
                &preimage,
                claim_params(keys, &chain_client, &boltz_client, options),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::HTTP(_)), "{err:?}");
    }

    #[macros::async_test_all]
    async fn amountless_chain_claim_needs_an_expected_amount() {
        let secp = Secp256k1::new();
        let our_keys = Keypair::new(&secp, &mut thread_rng());
        let server_keys = Keypair::new(&secp, &mut thread_rng());
        let preimage = Preimage::random();
        let mut details = chain_details(Side::Claim, &preimage, &our_keys, &server_keys, 200);
        details.amount = 0;
        let chain_client = ChainClient::new();
        let boltz_client = unreachable_boltz();
        let options = TransactionOptions::default().with_cooperative(false);
        let script = SwapScript::chain_from_swap_resp(
            Chain::Bitcoin(BitcoinChain::BitcoinRegtest),
            Side::Claim,
            details,
            public_key(&our_keys),
        )
        .unwrap();

        let err = script
            .construct_claim(
                &preimage,
                claim_params(our_keys, &chain_client, &boltz_client, options.clone()),
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), NO_EXPECTED_AMOUNT);

        let err = script
            .with_expected_lockup_amount(Amount::from_sat(FUNDING_SAT))
            .construct_claim(
                &preimage,
                claim_params(our_keys, &chain_client, &boltz_client, options),
            )
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Expected Bitcoin client");
    }

    const TIMEOUT_HEIGHT: u32 = 200;

    fn cooperative(boltz_api: &BoltzApiClientV2) -> Option<Cooperative<'_>> {
        Some(Cooperative {
            boltz_api,
            swap_id: "id".to_string(),
            signature: None,
        })
    }

    fn assert_script_path_claim(tx: &Transaction, preimage: &Preimage) {
        assert_eq!(tx.input[0].witness.len(), 4);
        assert_eq!(
            tx.input[0].witness.nth(1).unwrap(),
            preimage.bytes.unwrap().as_slice()
        );
        assert_eq!(tx.input[0].sequence, Sequence::ZERO);
    }

    fn assert_script_path_refund(tx: &Transaction) {
        assert_eq!(tx.input[0].witness.len(), 3);
        assert_eq!(tx.input[0].sequence, Sequence::ZERO);
        assert_eq!(tx.lock_time, LockTime::from_consensus(TIMEOUT_HEIGHT));
    }

    #[macros::test_all]
    fn timeout_margin_defaults_to_three_and_rejects_zero() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);

        assert_eq!(swap_tx.swap_script.timeout_height(), Some(TIMEOUT_HEIGHT));
        assert_eq!(swap_tx.timeout_guard.margin(), 3);
        assert!(matches!(
            swap_tx.clone().with_timeout_margin(0),
            Err(Error::Generic(_))
        ));
        assert_eq!(
            swap_tx
                .with_timeout_margin(255)
                .unwrap()
                .timeout_guard
                .margin(),
            255
        );
    }

    #[macros::async_test_all]
    async fn cooperative_claim_before_the_margin_asks_boltz() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let boltz = unreachable_boltz();

        let err = swap_tx
            .with_tip_height(TIMEOUT_HEIGHT - 4)
            .sign_claim(
                &keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                cooperative(&boltz),
            )
            .await
            .unwrap_err();

        assert!(matches!(err.preimage_sent_cause(), Error::HTTP(_)));
    }

    #[macros::async_test_all]
    async fn cooperative_claim_inside_the_margin_takes_the_script_path() {
        let boltz = unreachable_boltz();

        for swap_type in [SwapType::ReverseSubmarine, SwapType::Chain] {
            let (swap_tx, keys, preimage) = swap_tx_fixture(swap_type, SwapTxKind::Claim);

            for tip in [TIMEOUT_HEIGHT - 3, TIMEOUT_HEIGHT - 1] {
                let tx = swap_tx
                    .clone()
                    .with_tip_height(tip)
                    .sign_claim(
                        &keys,
                        &preimage,
                        FUNDING_SAT,
                        Fee::Relative(1.0),
                        cooperative(&boltz),
                    )
                    .await
                    .unwrap();

                assert_script_path_claim(&tx, &preimage);
                assert_eq!(
                    FUNDING_SAT - tx.output[0].value.to_sat(),
                    swap_tx.size(&keys, false).unwrap() as u64
                );
            }
        }
    }

    #[macros::async_test_all]
    async fn cooperative_claim_honours_a_wider_margin() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let boltz = unreachable_boltz();

        let tx = swap_tx
            .with_tip_height(TIMEOUT_HEIGHT - 10)
            .with_timeout_margin(10)
            .unwrap()
            .sign_claim(
                &keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                cooperative(&boltz),
            )
            .await
            .unwrap();

        assert_script_path_claim(&tx, &preimage);
    }

    #[macros::async_test_all]
    async fn claim_at_or_after_the_timeout_needs_the_opt_in() {
        let (swap_tx, keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let boltz = unreachable_boltz();

        for tip in [TIMEOUT_HEIGHT, TIMEOUT_HEIGHT + 50] {
            let swap_tx = swap_tx.clone().with_tip_height(tip);

            for is_cooperative in [cooperative(&boltz), None] {
                let err = swap_tx
                    .sign_claim(
                        &keys,
                        &preimage,
                        FUNDING_SAT,
                        Fee::Absolute(FEE_SAT),
                        is_cooperative,
                    )
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::LockupTimeoutReached));
            }

            let swap_tx = swap_tx.with_claim_after_timeout(true);
            for is_cooperative in [cooperative(&boltz), None] {
                let tx = swap_tx
                    .sign_claim(
                        &keys,
                        &preimage,
                        FUNDING_SAT,
                        Fee::Absolute(FEE_SAT),
                        is_cooperative,
                    )
                    .await
                    .unwrap();
                assert_script_path_claim(&tx, &preimage);
            }
        }
    }

    #[macros::async_test_all]
    async fn cooperative_refund_before_the_margin_asks_boltz() {
        let (swap_tx, keys, _) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz = unreachable_boltz();

        let err = swap_tx
            .with_tip_height(TIMEOUT_HEIGHT - 4)
            .sign_refund(&keys, Fee::Absolute(FEE_SAT), cooperative(&boltz))
            .await
            .unwrap_err();

        assert!(matches!(err, Error::HTTP(_)));
    }

    #[macros::async_test_all]
    async fn cooperative_refund_near_or_after_the_timeout_takes_the_script_path() {
        let boltz = unreachable_boltz();

        for swap_type in [SwapType::Submarine, SwapType::Chain] {
            let (swap_tx, keys, _) = swap_tx_fixture(swap_type, SwapTxKind::Refund);

            for tip in [TIMEOUT_HEIGHT - 3, TIMEOUT_HEIGHT, TIMEOUT_HEIGHT + 50] {
                let tx = swap_tx
                    .clone()
                    .with_tip_height(tip)
                    .sign_refund(&keys, Fee::Relative(1.0), cooperative(&boltz))
                    .await
                    .unwrap();

                assert_script_path_refund(&tx);
                assert_eq!(
                    FUNDING_SAT - tx.output[0].value.to_sat(),
                    swap_tx.size(&keys, false).unwrap() as u64
                );
            }
        }
    }

    #[macros::async_test_all]
    async fn cooperative_signing_without_a_tip_is_refused() {
        let boltz = unreachable_boltz();

        let (claim, claim_keys, preimage) =
            swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        assert_eq!(claim.timeout_guard.tip_height(), None);
        let err = claim
            .sign_claim(
                &claim_keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                cooperative(&boltz),
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        let tx = claim
            .sign_claim(
                &claim_keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                None,
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, &preimage);

        let (refund, refund_keys, _) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let err = refund
            .sign_refund(&refund_keys, Fee::Absolute(FEE_SAT), cooperative(&boltz))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        let tx = refund
            .sign_refund(&refund_keys, Fee::Absolute(FEE_SAT), None)
            .await
            .unwrap();
        assert_script_path_refund(&tx);
    }

    #[macros::test_all]
    fn size_ignores_the_timeout() {
        for (swap_type, kind) in [
            (SwapType::ReverseSubmarine, SwapTxKind::Claim),
            (SwapType::Submarine, SwapTxKind::Refund),
        ] {
            let (swap_tx, keys, _) = swap_tx_fixture(swap_type, kind);
            let cooperative_size = swap_tx.size(&keys, true).unwrap();
            let script_path_size = swap_tx.size(&keys, false).unwrap();
            assert!(cooperative_size < script_path_size);

            for tip in [TIMEOUT_HEIGHT - 1, TIMEOUT_HEIGHT + 50] {
                let swap_tx = swap_tx.clone().with_tip_height(tip);
                assert_eq!(swap_tx.size(&keys, true).unwrap(), cooperative_size);
                assert_eq!(swap_tx.size(&keys, false).unwrap(), script_path_size);
            }
        }
    }

    #[macros::async_test_all]
    async fn constructors_take_the_tip_from_the_chain_client() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let address = swap_tx
            .swap_script
            .to_address(BitcoinChain::Bitcoin)
            .unwrap()
            .to_string();
        let client = ConfirmingBitcoinClient {
            confirmed: true,
            tip_height: Some(150),
        };
        let boltz = unreachable_boltz();

        let confirmed =
            BtcSwapTx::new_claim_confirmed(swap_tx.swap_script.clone(), address.clone(), &client)
                .await
                .unwrap();
        assert_eq!(confirmed.timeout_guard.tip_height(), Some(150));

        let claim = BtcSwapTx::new_claim(
            swap_tx.swap_script.clone(),
            address.clone(),
            &client,
            &boltz,
            "id".to_string(),
        )
        .await
        .unwrap();
        assert_eq!(claim.timeout_guard.tip_height(), Some(150));

        let (refund_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let refund = BtcSwapTx::new_refund(
            refund_tx.swap_script.clone(),
            &address,
            &client,
            &boltz,
            "id".to_string(),
        )
        .await
        .unwrap();
        assert_eq!(refund.timeout_guard.tip_height(), Some(150));

        let unset = BtcSwapTx::new_claim_with_utxo(
            swap_tx.swap_script,
            address.clone(),
            &client,
            claim.utxos[0].clone(),
        )
        .unwrap();
        assert_eq!(unset.timeout_guard.tip_height(), None);
        let unset =
            BtcSwapTx::new_refund_with_utxo(refund_tx.swap_script, &address, &client, refund.utxos)
                .unwrap();
        assert_eq!(unset.timeout_guard.tip_height(), None);
    }

    #[macros::async_test_all]
    async fn constructors_propagate_a_tip_error() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim);
        let address = swap_tx
            .swap_script
            .to_address(BitcoinChain::Bitcoin)
            .unwrap()
            .to_string();
        let client = ConfirmingBitcoinClient {
            confirmed: true,
            tip_height: None,
        };
        let boltz = unreachable_boltz();

        let err =
            BtcSwapTx::new_claim_confirmed(swap_tx.swap_script.clone(), address.clone(), &client)
                .await
                .unwrap_err();
        assert_eq!(err.message(), "tip unavailable");

        let err = BtcSwapTx::new_claim(
            swap_tx.swap_script,
            address.clone(),
            &client,
            &boltz,
            "id".to_string(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.message(), "tip unavailable");

        let (refund_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let err = BtcSwapTx::new_refund(
            refund_tx.swap_script,
            &address,
            &client,
            &boltz,
            "id".to_string(),
        )
        .await
        .unwrap_err();
        assert_eq!(err.message(), "tip unavailable");
    }
}
