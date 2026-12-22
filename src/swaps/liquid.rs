use crate::network::LockupStatus;
use crate::swaps::validations::LockupAmount;
use bitcoin::{
    hashes::{hash160, Hash},
    hex::DisplayHex,
    key::rand::{rngs::OsRng, RngCore},
    secp256k1::Keypair,
    Amount, Witness, XOnlyPublicKey,
};
use elements::{
    confidential::{Asset, AssetBlindingFactor, ValueBlindingFactor},
    secp256k1_zkp::{Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache},
    taproot::{LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo},
    Address, AddressParams, AssetIssuance, BlockHash, LockTime, OutPoint, SchnorrSig,
    SchnorrSighashType, Script, Sequence, Transaction, TxIn, TxInWitness, TxOut, TxOutSecrets,
    TxOutWitness,
};
use secp256k1_musig::{musig, Scalar};
use std::{fmt, str::FromStr};

use elements::encode::serialize;
use elements::secp256k1_zkp::Message;

use crate::util::{
    hex_to_bytes32, script_num_to_u32,
    secrets::{rng_32b, Preimage},
};

use crate::error::Error;

use super::{
    boltz::{
        BoltzApiClientV2, ChainSwapDetails, Cooperative, CreateReverseResponse,
        CreateSubmarineResponse, Side, SwapTxKind, SwapType, ToSign,
    },
    validations::{self, TimeoutGuard},
    wrappers::SwapScriptCommon,
};
use crate::fees::{create_tx_with_fee, Fee};
use crate::network::{LiquidChain, LiquidClient};
use elements::bitcoin::PublicKey;
use elements::secp256k1_zkp::Keypair as ZKKeyPair;
use elements::{
    address::Address as EAddress,
    opcodes::all::*,
    script::{Builder as EBuilder, Instruction},
};

pub(crate) fn find_utxo(tx: &Transaction, script_pubkey: &Script) -> Option<(OutPoint, TxOut)> {
    for (vout, output) in tx.clone().output.into_iter().enumerate() {
        if output.script_pubkey == *script_pubkey {
            let outpoint = OutPoint::new(tx.txid(), vout as u32);
            return Some((outpoint, output));
        }
    }
    None
}

pub(crate) fn parse_output_address(address: &str, network: LiquidChain) -> Result<Address, Error> {
    Ok(Address::parse_with_params(address, network.into())?)
}

fn network_of_address(address: &Address) -> Result<LiquidChain, Error> {
    [
        LiquidChain::Liquid,
        LiquidChain::LiquidTestnet,
        LiquidChain::LiquidRegtest,
    ]
    .into_iter()
    .find(|network| address.params == <&'static AddressParams>::from(*network))
    .ok_or(Error::Protocol(
        "Output address is of an unknown Liquid network".to_string(),
    ))
}

pub(crate) fn unblind_utxo(
    network: LiquidChain,
    utxo: TxOut,
    blinding_key: SecretKey,
) -> Result<TxOutSecrets, Error> {
    let secp = Secp256k1::new();
    let secrets = utxo.unblind(&secp, blinding_key)?;
    validations::validate_lbtc_asset(secrets.asset, network)?;
    Ok(secrets)
}

/// Those of `utxos` that unblind with `blinding_key` to the L-BTC of
/// `network`, with their amounts, the largest first. Outputs that do not
/// unblind, or hold another asset, are skipped.
fn lbtc_outputs(
    utxos: Vec<(OutPoint, TxOut)>,
    network: LiquidChain,
    blinding_key: SecretKey,
) -> Vec<(u64, OutPoint, TxOut)> {
    let mut outputs: Vec<_> = utxos
        .into_iter()
        .filter_map(|(outpoint, output)| {
            let value = unblind_utxo(network, output.clone(), blinding_key)
                .ok()?
                .value;
            Some((value, outpoint, output))
        })
        .collect();
    outputs.sort_by_key(|(value, _, _)| std::cmp::Reverse(*value));
    outputs
}

/// The largest of `utxos` that unblinds with `blinding_key` to the L-BTC of
/// `network`.
pub(crate) fn largest_lbtc_output(
    utxos: Vec<(OutPoint, TxOut)>,
    network: LiquidChain,
    blinding_key: SecretKey,
) -> Option<(OutPoint, TxOut)> {
    lbtc_outputs(utxos, network, blinding_key)
        .into_iter()
        .next()
        .map(|(_, outpoint, output)| (outpoint, output))
}

/// Liquid v2 swap script helper.
#[derive(Clone, PartialEq)]
pub struct LBtcSwapScript {
    pub swap_type: SwapType,
    pub side: Option<Side>,
    pub funding_addrs: Option<Address>,
    pub hashlock: hash160::Hash,
    pub receiver_pubkey: PublicKey,
    pub locktime: LockTime,
    pub sender_pubkey: PublicKey,
    pub blinding_key: ZKKeyPair,
}

impl fmt::Debug for LBtcSwapScript {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LBtcSwapScript")
            .field("swap_type", &self.swap_type)
            .field("side", &self.side)
            .field("funding_addrs", &self.funding_addrs)
            .field("hashlock", &self.hashlock)
            .field("receiver_pubkey", &self.receiver_pubkey)
            .field("locktime", &self.locktime)
            .field("sender_pubkey", &self.sender_pubkey)
            .field("blinding_key", &"[REDACTED]")
            .finish()
    }
}

impl LBtcSwapScript {
    /// Create the struct for a submarine swap from boltz create response.
    pub fn submarine_from_swap_resp(
        create_swap_response: &CreateSubmarineResponse,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let claim_script =
            Script::from_hex_no_prefix(&create_swap_response.swap_tree.claim_leaf.output)?;
        let refund_script =
            Script::from_hex_no_prefix(&create_swap_response.swap_tree.refund_leaf.output)?;

        let claim_instructions = claim_script.instructions();
        let refund_instructions = refund_script.instructions();

        let mut last_op = OP_0NOTEQUAL;
        let mut hashlock = None;
        let mut locktime = None;

        for instruction in claim_instructions {
            match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.len() == 20 {
                        hashlock = Some(hash160::Hash::from_slice(bytes)?);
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
                        locktime = Some(LockTime::from_height(script_num_to_u32(bytes)?)?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        let hashlock =
            hashlock.ok_or_else(|| Error::Protocol("No hashlock provided".to_string()))?;

        let locktime =
            locktime.ok_or_else(|| Error::Protocol("No timelock provided".to_string()))?;
        validations::validate_timelock(
            locktime.to_consensus_u32(),
            create_swap_response.timeout_block_height,
        )?;

        let funding_addrs = Address::from_str(&create_swap_response.address)?;

        let blinding_str = create_swap_response
            .blinding_key
            .as_ref()
            .ok_or(Error::Protocol(
                "No blinding key provided in Create Swap Response".to_string(),
            ))?;
        let blinding_key = ZKKeyPair::from_seckey_str(&Secp256k1::new(), blinding_str)?;

        Ok(Self {
            swap_type: SwapType::Submarine,
            side: None,
            funding_addrs: Some(funding_addrs),
            hashlock,
            receiver_pubkey: create_swap_response.claim_public_key,
            locktime,
            sender_pubkey: our_pubkey,
            blinding_key,
        })
    }

    /// Create the struct for a reverse swap from boltz create response.
    pub fn reverse_from_swap_resp(
        reverse_response: &CreateReverseResponse,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let claim_script =
            Script::from_hex_no_prefix(&reverse_response.swap_tree.claim_leaf.output)?;
        let refund_script =
            Script::from_hex_no_prefix(&reverse_response.swap_tree.refund_leaf.output)?;

        let claim_instructions = claim_script.instructions();
        let refund_instructions = refund_script.instructions();

        let mut last_op = OP_0NOTEQUAL;
        let mut hashlock = None;
        let mut locktime = None;

        for instruction in claim_instructions {
            match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.len() == 20 {
                        hashlock = Some(hash160::Hash::from_slice(bytes)?);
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
                        locktime = Some(LockTime::from_height(script_num_to_u32(bytes)?)?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        let hashlock =
            hashlock.ok_or_else(|| Error::Protocol("No hashlock provided".to_string()))?;

        let locktime =
            locktime.ok_or_else(|| Error::Protocol("No timelock provided".to_string()))?;
        validations::validate_timelock(
            locktime.to_consensus_u32(),
            u64::from(reverse_response.timeout_block_height),
        )?;

        let funding_addrs = Address::from_str(&reverse_response.lockup_address)?;

        let blinding_str = reverse_response
            .blinding_key
            .as_ref()
            .ok_or(Error::Protocol(
                "No blinding key provided in Create Swap Response".to_string(),
            ))?;
        let blinding_key = ZKKeyPair::from_seckey_str(&Secp256k1::new(), blinding_str)?;

        Ok(Self {
            swap_type: SwapType::ReverseSubmarine,
            side: None,
            funding_addrs: Some(funding_addrs),
            hashlock,
            receiver_pubkey: our_pubkey,
            locktime,
            sender_pubkey: reverse_response.refund_public_key,
            blinding_key,
        })
    }

    /// Create the struct for a chain swap from boltz create response.
    pub fn chain_from_swap_resp(
        side: Side,
        chain_swap_details: ChainSwapDetails,
        our_pubkey: PublicKey,
    ) -> Result<Self, Error> {
        let claim_script =
            Script::from_hex_no_prefix(&chain_swap_details.swap_tree.claim_leaf.output)?;
        let refund_script =
            Script::from_hex_no_prefix(&chain_swap_details.swap_tree.refund_leaf.output)?;

        let claim_instructions = claim_script.instructions();
        let refund_instructions = refund_script.instructions();

        let mut last_op = OP_0NOTEQUAL;
        let mut hashlock = None;
        let mut locktime = None;

        for instruction in claim_instructions {
            match instruction {
                Ok(Instruction::PushBytes(bytes)) => {
                    if bytes.len() == 20 {
                        hashlock = Some(hash160::Hash::from_slice(bytes)?);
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
                        locktime = Some(LockTime::from_height(script_num_to_u32(bytes)?)?);
                    } else {
                        continue;
                    }
                }
                _ => continue,
            }
        }

        let hashlock =
            hashlock.ok_or_else(|| Error::Protocol("No hashlock provided".to_string()))?;

        let locktime =
            locktime.ok_or_else(|| Error::Protocol("No timelock provided".to_string()))?;
        validations::validate_timelock(
            locktime.to_consensus_u32(),
            u64::from(chain_swap_details.timeout_block_height),
        )?;

        let funding_addrs = Address::from_str(&chain_swap_details.lockup_address)?;

        let (sender_pubkey, receiver_pubkey) = match side {
            Side::Lockup => (our_pubkey, chain_swap_details.server_public_key),
            Side::Claim => (chain_swap_details.server_public_key, our_pubkey),
        };

        let blinding_str = chain_swap_details
            .blinding_key
            .as_ref()
            .ok_or(Error::Protocol(
                "No blinding key provided in ChainSwapDetails".to_string(),
            ))?;
        let blinding_key = ZKKeyPair::from_seckey_str(&Secp256k1::new(), blinding_str)?;

        Ok(Self {
            swap_type: SwapType::Chain,
            side: Some(side),
            funding_addrs: Some(funding_addrs),
            hashlock,
            receiver_pubkey,
            locktime,
            sender_pubkey,
            blinding_key,
        })
    }

    fn claim_script(&self) -> Script {
        match self.swap_type {
            SwapType::Submarine => EBuilder::new()
                .push_opcode(OP_HASH160)
                .push_slice(self.hashlock.as_byte_array())
                .push_opcode(OP_EQUALVERIFY)
                .push_slice(&self.receiver_pubkey.inner.x_only_public_key().0.serialize())
                .push_opcode(OP_CHECKSIG)
                .into_script(),

            SwapType::ReverseSubmarine | SwapType::Chain => EBuilder::new()
                .push_opcode(OP_SIZE)
                .push_int(32)
                .push_opcode(OP_EQUALVERIFY)
                .push_opcode(OP_HASH160)
                .push_slice(self.hashlock.as_byte_array())
                .push_opcode(OP_EQUALVERIFY)
                .push_slice(&self.receiver_pubkey.inner.x_only_public_key().0.serialize())
                .push_opcode(OP_CHECKSIG)
                .into_script(),
        }
    }

    fn refund_script(&self) -> Script {
        // Refund scripts are same for all swap types
        EBuilder::new()
            .push_slice(&self.sender_pubkey.inner.x_only_public_key().0.serialize())
            .push_opcode(OP_CHECKSIGVERIFY)
            .push_int(self.locktime.to_consensus_u32().into())
            .push_opcode(OP_CLTV)
            .into_script()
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

    /// Internally used to convert struct into a bitcoin::Script type
    fn taproot_spendinfo(&self) -> Result<TaprootSpendInfo, Error> {
        let secp = Secp256k1::new();

        // Setup Key Aggregation cache
        let key_agg_cache = self.musig_keyagg_cache();

        // Construct the Taproot
        let internal_key = key_agg_cache.agg_pk();

        let taproot_builder = TaprootBuilder::new();

        let taproot_builder =
            taproot_builder.add_leaf_with_ver(1, self.claim_script(), LeafVersion::default())?;
        let taproot_builder =
            taproot_builder.add_leaf_with_ver(1, self.refund_script(), LeafVersion::default())?;

        let taproot_spend_info =
            taproot_builder.finalize(&secp, convert_xonly_key(internal_key))?;

        // Verify taproot construction
        if let Some(funding_addrs) = &self.funding_addrs {
            let claim_key = taproot_spend_info.output_key();

            let lockup_spk = funding_addrs.script_pubkey();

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

            let lockup_xonly_pubkey = XOnlyPublicKey::from_slice(lockup_xonly_pubkey_bytes)?;

            validations::validate_taproot_claim_key(
                &lockup_xonly_pubkey,
                &claim_key.into_inner(),
                &format!("{claim_key:?}"),
            )?;

            log::info!("Taproot creation and verification success!");
        }

        Ok(taproot_spend_info)
    }

    /// Get taproot address for the swap script.
    /// Always returns a confidential address
    pub fn to_address(&self, network: LiquidChain) -> Result<EAddress, Error> {
        let taproot_spend_info = self.taproot_spendinfo()?;

        Ok(EAddress::p2tr(
            &Secp256k1::new(),
            taproot_spend_info.internal_key(),
            taproot_spend_info.merkle_root(),
            Some(self.blinding_key.public_key()),
            network.into(),
        ))
    }

    pub fn validate_address(&self, chain: LiquidChain, address: String) -> Result<(), Error> {
        validations::validate_lockup_address(&self.to_address(chain)?.to_string(), &address)
    }

    /// The lockup of the swap as the chain client sees it: among the unspent
    /// outputs at the swap address, the largest that unblinds with the
    /// swap's blinding key to L-BTC. `None` when the address holds nothing.
    ///
    /// Anyone can pay the address, and Boltz knows the blinding key. Taking
    /// the latest output instead would let a later, smaller one stand in for
    /// the lockup; outputs of another asset or blinded to another key are
    /// not lockups of this swap at all. When no output qualifies, the last
    /// one listed is returned as it is, for the checks that follow to name
    /// what is wrong with it.
    pub async fn fetch_utxo<LC: LiquidClient + ?Sized>(
        &self,
        liquid_client: &LC,
    ) -> Result<Option<(OutPoint, TxOut)>, Error> {
        let network = liquid_client.network();
        let address = self.to_address(network)?;
        let utxos = liquid_client.get_address_utxos(&address).await?;
        let last = utxos.last().cloned();
        Ok(largest_lbtc_output(utxos, network, self.blinding_key.secret_key()).or(last))
    }

    /// The lockup to claim: the largest L-BTC output the swap's blinding key
    /// unblinds that is in a block, and only under `zero_conf`, when no such
    /// output holds `amount`, the largest there is. `None` when the address
    /// holds nothing.
    ///
    /// Boltz can send the address a larger output that never confirms. Chosen
    /// by size alone it would hide the confirmed lockup and block the claim,
    /// or, under zero-conf, have the claim reveal the preimage for an output
    /// Boltz can still take back.
    ///
    /// Without zero-conf, a confirmed output below `amount` is not taken
    /// while an unconfirmed one holds it, and, for [`LockupAmount::Trusted`]
    /// and a [`LockupAmount::Stated`] amount no confirmed output holds, no
    /// confirmed output is taken while a larger one is unconfirmed: that
    /// fails with [`Error::LockupNotConfirmed`], for the caller to retry.
    pub(crate) async fn fetch_claim_utxo<LC: LiquidClient + ?Sized>(
        &self,
        liquid_client: &LC,
        amount: LockupAmount,
        zero_conf: bool,
    ) -> Result<Option<(OutPoint, TxOut)>, Error> {
        let network = liquid_client.network();
        let address = self.to_address(network)?;
        let utxos = liquid_client.get_address_utxos(&address).await?;
        let last = utxos.last().cloned();
        let outputs = lbtc_outputs(utxos, network, self.blinding_key.secret_key());

        let mut largest_unconfirmed: Option<Amount> = None;
        for (value, outpoint, output) in &outputs {
            let value = Amount::from_sat(*value);
            if zero_conf && !amount.prefers_confirmed(value) {
                break;
            }
            let status = liquid_client.get_lockup_status(&address, *outpoint).await;
            match status {
                Ok(LockupStatus::Confirmed) => {
                    validations::validate_no_confirming_lockup(
                        largest_unconfirmed
                            .is_some_and(|larger| amount.may_be_confirming(value, larger)),
                    )?;
                    return Ok(Some((*outpoint, output.clone())));
                }
                Ok(LockupStatus::Unconfirmed) => {
                    largest_unconfirmed.get_or_insert(value);
                }
                Err(error) if !zero_conf => return Err(error),
                _ => {}
            }
        }
        Ok(outputs
            .into_iter()
            .next()
            .map(|(_, outpoint, output)| (outpoint, output))
            .or(last))
    }

    /// Fails unless the chain client sees `outpoint`, a lockup of this
    /// script, in a block and not spent by a confirmed transaction.
    pub(crate) async fn require_confirmed_lockup<LC: LiquidClient + ?Sized>(
        &self,
        liquid_client: &LC,
        outpoint: OutPoint,
    ) -> Result<(), Error> {
        let address = self.to_address(liquid_client.network())?;
        validations::validate_lockup_status(
            liquid_client.get_lockup_status(&address, outpoint).await?,
        )
    }

    pub(crate) async fn fetch_swap_utxo<LC: LiquidClient + ?Sized>(
        &self,
        lockup_tx: Option<&Transaction>,
        liquid_client: &LC,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
        tx_kind: SwapTxKind,
    ) -> Result<(OutPoint, TxOut), Error> {
        let utxo = match lockup_tx {
            Some(tx) => self.find_utxo(tx, liquid_client.network()).await,
            None => match (self.fetch_utxo(liquid_client).await, tx_kind) {
                (Ok(Some(r)), _) => Ok(r),
                (Ok(None), SwapTxKind::Claim) => Err(Error::LockupNotVisible),
                (Err(e), SwapTxKind::Claim) => Err(e),
                (Ok(None) | Err(_), SwapTxKind::Refund) => {
                    self.fetch_confirmed_lockup_utxo_boltz(liquid_client, boltz_client, swap_id)
                        .await
                }
            },
        }?;
        Ok(utxo)
    }

    pub(crate) async fn find_utxo(
        &self,
        tx: &Transaction,
        network: LiquidChain,
    ) -> Result<(OutPoint, TxOut), Error> {
        let address = self.to_address(network)?;
        find_utxo(tx, &address.script_pubkey()).ok_or(Error::Protocol(
            "No Liquid UTXO detected for this script".to_string(),
        ))
    }

    /// Fetch utxo for script from BoltzApi
    pub async fn fetch_lockup_utxo_boltz(
        &self,
        network: LiquidChain,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
        tx_kind: SwapTxKind,
    ) -> Result<(OutPoint, TxOut), Error> {
        let tx = self
            .fetch_lockup_tx_boltz(boltz_client, swap_id, tx_kind)
            .await?;
        self.find_utxo(&tx, network).await
    }

    pub(crate) async fn fetch_confirmed_lockup_utxo_boltz<LC: LiquidClient + ?Sized>(
        &self,
        liquid_client: &LC,
        boltz_client: &BoltzApiClientV2,
        swap_id: &str,
    ) -> Result<(OutPoint, TxOut), Error> {
        let boltz_tx = self
            .fetch_lockup_tx_boltz(boltz_client, swap_id, SwapTxKind::Refund)
            .await?;
        self.confirm_lockup_tx(&boltz_tx, liquid_client).await
    }

    pub(crate) async fn confirm_lockup_tx<LC: LiquidClient + ?Sized>(
        &self,
        boltz_tx: &Transaction,
        liquid_client: &LC,
    ) -> Result<(OutPoint, TxOut), Error> {
        let txid = boltz_tx.txid();
        let tx = liquid_client.get_tx(txid).await?;
        validations::validate_chain_lockup_txid(&tx.txid(), &txid)?;
        self.find_utxo(&tx, liquid_client.network()).await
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
                    let transaction = boltz_client
                        .get_chain_txs(swap_id)
                        .await?
                        .server_lock
                        .ok_or(Error::Protocol(
                            "No server_lock transaction for Chain Swap available".to_string(),
                        ))?
                        .transaction;
                    (transaction.id, transaction.hex)
                }
                SwapTxKind::Refund => {
                    let transaction = boltz_client
                        .get_chain_txs(swap_id)
                        .await?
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
        let expected_txid = elements::Txid::from_str(&expected_txid)
            .map_err(|e| Error::Protocol(format!("Invalid lockup transaction ID: {e}")))?;
        let tx: Transaction = elements::encode::deserialize(&hex::decode(hex)?)?;
        let actual_txid = tx.txid();
        validations::validate_boltz_lockup_txid(&actual_txid, &expected_txid)?;
        Ok(tx)
    }

    // Get the chain genesis hash. Requires for sighash calculation
    pub async fn genesis_hash<LC: LiquidClient>(
        &self,
        liquid_client: &LC,
    ) -> Result<BlockHash, Error> {
        liquid_client.get_genesis_hash().await
    }
}

/// Liquid swap transaction helper.
#[doc(hidden)]
#[derive(Debug, Clone)]
pub struct LBtcSwapTx {
    pub kind: SwapTxKind,
    pub swap_script: LBtcSwapScript,
    pub output_address: Address,
    /// Extra fixed-amount outputs paid in addition to `output_address`.
    /// `output_address` receives the remainder (input - fee - sum of these)
    /// and remains the first payment output.
    pub additional_outputs: Vec<(Address, u64)>,
    pub funding_outpoint: OutPoint,
    pub funding_utxo: TxOut, // there should only ever be one outpoint in a swap
    pub genesis_hash: BlockHash, // Required to calculate sighash
    /// Chain tip, margin and opt-in that keep signing away from the lockup
    /// timeout.
    pub timeout_guard: TimeoutGuard,
}

impl LBtcSwapTx {
    /// Checks that the lockup UTXO unblinds to exactly `expected_amount`
    /// satoshis.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::verify_server_lockup`](crate::ReverseSwap::verify_server_lockup)
    /// or [`ChainSwap::verify_server_lockup`](crate::ChainSwap::verify_server_lockup).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::verify_server_lockup or ChainSwap::verify_server_lockup"
    )]
    pub fn validate_lockup_amount(
        &self,
        network: LiquidChain,
        expected_amount: u64,
    ) -> Result<(), Error> {
        let secrets = unblind_utxo(
            network,
            self.funding_utxo.clone(),
            self.swap_script.blinding_key.secret_key(),
        )?;
        validations::validate_exact_lockup_amount_liquid(secrets.value, expected_amount)
    }

    /// Craft a new ClaimTx from a caller-provided lockup UTXO, without any Boltz
    /// API access. Obtain the UTXO from the Electrum-only [`Self::fetch_utxo`].
    /// Only works for Reverse and Chain Swaps.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    pub async fn new_claim_with_utxo<LC: LiquidClient + ?Sized>(
        swap_script: LBtcSwapScript,
        output_address: String,
        liquid_client: &LC,
        utxo: (OutPoint, TxOut),
    ) -> Result<LBtcSwapTx, Error> {
        let tip_height = liquid_client.get_tip_height().await?;
        Self::claim_with_utxo(
            swap_script,
            output_address,
            liquid_client,
            utxo,
            TimeoutGuard::default().with_tip_height(tip_height),
        )
        .await
    }

    pub(crate) async fn claim_with_utxo<LC: LiquidClient + ?Sized>(
        swap_script: LBtcSwapScript,
        output_address: String,
        liquid_client: &LC,
        utxo: (OutPoint, TxOut),
        timeout_guard: TimeoutGuard,
    ) -> Result<LBtcSwapTx, Error> {
        if swap_script.swap_type == SwapType::Submarine {
            return Err(Error::Protocol(
                "Claim transactions cannot be constructed for Submarine swaps.".to_string(),
            ));
        }

        let output_address = parse_output_address(&output_address, liquid_client.network())?;
        let genesis_hash = liquid_client.get_genesis_hash().await?;

        Ok(LBtcSwapTx {
            kind: SwapTxKind::Claim,
            swap_script,
            output_address,
            additional_outputs: Vec::new(),
            funding_outpoint: utxo.0,
            funding_utxo: utxo.1,
            genesis_hash,
            timeout_guard,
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
    /// Every constructor sets it from its chain client.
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
    /// (input - fee - sum of additional outputs) and remains the first payment
    /// output, with the additional outputs following in the given order:
    /// claims order outputs [primary, additions.., fee], refunds
    /// [fee, primary, additions..].
    ///
    /// Calling this again replaces the previously set list. All addresses must
    /// be confidential and all amounts positive (the rangeproof cannot prove a
    /// zero value); violations error when the transaction is built.
    /// Cooperative signing commits to every output, including the additional
    /// ones.
    pub fn with_additional_outputs(mut self, additional_outputs: Vec<(Address, u64)>) -> Self {
        self.additional_outputs = additional_outputs;
        self
    }

    /// Craft a new ClaimTx. Only works for Reverse and Chain Swaps.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    #[allow(deprecated)]
    pub async fn new_claim<LC: LiquidClient + ?Sized>(
        swap_script: LBtcSwapScript,
        output_address: String,
        liquid_client: &LC,
        boltz_client: &BoltzApiClientV2,
        swap_id: String,
    ) -> Result<LBtcSwapTx, Error> {
        let utxo = swap_script
            .fetch_swap_utxo(
                None,
                liquid_client,
                boltz_client,
                &swap_id,
                SwapTxKind::Claim,
            )
            .await?;

        Self::new_claim_with_utxo(swap_script, output_address, liquid_client, utxo).await
    }

    /// Craft a new ClaimTx from a confirmed, unspent lockup only, so Boltz
    /// cannot double-spend its lockup after the claim reveals the preimage.
    /// Fails with [`Error::LockupNotConfirmed`], for the caller to retry,
    /// until the chain client sees the lockup in a block, and with
    /// [`Error::LockupSpent`] once a confirmed transaction spends it.
    /// Only works for Reverse and Chain Swaps.
    ///
    /// Deprecated: this will become private. Use
    /// [`ReverseSwap::claim`](crate::ReverseSwap::claim) or
    /// [`ChainSwap::claim`](crate::ChainSwap::claim).
    #[deprecated(
        note = "low-level, will become private; use ReverseSwap::claim or ChainSwap::claim"
    )]
    #[allow(deprecated)]
    pub async fn new_claim_confirmed<LC: LiquidClient + ?Sized>(
        swap_script: LBtcSwapScript,
        output_address: String,
        liquid_client: &LC,
    ) -> Result<LBtcSwapTx, Error> {
        let utxo = swap_script
            .fetch_claim_utxo(liquid_client, LockupAmount::Trusted, false)
            .await?
            .ok_or(Error::LockupNotVisible)?;
        swap_script
            .require_confirmed_lockup(liquid_client, utxo.0)
            .await?;
        Self::new_claim_with_utxo(swap_script, output_address, liquid_client, utxo).await
    }

    /// Construct a RefundTX corresponding to the swap_script. Only works for Submarine and Chain Swaps.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::refund`](crate::SubmarineSwap::refund) or
    /// [`ChainSwap::refund`](crate::ChainSwap::refund).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::refund or ChainSwap::refund"
    )]
    pub async fn new_refund<LC: LiquidClient + ?Sized>(
        swap_script: LBtcSwapScript,
        output_address: &str,
        liquid_client: &LC,
        boltz_client: &BoltzApiClientV2,
        swap_id: String,
    ) -> Result<LBtcSwapTx, Error> {
        if swap_script.swap_type == SwapType::ReverseSubmarine {
            return Err(Error::Protocol(
                "Refund Txs cannot be constructed for Reverse Submarine Swaps.".to_string(),
            ));
        }

        let address = parse_output_address(output_address, liquid_client.network())?;
        let (funding_outpoint, funding_utxo) = swap_script
            .fetch_swap_utxo(
                None,
                liquid_client,
                boltz_client,
                &swap_id,
                SwapTxKind::Refund,
            )
            .await?;

        let genesis_hash = liquid_client.get_genesis_hash().await?;

        Ok(LBtcSwapTx {
            kind: SwapTxKind::Refund,
            swap_script,
            output_address: address,
            additional_outputs: Vec::new(),
            funding_outpoint,
            funding_utxo,
            genesis_hash,
            timeout_guard: TimeoutGuard::default()
                .with_tip_height(liquid_client.get_tip_height().await?),
        })
    }

    /// Construct a RefundTx from a caller-provided lockup UTXO, without any Boltz
    /// API access. Obtain the UTXO from the Electrum-only [`Self::fetch_utxo`].
    /// Only works for Submarine and Chain Swaps.
    ///
    /// Deprecated: this will become private. Use
    /// [`SubmarineSwap::refund`](crate::SubmarineSwap::refund) or
    /// [`ChainSwap::refund`](crate::ChainSwap::refund).
    #[deprecated(
        note = "low-level, will become private; use SubmarineSwap::refund or ChainSwap::refund"
    )]
    pub async fn new_refund_with_utxo<LC: LiquidClient + ?Sized>(
        swap_script: LBtcSwapScript,
        output_address: &str,
        liquid_client: &LC,
        utxo: (OutPoint, TxOut),
    ) -> Result<LBtcSwapTx, Error> {
        if swap_script.swap_type == SwapType::ReverseSubmarine {
            return Err(Error::Protocol(
                "Refund Txs cannot be constructed for Reverse Submarine Swaps.".to_string(),
            ));
        }

        let address = parse_output_address(output_address, liquid_client.network())?;
        let genesis_hash = liquid_client.get_genesis_hash().await?;

        Ok(LBtcSwapTx {
            kind: SwapTxKind::Refund,
            swap_script,
            output_address: address,
            additional_outputs: Vec::new(),
            funding_outpoint: utxo.0,
            funding_utxo: utxo.1,
            genesis_hash,
            timeout_guard: TimeoutGuard::default()
                .with_tip_height(liquid_client.get_tip_height().await?),
        })
    }

    /// Compute the Musig partial signature.
    /// This is used to cooperatively close a Submarine or Chain Swap.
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
    /// Panics if called on a Submarine Swap or Refund Tx.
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
        is_discount_ct: bool,
    ) -> Result<Transaction, Error> {
        if self.swap_script.swap_type == SwapType::Submarine {
            return Err(Error::Protocol(
                "Claim Tx signing is not applicable for Submarine Swaps".to_string(),
            ));
        }

        if self.kind == SwapTxKind::Refund {
            return Err(Error::Protocol(
                "Cannot sign claim with refund-type LBtcSwapTx".to_string(),
            ));
        }

        validations::validate_preimage_hashlock(
            preimage,
            &self.swap_script.hashlock,
            "No preimage provided",
        )?;
        self.validate_lockup_amount(network_of_address(&self.output_address)?, expected_amount)?;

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
            |tx| tx_size(&tx, is_discount_ct),
        )?;

        // If its a cooperative claim, compute the Musig2 Aggregate Signature and use Keypath spending
        if let Some(Cooperative {
            boltz_api,
            swap_id,
            signature,
        }) = is_cooperative
        {
            let claim_tx_taproot_hash = SighashCache::new(&claim_tx)
                .taproot_key_spend_signature_hash(
                    0,
                    &Prevouts::All(&[&self.funding_utxo]),
                    SchnorrSighashType::Default,
                    self.genesis_hash,
                )?;

            let msg = *claim_tx_taproot_hash.as_byte_array();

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
            let claim_tx_hex = serialize(&claim_tx).to_lower_hex_string();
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

                let agg_nonce =
                    musig::AggregatedNonce::new(&[&boltz_public_nonce, &claim_pub_nonce]);

                let musig_session = musig::Session::new(&key_agg_cache, agg_nonce, &msg);

                // Verify the sigs.
                let boltz_partial_sig_verify = musig_session.partial_verify(
                    &key_agg_cache,
                    &boltz_partial_sig,
                    &boltz_public_nonce,
                    convert_public_key(self.swap_script.sender_pubkey.inner), //boltz key
                );

                validations::validate_boltz_partial_signature_liquid(boltz_partial_sig_verify)?;

                let our_partial_sig = musig_session.partial_sign(
                    claim_sec_nonce,
                    &convert_keypair(keys),
                    &key_agg_cache,
                );

                let schnorr_sig = musig_session
                    .partial_sig_agg(&[&boltz_partial_sig, &our_partial_sig])
                    .assume_valid();

                let final_schnorr_sig = SchnorrSig {
                    sig: convert_schnorr_signature(schnorr_sig),
                    hash_ty: SchnorrSighashType::Default,
                };

                let output_key = self.swap_script.taproot_spendinfo()?.output_key();

                let secp = Secp256k1::new();
                let msg = Message::from_digest_slice(&msg)?;
                secp.verify_schnorr(&final_schnorr_sig.sig, &msg, &output_key.into_inner())?;

                let mut script_witness = Witness::new();
                script_witness.push(final_schnorr_sig.to_vec());

                Ok(TxInWitness {
                    amount_rangeproof: elements::RangeProof::EMPTY,
                    inflation_keys_rangeproof: elements::RangeProof::EMPTY,
                    script_witness: script_witness.to_vec().into(),
                    pegin_witness: elements::PeginWitness::EMPTY,
                })
            }
            .await
            .map_err(Error::preimage_sent)?;

            claim_tx.input[0].witness = witness;
        }

        Ok(claim_tx)
    }

    /// Build the blinded payment outputs: the primary output (which receives
    /// the remainder) first, followed by any additional fixed-amount outputs.
    /// The last payment output balances the confidential-transaction blinding
    /// against the input and the explicit fee output.
    ///
    /// All payment outputs are confidential and must carry at least 1 satoshi:
    /// the rangeproof constructor (`TxOut::RANGEPROOF_MIN_VALUE`) cannot prove
    /// a zero value, so zero-valued outputs are rejected up front with a clear
    /// error instead of failing deep inside blinding.
    fn create_payment_outputs(
        &self,
        secp: &Secp256k1<elements::secp256k1_zkp::All>,
        unblinded_utxo: TxOutSecrets,
        absolute_fees: u64,
    ) -> Result<Vec<TxOut>, Error> {
        let mut rng = OsRng;
        let asset_id = unblinded_utxo.asset;

        let total_additional =
            self.additional_outputs
                .iter()
                .try_fold(0u64, |sum, (_, amount)| {
                    if *amount == 0 {
                        return Err(Error::Protocol(
                            "Additional output amount must be greater than zero.".to_string(),
                        ));
                    }
                    sum.checked_add(*amount).ok_or(Error::Protocol(
                        "Additional output amounts overflow.".to_string(),
                    ))
                })?;

        let primary_value = Amount::from_sat(unblinded_utxo.value)
            .checked_sub(Amount::from_sat(absolute_fees))
            .and_then(|value| value.checked_sub(Amount::from_sat(total_additional)))
            .ok_or(Error::Protocol(format!(
                "Output value {} is less than fees {} plus additional outputs {}",
                unblinded_utxo.value, absolute_fees, total_additional
            )))?;

        // A zero primary cannot be blinded (rangeproof minimum is 1 satoshi),
        // so fail here with a protocol error rather than inside blinding.
        if primary_value == Amount::ZERO {
            return Err(Error::Protocol(
                "Primary output value is zero after fees and additional outputs".to_string(),
            ));
        }

        let input_blinding_factors = [(
            unblinded_utxo.value,
            unblinded_utxo.asset_bf,
            unblinded_utxo.value_bf,
        )];
        // The explicit fee output participates in the blinding balance with zero factors.
        let mut output_blinding_factors: Vec<(u64, AssetBlindingFactor, ValueBlindingFactor)> =
            vec![(
                absolute_fees,
                AssetBlindingFactor::zero(),
                ValueBlindingFactor::zero(),
            )];

        let last_index = self.additional_outputs.len();
        let destinations = std::iter::once((&self.output_address, primary_value.to_sat()))
            .chain(self.additional_outputs.iter().map(|(a, v)| (a, *v)));
        let mut payment_outputs = Vec::with_capacity(last_index + 1);

        for (i, (address, value)) in destinations.enumerate() {
            let out_abf = AssetBlindingFactor::new(&mut rng);
            let exp_asset = Asset::Explicit(asset_id);

            let (blinded_asset, asset_surjection_proof) =
                exp_asset.blind(&mut rng, secp, out_abf, &[unblinded_utxo])?;

            // The last payment output balances the blinding equation;
            // the others get random blinding factors.
            let out_vbf = if i == last_index {
                ValueBlindingFactor::last(
                    secp,
                    value,
                    out_abf,
                    &input_blinding_factors,
                    &output_blinding_factors,
                )
            } else {
                ValueBlindingFactor::new(&mut rng)
            };

            let explicit_value = elements::confidential::Value::Explicit(value);
            let msg = elements::RangeProofMessage::new(asset_id, out_abf);
            let ephemeral_sk = SecretKey::new(&mut rng);

            let blinding_key = address
                .blinding_pubkey
                .ok_or(Error::Protocol("No blinding key in tx.".to_string()))?;
            let (blinded_value, nonce, rangeproof) = explicit_value.blind(
                secp,
                out_vbf,
                blinding_key,
                ephemeral_sk,
                &address.script_pubkey(),
                &msg,
            )?;

            if i != last_index {
                output_blinding_factors.push((value, out_abf, out_vbf));
            }

            payment_outputs.push(TxOut {
                script_pubkey: address.script_pubkey(),
                value: blinded_value,
                asset: blinded_asset,
                nonce,
                witness: TxOutWitness {
                    surjection_proof: asset_surjection_proof, // from asset blinding
                    rangeproof,                               // from value blinding
                },
            });
        }

        Ok(payment_outputs)
    }

    fn unblind_funding_utxo(&self) -> Result<TxOutSecrets, Error> {
        unblind_utxo(
            network_of_address(&self.output_address)?,
            self.funding_utxo.clone(),
            self.swap_script.blinding_key.secret_key(),
        )
    }

    fn create_claim(
        &self,
        keys: &Keypair,
        preimage: &Preimage,
        absolute_fees: u64,
        is_cooperative: bool,
    ) -> Result<Transaction, Error> {
        let preimage_bytes = preimage
            .bytes
            .ok_or(Error::Protocol("No preimage provided".to_string()))?;

        let claim_txin = TxIn {
            sequence: Sequence::MAX,
            previous_output: self.funding_outpoint,
            script_sig: Script::new(),
            witness: TxInWitness::default(),
            is_pegin: false,
            asset_issuance: AssetIssuance::default(),
        };

        let secp = Secp256k1::new();

        let unblined_utxo = self.unblind_funding_utxo()?;
        let asset_id = unblined_utxo.asset;

        let mut output = self.create_payment_outputs(&secp, unblined_utxo, absolute_fees)?;
        output.push(TxOut::new_fee(absolute_fees, asset_id));

        let mut claim_tx = Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![claim_txin],
            output,
        };

        if is_cooperative {
            claim_tx.input[0].witness = Self::stubbed_cooperative_witness();
        } else {
            // If Non-Cooperative claim use the Script Path spending
            claim_tx.input[0].sequence = Sequence::ZERO;
            let claim_script = self.swap_script.claim_script();
            let leaf_hash = TapLeafHash::from_script(&claim_script, LeafVersion::default());

            let sighash = SighashCache::new(&claim_tx).taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[&self.funding_utxo]),
                leaf_hash,
                SchnorrSighashType::Default,
                self.genesis_hash,
            )?;

            let msg = Message::from_digest_slice(sighash.as_byte_array())?;

            let sig = secp.sign_schnorr(&msg, keys);

            let final_sig = SchnorrSig {
                sig,
                hash_ty: SchnorrSighashType::Default,
            };

            let control_block = match self
                .swap_script
                .taproot_spendinfo()?
                .control_block(&(claim_script.clone(), LeafVersion::default()))
            {
                Some(r) => r,
                None => return Err(Error::Taproot("Could not create control block".to_string())),
            };

            let mut script_witness = Witness::new();
            script_witness.push(final_sig.to_vec());
            script_witness.push(preimage_bytes);
            script_witness.push(claim_script.as_bytes());
            script_witness.push(control_block.serialize());

            let witness = TxInWitness {
                amount_rangeproof: elements::RangeProof::EMPTY,
                inflation_keys_rangeproof: elements::RangeProof::EMPTY,
                script_witness: script_witness.to_vec().into(),
                pegin_witness: elements::PeginWitness::EMPTY,
            };

            claim_tx.input[0].witness = witness;
        }

        Ok(claim_tx)
    }

    /// Sign a refund transaction.
    /// Panics if called on a Reverse Swap or Claim Tx.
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
        is_discount_ct: bool,
    ) -> Result<Transaction, Error> {
        if self.swap_script.swap_type == SwapType::ReverseSubmarine {
            return Err(Error::Protocol(
                "Refund Tx signing is not applicable for Reverse Submarine Swaps".to_string(),
            ));
        }

        if self.kind == SwapTxKind::Claim {
            return Err(Error::Protocol(
                "Cannot sign refund with a claim-type LBtcSwapTx".to_string(),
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
            |tx| tx_size(&tx, is_discount_ct),
        )?;

        if let Some(Cooperative {
            boltz_api, swap_id, ..
        }) = is_cooperative
        {
            let secp = Secp256k1::new();

            refund_tx.lock_time = LockTime::ZERO;

            let claim_tx_taproot_hash = SighashCache::new(&refund_tx)
                .taproot_key_spend_signature_hash(
                    0,
                    &Prevouts::All(&[&self.funding_utxo]),
                    SchnorrSighashType::Default,
                    self.genesis_hash,
                )?;

            let msg = *claim_tx_taproot_hash.as_byte_array();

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
            let refund_tx_hex = serialize(&refund_tx).to_lower_hex_string();
            let partial_sig_resp = match self.swap_script.swap_type {
                SwapType::Chain => {
                    boltz_api
                        .get_chain_partial_sig(&swap_id, 0, &pub_nonce, &refund_tx_hex)
                        .await
                }
                SwapType::Submarine => {
                    boltz_api
                        .get_submarine_partial_sig(&swap_id, 0, &pub_nonce, &refund_tx_hex)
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

            let agg_nonce = musig::AggregatedNonce::new(&[&boltz_public_nonce, &pub_nonce]);

            let musig_session = musig::Session::new(&key_agg_cache, agg_nonce, &msg);

            // Verify the sigs.
            let boltz_partial_sig_verify = musig_session.partial_verify(
                &key_agg_cache,
                &boltz_partial_sig,
                &boltz_public_nonce,
                convert_public_key(self.swap_script.receiver_pubkey.inner), //boltz key
            );

            validations::validate_boltz_partial_signature_liquid(boltz_partial_sig_verify)?;

            let our_partial_sig =
                musig_session.partial_sign(sec_nonce, &convert_keypair(keys), &key_agg_cache);

            let schnorr_sig = musig_session
                .partial_sig_agg(&[&boltz_partial_sig, &our_partial_sig])
                .assume_valid();

            let final_schnorr_sig = SchnorrSig {
                sig: convert_schnorr_signature(schnorr_sig),
                hash_ty: SchnorrSighashType::Default,
            };

            let output_key = self.swap_script.taproot_spendinfo()?.output_key();

            let msg = Message::from_digest_slice(&msg)?;
            secp.verify_schnorr(&final_schnorr_sig.sig, &msg, &output_key.into_inner())?;

            let mut script_witness = Witness::new();
            script_witness.push(final_schnorr_sig.to_vec());

            let witness = TxInWitness {
                amount_rangeproof: elements::RangeProof::EMPTY,
                inflation_keys_rangeproof: elements::RangeProof::EMPTY,
                script_witness: script_witness.to_vec().into(),
                pegin_witness: elements::PeginWitness::EMPTY,
            };

            refund_tx.input[0].witness = witness;
        }

        Ok(refund_tx)
    }

    fn create_refund(
        &self,
        keys: &Keypair,
        absolute_fees: u64,
        is_cooperative: bool,
    ) -> Result<Transaction, Error> {
        // Create unsigned refund transaction
        let refund_txin = TxIn {
            sequence: Sequence::MAX,
            previous_output: self.funding_outpoint,
            script_sig: Script::new(),
            witness: TxInWitness::default(),
            is_pegin: false,
            asset_issuance: AssetIssuance::default(),
        };

        let secp = Secp256k1::new();

        let unblined_utxo = self.unblind_funding_utxo()?;
        let asset_id = unblined_utxo.asset;

        let mut output = vec![TxOut::new_fee(absolute_fees, asset_id)];
        output.extend(self.create_payment_outputs(&secp, unblined_utxo, absolute_fees)?);

        let refund_script = self.swap_script.refund_script();

        let mut refund_tx = Transaction {
            version: 2,
            lock_time: self.swap_script.locktime,
            input: vec![refund_txin],
            output,
        };

        if is_cooperative {
            refund_tx.input[0].witness = Self::stubbed_cooperative_witness();
        } else {
            refund_tx.input[0].sequence = Sequence::ZERO;

            let leaf_hash = TapLeafHash::from_script(&refund_script, LeafVersion::default());

            let sighash = SighashCache::new(&refund_tx).taproot_script_spend_signature_hash(
                0,
                &Prevouts::All(&[&self.funding_utxo]),
                leaf_hash,
                SchnorrSighashType::Default,
                self.genesis_hash,
            )?;

            let msg = Message::from_digest_slice(sighash.as_byte_array())?;

            let sig = secp.sign_schnorr(&msg, keys);

            let final_sig = SchnorrSig {
                sig,
                hash_ty: SchnorrSighashType::Default,
            };

            let control_block = match self
                .swap_script
                .taproot_spendinfo()?
                .control_block(&(refund_script.clone(), LeafVersion::default()))
            {
                Some(r) => r,
                None => return Err(Error::Taproot("Could not create control block".to_string())),
            };

            let mut script_witness = Witness::new();
            script_witness.push(final_sig.to_vec());
            script_witness.push(refund_script.as_bytes());
            script_witness.push(control_block.serialize());

            let witness = TxInWitness {
                amount_rangeproof: elements::RangeProof::EMPTY,
                inflation_keys_rangeproof: elements::RangeProof::EMPTY,
                script_witness: script_witness.to_vec().into(),
                pegin_witness: elements::PeginWitness::EMPTY,
            };

            refund_tx.input[0].witness = witness;
        }

        Ok(refund_tx)
    }

    fn stubbed_cooperative_witness() -> TxInWitness {
        let mut witness = Witness::new();
        // Stub because we don't want to create cooperative signatures here
        // but still be able to have an accurate size estimation
        witness.push([0; 64]);

        TxInWitness {
            amount_rangeproof: elements::RangeProof::EMPTY,
            inflation_keys_rangeproof: elements::RangeProof::EMPTY,
            script_witness: witness.to_vec().into(),
            pegin_witness: elements::PeginWitness::EMPTY,
        }
    }

    /// Calculate the size of a transaction.
    /// Use this before calling drain to help calculate the absolute fees.
    /// Multiply the size by the fee_rate to get the absolute fees.
    ///
    /// Stays public, without a deprecation, until the swap handles offer a
    /// size estimate.
    pub fn size(
        &self,
        keys: &Keypair,
        is_cooperative: bool,
        is_discount_ct: bool,
    ) -> Result<usize, Error> {
        let dummy_abs_fee = 1;
        let tx = match self.kind {
            SwapTxKind::Claim => {
                let preimage = Preimage::from_vec([0; 32].to_vec())?;
                self.create_claim(keys, &preimage, dummy_abs_fee, is_cooperative)?
            }
            SwapTxKind::Refund => self.create_refund(keys, dummy_abs_fee, is_cooperative)?,
        };
        Ok(tx_size(&tx, is_discount_ct))
    }

    /// Broadcast transaction to the network
    ///
    /// Deprecated: this will become private. Use
    /// [`ChainClient::broadcast_tx`](crate::swaps::ChainClient::broadcast_tx).
    #[deprecated(note = "low-level, will become private; use ChainClient::broadcast_tx")]
    pub async fn broadcast<LC: LiquidClient + ?Sized>(
        &self,
        signed_tx: &Transaction,
        liquid_client: &LC,
    ) -> Result<String, Error> {
        liquid_client.broadcast_tx(signed_tx).await
    }
}

fn convert_schnorr_signature(
    schnorr_sig: secp256k1_musig::schnorr::Signature,
) -> bitcoin::secp256k1::schnorr::Signature {
    bitcoin::secp256k1::schnorr::Signature::from_slice(schnorr_sig.as_byte_array())
        .expect("signature size matches")
}

fn convert_pubkeys_for_musig(
    pubkeys: &[elements::secp256k1_zkp::PublicKey; 2],
) -> [secp256k1_musig::PublicKey; 2] {
    [
        convert_public_key(pubkeys[0]),
        convert_public_key(pubkeys[1]),
    ]
}

fn convert_xonly_key(key: secp256k1_musig::XOnlyPublicKey) -> bitcoin::XOnlyPublicKey {
    bitcoin::XOnlyPublicKey::from_slice(&key.to_byte_array()[..]).expect("xonly key size matches")
}

fn convert_public_key(key: elements::secp256k1_zkp::PublicKey) -> secp256k1_musig::PublicKey {
    secp256k1_musig::PublicKey::from_slice(&key.serialize()[..]).expect("public key size matches")
}

impl SwapScriptCommon for LBtcSwapScript {
    fn swap_type(&self) -> SwapType {
        self.swap_type
    }

    fn receiver_pubkey(&self) -> PublicKey {
        self.receiver_pubkey
    }

    /// Compute the Musig partial signature.
    /// This is used to cooperatively close a Submarine or Chain Swap.
    fn partial_sign(
        &self,
        keys: &Keypair,
        pub_nonce: &str,
        transaction_hash: &str,
    ) -> Result<(musig::PartialSignature, musig::PublicNonce), Error> {
        // Step 1: Start with a Musig KeyAgg Cache
        let pubkeys = [self.receiver_pubkey.inner, self.sender_pubkey.inner];
        let [a, b] = convert_pubkeys_for_musig(&pubkeys);

        let mut key_agg_cache = musig::KeyAggCache::new(&[&a, &b]);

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

fn convert_keypair(keys: &Keypair) -> secp256k1_musig::Keypair {
    secp256k1_musig::Keypair::from_secret_bytes(keys.secret_bytes()).expect("keypair size matches")
}

fn tx_size(tx: &Transaction, is_discount_ct: bool) -> usize {
    match is_discount_ct {
        true => tx.discount_vsize(),
        false => tx.vsize(),
    }
}

#[cfg(test)]
#[allow(deprecated)]
pub(crate) mod tests {
    use super::*;
    use crate::swaps::ZeroConfGuard;

    #[macros::test_all]
    fn test_tx_size() {
        // From https://github.com/ElementsProject/ELIPs/blob/main/elip-0200.mediawiki#test-vectors
        let tx: Transaction = elements::encode::deserialize(&hex::decode("0200000001017b85545c658d507ff56f315c77f910dd19cc9ceb7d5e1e4d3a3f8be4a91fe7440000000000fdffffff020bb6478c61c8f5f024ded219c967314685257f0ded894eaf626a00843a6ab80412091ee78237e38fb36c8be564ecd76e65f743065522f38f838367680ed7287b459103aabd97d4c8f3eac9555edfd2a709370b802335da478b6578501f72a4d100482716001455f4f701eec6059f956a40335e317a96a5e87ab5016d521c38ec1ea15734ae22b7c46064412829c0d0579f0a713d1c04ede979026f01000000000000000e00000000000000000347304402205d62bc013832eb6a631fe0285c49b7e27846e03189a245bec8f86346382282a702206c6e839b4b1d79d74662e432b724671402a6cfa2287911677c7061a3a32abe34012042c6504afda18a302bbf935f1dc646f71872a9a2fb5ed9e0cffb64588fd0d0a865a9141243397ee5e188bdcd17c9529c1382c7f8bc0fe987632102a3cd0d865794542994737e776dc3827a046c02ea2693f1d1f64315b3557bbb8b670395f72bb17521034a2e0343a515cf7d4a583d05bec3ee9fc16758cae791c10064fa92d65672d1fe68ac004301000177ce2a14a4f9e556fc846219827e1bc584caf9ef35e761dbf1f961a89b8285bde8fbe242c6984dd28719a792cd2e63535287db9a3b1fc4e4c5ae28cc5e8973d0fd4e10603300000000000000014cf45a01f0036bec883cdd4d5d8de1d7b3f2ec125733ce2e123ef3ff0085c50fd1b8cd3101c24fd8fff0bab803cda813aad9645ca6714ce768da75da09b58851585551c425e729d6faf4186a6659ea107f4ef35cc458dae565f1337af46cde218563eb3a756dc5d532717cc775fc0d04fbf4492070eb3cd9943a12fd07939d69a71090871e1ddf8fe716e2bc3f3364783cdb1d6a704325ca6c4334171563ae7bfcc9766ab848a65f47973753b2758b4404f17e54527080cfb980d1227f70cc0e77212d06aea909c7f2ac38f4a75c387464f8b70e33061f017a6fbbccf0673d08aebae2a1ce6cf9dd8c98791b1f4d653788b2ed6dd65cf9795eac568744e386d68c89d973ca079298f8d292b6bee71fad94a0f83aaf070ccfeb6c6de20baf8c6f1083dcdd539fae6ed74832100ea7c07296c0af2201523c3abf8b784ca8a235556d5bae668f17d9a353fd49dbae623ca44830a8fc4963419e49a9dc99bf87ea0414be3b43a6eab8ce54695d66887b261c08252a501d0c78d30be1ae3fc10f557f4d228ef38da496b22c5fa79d92e2c190b9d31f286dc0e3c8489fcb8e0603f8b93a6eb1ec726a7e0015e70407da186d85b290b054747276a8928443e1108cb67738d156787d20553c39fa0449f95addbf42170fdab8107d1f93fcd841964b6e6c4c140d0c4ed1463835e603f5012a4aafd5b038ceb9b4a5b7e2688cfd8c4f2bfafaf0bb5bb1aa7a7f13bd47ff3da57c4c88b741fd9ff97abc23d4047f690d59c4c67494f47125fe0f626ad409a92d72907ad0b1762b5271f474fa552d9139fcb1103db24f7a29726a5e41a6dbc43590c14a62eb1b2aa0f160134c42c6c87c696e7c42546bb72f9f531729555d01c529570553aeec70709c3a4f9aacf810d5018f776af48b93eff8e120242105c06a32e64bfc825fde488c99d5845adba2cf349717f64e488852cca73cc5813b7872f7e89d24b4bfafdf75faa368375d5bfdd8b8a7ad641703cbff131616c77e79d8f78c5fe63810781db44fb1fa5cc9387cf0de6807d1a3d5e3d8f9ec7418bbb1d4e10b1fcdb300abd8625b4e24842f1f4c4e567fe9f8c6e9d314757d4568889bccc740fb36f0270804cc11c0044093ab9586ed034cd1eb70bacdedd573750794f0286dfb91c91308e507147ea8e8534c655b931f4e68543e93c57cf2f2159e021739943e40c0dbc8a68193218d40d71e0956b00b4a01fa9c06e67ea55e0213fab48a8dfcf3a047e8c438e7c94fc195026cec82ad532e2aa5970a9fe6c03d9088d0ab45e0b9c7bf9597bd2db93ef7d7f139c291f59e03cda1a5f9a793eb7ec6d50fa9482b712500b5e5a780319769836f7053e3c5a3276a7d65467578a7fbf9079fb5c6bb1b0558acbf3cd896644d42a7b0fd87b12b571b3d8122b1c254750bf9b097d0ec5ed31f9af7db9571f706f5909f0ef2fdcdb255a0795f5c28b70fd1d25b74eb2524ae8f47756875ff439a2b2769adc844312c4ac7bde16b561e62ee3069d25718bf6c2e11ffbb83c863a51c52ff4ead581dd6b1ff0913905163683b97ecbad003a1c71469050eed5ad79e9bb44179b90b8e6b0e6a61a0ed4e919cb96c2615b61cf93905adc3e6e2a127bd661f05e928a45bc1c0599c41450dea0182043b977fcfcf3620f765d3aab13cbe684028dc78a4bd02324427379735934ab4cb821623f49e3af05391c1b7acfe8be33c9201efeded50838ff216d6744d61e8d1d600260c8f7275a46764ac9392132f0b3661e5e92e9daa87b9329d9c89353f40a130bcf8611cce25335f9f1c1208ae1bdc47d96c3f83170a7d27367a043debdfd0e43776d330d1f7a806b32c4363d1dca14715dae4f4d1c99a92673954094e61387080353974097adfde15de4009caa28d42703fdb56fcdac47bd9c5e3bad2fbf90b4a3fab4d89a9933e445ba85f759cc149101f5045a6f3a6d741424318249d96277cea3dc0c4814763d727c72a1867618ac05e5ff103b985cc6f78829bae92794680a51c4b7f7f8b88e39ddd4471890914594f3f03ae668d501732ea77b3eb1fb38b5ad9efdac8775e0995c60a3949e84d2298ea3463aaa16d5ff633da654463e90004915ccc19663c87e006fcd05e904b85b71428d79913e3afdecb7ad51a66f7dcb738d028b62b307025d524320dbe064330da5cbd70467635cf492197c7be3513363b4000bf176827011b2894d33dc9d806b2526a6e91cc1cf0582c5330484b8d48be4855c1859a5b20cab6d08d95b42b57fc709dcb637ba9c6e70b72c473af88ebe8723fe94a0d5ee5d483f19c3b2aade19bafed774b786c0d24383fe0f71c085655f4bd78cb36da83b5429576576c0718b4549efe5b8f602c543c3a8e3d86f19b70d6be1fb39b7cbbac6fcf6d80d69c00ed44dbed1b8555593bd6dcf9ddd519f9325f6faa146d4b631cc6ee418ef9d07a0036fb26a792e7733ec0b58d9f0ebba9ea9493fa026bab62f70381e534c8c3b349be651e9fd5d472b3cbf8f7e912b7030a1992df35e17f4c5aa54f1632464a7c3b0dd133da8d436205bf45d8ded924e35b366803ee52a3d1c85d9f4f976785270dafb63d2cd5052328ed2e5381e9a6e9d8409675c2a9a43c74b07e8a3df8043b2b6d42832cabfcd495b8b30727346990fbc79e436d7ba4d7035603ab98532c5497ef493511e498b1b9c5ff413e919ab6f3cd6acc472f6a39ad0a8c9677ac9a5380a6bebbaaf13a114d097efbf140acad7edecc758bb070fa0b88bb0646d3bed911414a3f10b12bf8372d66f4525f9a8a66d7bf2b5d364119a687e5f416511c27659cf70969863ed7f80e80a4f2e55bf25721e1ab415305b66bfc25b9630a265b553d3e806807f23ec1e2a5f657dbd73a4a36e95e6616faa6aefc5143ca29b0e4bc9eb1042d99c74115d96a2eec5e7fb8c3f598d4df8fa8953e96689651a705dd3f385cd27e0173baca570ce53001cdb002e4476e6af47b9a891f84f7c1c472cce3cd4a70a40c298819f6d75e6adac193798c740c9f5f57fee4df5d140cce8ee4152c17784899003dc000cd2e7c7f23e74da085b254e0843d97d147e44ab3ba12e308925fc6ab0460c7ceb107b0900cef5ff939bc3fe5640f0bb11597c561be275fc8b5b85f5e38a3c12ea26b5b7b32e407685db70d16a3ce51043d4009a647fd3656a54adcbd4d1baa6d89881973fe32faf071123de1712e85db628bdd987566b362845d0c5f818547ec2d1f7c668cae44f0bec74c6663134dd0273c3363f31901903e4e976a447af96f6f521059fb6b892a0599cf7aae457df3aed72f1f55e145332c91430a2f8184bb917d317f8d9c4b6769b9a3a0ac5baea88b39b8f7662ecc16585e7166f61a948f48e6d30c2cfd82820cccdf5e722db2156bd848ea4d13c92544d1d9064414a305215a8271631ffebf08cdf0bcbbbd939f78eafec0d7238bdb90f211d6c44589187d1a501eef7d0b6118e028afcf76ffda95a43e2211206d9d50d34c3e33a6c991952ccd73e722802a14227692f037bba585e73cb9a6cd7556f9ec2158f197a51e3884afb8e59eaa8e7ac3568d88b27b2a5ab8cd72648193ff6068e4d481c58c117e2adda564d5a49f6b992ff6f938acb283e7baf704c71861d60b263f6c6684d7544878b7aca942af8b3a70ae0def309b68fac2aed2b11ba753d7b47f7369805e5b3b9b41d22196e2cc098ece59bdf5231b03fba8adae08fee227a582490b0db34c115620c72afb6fcb507397d1333ea19e7969b729bc2733e6546d2d9f3edb08f9c74201f9ed4e3fcb446cc3fd688b1345e97b32492c9173fa71df2772bd825506ddd6447e9f9e8ece0ffb860e1c755bcf2400deef094219795d4ee84acc34dedc9a3b3adf7fc81733bc511b8edcb54769400940b53471d8e82cb82d9967a97297bdd87f165968ea046291234da176efd20889aa4c07179df83cb500b40bdb96b0c27f2bfa57353268b776740432d29f1761fee77755c7b219def785a42b683e1f70240ec45cdf660e894d4fb541d0511547c9a2c503cf605d72ea7f2abaee4e8adc222a82f4b86c34ad8b25e2932df02f0090d2dbf8817c44659b1245d5579277ad406c538914f90dbaefdd110c5ca0d63a24706cd51096ec19f819c446c9fcb55b777ae633f0257dc4d1b293e6ef68ea7867d852058212a0a9ace9442422a638f73dfb14cc4354b6481ee6591037e7287e962037d963b38a7e4ec12b30e0f6e0ee4d8c30d288e99e22e43b4c795c51d66cc4225c5cab3685b1b3a6fd3a82dfc355634b347cc4f4e55413728fb67fb9f34d3f7e4ecce3254ea843ab361b0f652faa9e54470e3e414c1bb2593e36d88109c36dfab505a16c19152fe021de608c6b3d924c981231ea9cf1cf8c93e53f0df78033e81fdb578a45b7dc4f3f0f68feedc78ec7c347f91a0464bccd58aa2fc11016e88cbaddfb22112edad752792af12fa550be3e6f15d69a6a9d547ab5381b93c58c12753b8085d9e17ed1f2519cc5cb756e3777ea9f8e49a6141460f8f6ced8d12d13d950691479e1207ed35ab71554122beb215a0fb6b34b90784f4be6bd6fbf93daf9d3bc4640bc52a662e750ce361c12c1bfa2ca4e2c784cbf70c406587b2ebd69faa7a891aca63d600247ad7dde426c1ef4e3b22a072ff8eb69c1b1cb30c605112786546c48cf1c4821b5bc0d0bd44ba83b05656b6e19a3d1a76931d983dd39efcc64298e892858e847e99519c1fa25b1998839788c5852b94202d803639d69058604374f76769670a60269dbc0688cea2d9d8672212b93ca501fbf6f7dfefad058e4bd0e0da1cff41b2f408c980f29a49b03efa9e3edef091d7df7529b6b5e8f7d43d103681cd7c38d02a431b15d539e9a3cf44dc71621664e756ad6404ba185b5e20c82760c488fde4253fb52ab850484a082e7ca275f475012be9c8d16d6b4a2c9d863440d5e113d18bbf42f128462764a99ca90af4fde890aee138fe4cbb45658eacd9d38c8a1fb4499c043cc25af87e6a650f38149ab018cc49f50bbd085e2a0ba3eeecde5764f7997748a660593191977792d7176e4c2ff0113d67b9abe8fbc10f364c6fa68e52a455aa56ff15099c6efb6b5812972380d5b8e256b0feb1190835b7d076744c1b5b738c710a07a32676a15d96583e89e39eb4ff08cf02c6e2ad540c2b66299afe01bf2e50c81465a04d229a07c58ffd25a6cd9288110045526b376548d373273e6227d117d491020fd68e366ed697a0d30a5bdff25fa9a5800aa534a3669215dfa8f30960f142a8ae7ffcb654ca60aa7dc8a586670f9db37d05644ff5f934785c5433e605f3fbd0340e168511e209a0aedd8b18f3b948eb58051136d155f53b0e2e027361330e005f83f3a72dcc5d9161dd4b1e6abd16635dc0887dcc833a1fb59c10e0b8bea2536e7acd58d5e11179d13a24dc4292624c527266351b9a48893b956ffe545c8d2c1563805addef2a82134c9c686449d83471f22c1e14601895e854a5f854230e4fb4ed4f9a7ee22e83234be6c5bb19d200c16543468f186ae11cba84ae1aeda5136f7f5b380d02ddb9cbe2c5f5bb39138fa29b2ceb549d2e337eba10171fc237473351cf8e5989c193ef0100c75778ad0c05b64b614067c9a70680c818a566c4ba5e2991eedfe165199a55b0bef1333988f2add167e268db389c2d25bd85eedff9e6851e3df84c9e41128b5a76869c086fcf9275b1d51af02e4a92b66850785319dbf004a29594e32d12ca42da69fac69f886f963409ce1d4514d1ab9e915e071887e7f316b15014d083769afea374e0771f74f632db5ed7d7352546ed686e3ee161cd263dafc2acab74a67a5721f923f9b07c647c2a04f7d1c2f831d4319a60b16ed4c995e35ccbc291ff647a382976ba5a957547b0000").unwrap()).unwrap();

        assert_eq!(tx_size(&tx, false), 1333);
        assert_eq!(tx_size(&tx, true), 216);
    }

    use crate::util::secrets::Preimage;
    use bitcoin::key::rand::thread_rng;
    use elements::AddressParams;

    pub(crate) const FUNDING_SAT: u64 = 100_000;
    const FEE_SAT: u64 = 500;

    /// Build an LBtcSwapTx over a locally fabricated blinded funding utxo, so
    /// the confidential-transaction construction can be exercised without a
    /// chain backend. Returns the keypair that signs for the given tx kind.
    fn swap_tx_fixture(
        swap_type: SwapType,
        kind: SwapTxKind,
    ) -> (LBtcSwapTx, Keypair, Preimage, ZKKeyPair, elements::AssetId) {
        swap_tx_fixture_with_asset(swap_type, kind, LiquidChain::Liquid.bitcoin())
    }

    pub(crate) fn swap_tx_fixture_with_asset(
        swap_type: SwapType,
        kind: SwapTxKind,
        asset_id: elements::AssetId,
    ) -> (LBtcSwapTx, Keypair, Preimage, ZKKeyPair, elements::AssetId) {
        let secp = Secp256k1::new();
        let mut rng = OsRng;

        let preimage = Preimage::random();
        let recvr_keypair = Keypair::new(&secp, &mut thread_rng());
        let sender_keypair = Keypair::new(&secp, &mut thread_rng());
        let blinding_keypair = ZKKeyPair::new(&secp, &mut thread_rng());

        let swap_script = LBtcSwapScript {
            swap_type,
            side: None,
            funding_addrs: None,
            hashlock: preimage.hash160,
            receiver_pubkey: PublicKey {
                compressed: true,
                inner: recvr_keypair.public_key(),
            },
            locktime: elements::LockTime::from_height(200).unwrap(),
            sender_pubkey: PublicKey {
                compressed: true,
                inner: sender_keypair.public_key(),
            },
            blinding_key: blinding_keypair,
        };

        let funding_spk = swap_script
            .to_address(LiquidChain::Liquid)
            .unwrap()
            .script_pubkey();

        // Fabricate a blinded funding utxo paying the swap script, blinded to
        // the swap script's blinding key so create_claim can unblind it.
        let in_abf = AssetBlindingFactor::new(&mut rng);
        let in_vbf = ValueBlindingFactor::new(&mut rng);
        let surjection_domain = TxOutSecrets {
            asset: asset_id,
            asset_bf: AssetBlindingFactor::zero(),
            value: FUNDING_SAT,
            value_bf: ValueBlindingFactor::zero(),
        };
        let (blinded_asset, surjection_proof) = Asset::Explicit(asset_id)
            .blind(&mut rng, &secp, in_abf, &[surjection_domain])
            .unwrap();
        let rp_msg = elements::RangeProofMessage::new(asset_id, in_abf);
        let (blinded_value, nonce, rangeproof) =
            elements::confidential::Value::Explicit(FUNDING_SAT)
                .blind(
                    &secp,
                    in_vbf,
                    swap_script.blinding_key.public_key(),
                    SecretKey::new(&mut rng),
                    &funding_spk,
                    &rp_msg,
                )
                .unwrap();
        let funding_utxo = TxOut {
            script_pubkey: funding_spk,
            value: blinded_value,
            asset: blinded_asset,
            nonce,
            witness: TxOutWitness {
                surjection_proof,
                rangeproof,
            },
        };

        let (primary_address, primary_blinder) = confidential_address(&secp);

        let signing_keys = match kind {
            SwapTxKind::Claim => recvr_keypair,
            SwapTxKind::Refund => sender_keypair,
        };

        let swap_tx = LBtcSwapTx {
            kind,
            swap_script,
            output_address: primary_address,
            additional_outputs: Vec::new(),
            funding_outpoint: OutPoint::default(),
            funding_utxo,
            genesis_hash: BlockHash::from_byte_array([0; 32]),
            timeout_guard: TimeoutGuard::default(),
        };

        (swap_tx, signing_keys, preimage, primary_blinder, asset_id)
    }

    /// The key aggregate, tweaked to the output key, that the key path of
    /// `script` is signed for.
    pub(crate) fn key_path_aggregate(script: &LBtcSwapScript) -> musig::KeyAggCache {
        let mut aggregate = script.musig_keyagg_cache();
        let tweak = script.taproot_spendinfo().unwrap().tap_tweak();
        aggregate
            .pubkey_xonly_tweak_add(&Scalar::from_be_bytes(tweak.to_byte_array()).unwrap())
            .unwrap();
        aggregate
    }

    pub(crate) fn swap_tree(script: &LBtcSwapScript) -> crate::swaps::boltz::SwapTree {
        use crate::swaps::boltz::{Leaf, SwapTree};

        SwapTree {
            claim_leaf: Leaf {
                output: script.claim_script().as_bytes().to_lower_hex_string(),
                version: 0xc4,
            },
            refund_leaf: Leaf {
                output: script.refund_script().as_bytes().to_lower_hex_string(),
                version: 0xc4,
            },
        }
    }

    fn claim_fixture() -> (LBtcSwapTx, Keypair, Preimage, ZKKeyPair, elements::AssetId) {
        swap_tx_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim)
    }

    pub(crate) fn confidential_address(
        secp: &Secp256k1<elements::secp256k1_zkp::All>,
    ) -> (Address, ZKKeyPair) {
        let spend_keypair = Keypair::new(secp, &mut thread_rng());
        let blinder_keypair = ZKKeyPair::new(secp, &mut thread_rng());
        let address = Address::p2wpkh(
            &PublicKey {
                compressed: true,
                inner: spend_keypair.public_key(),
            },
            Some(blinder_keypair.public_key()),
            &AddressParams::LIQUID,
        );
        (address, blinder_keypair)
    }

    #[macros::test_all]
    fn test_claim_single_output() {
        let (swap_tx, keys, preimage, primary_blinder, asset_id) = claim_fixture();
        let secp = Secp256k1::new();

        let tx = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap();

        assert_eq!(tx.output.len(), 2);
        assert_eq!(tx.output[1].value.explicit().unwrap(), FEE_SAT);
        assert!(tx.output[1].is_fee());

        // The whole confidential transaction must balance and verify.
        tx.verify_tx_amt_proofs(&secp, std::slice::from_ref(&swap_tx.funding_utxo))
            .unwrap();

        let secrets = tx.output[0]
            .unblind(&secp, primary_blinder.secret_key())
            .unwrap();
        assert_eq!(secrets.value, FUNDING_SAT - FEE_SAT);
        assert_eq!(secrets.asset, asset_id);
    }

    #[macros::test_all]
    fn test_claim_with_additional_outputs() {
        let (swap_tx, keys, preimage, primary_blinder, asset_id) = claim_fixture();
        let secp = Secp256k1::new();

        let (extra_address_1, extra_blinder_1) = confidential_address(&secp);
        let (extra_address_2, extra_blinder_2) = confidential_address(&secp);

        let swap_tx = swap_tx.with_additional_outputs(vec![
            (extra_address_1.clone(), 800),
            (extra_address_2.clone(), 1_200),
        ]);

        let tx = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap();

        // primary, two additional, fee
        assert_eq!(tx.output.len(), 4);
        assert!(tx.output[3].is_fee());
        assert_eq!(tx.output[3].value.explicit().unwrap(), FEE_SAT);

        // The whole confidential transaction must balance and verify.
        tx.verify_tx_amt_proofs(&secp, std::slice::from_ref(&swap_tx.funding_utxo))
            .unwrap();

        // Primary output keeps index 0 and receives the remainder.
        assert_eq!(
            tx.output[0].script_pubkey,
            swap_tx.output_address.script_pubkey()
        );
        let primary = tx.output[0]
            .unblind(&secp, primary_blinder.secret_key())
            .unwrap();
        assert_eq!(primary.value, FUNDING_SAT - FEE_SAT - 800 - 1_200);
        assert_eq!(primary.asset, asset_id);

        // Each additional output pays its fixed amount to its own address.
        assert_eq!(tx.output[1].script_pubkey, extra_address_1.script_pubkey());
        let extra_1 = tx.output[1]
            .unblind(&secp, extra_blinder_1.secret_key())
            .unwrap();
        assert_eq!(extra_1.value, 800);
        assert_eq!(extra_1.asset, asset_id);

        assert_eq!(tx.output[2].script_pubkey, extra_address_2.script_pubkey());
        let extra_2 = tx.output[2]
            .unblind(&secp, extra_blinder_2.secret_key())
            .unwrap();
        assert_eq!(extra_2.value, 1_200);
        assert_eq!(extra_2.asset, asset_id);
    }

    #[macros::test_all]
    fn test_refund_with_additional_outputs() {
        let (swap_tx, keys, _, primary_blinder, asset_id) =
            swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let secp = Secp256k1::new();

        let (extra_address, extra_blinder) = confidential_address(&secp);
        let swap_tx = swap_tx.with_additional_outputs(vec![(extra_address.clone(), 700)]);

        let tx = swap_tx.create_refund(&keys, FEE_SAT, false).unwrap();

        // fee first, then primary and additional (refund output order)
        assert_eq!(tx.output.len(), 3);
        assert!(tx.output[0].is_fee());
        assert_eq!(tx.output[0].value.explicit().unwrap(), FEE_SAT);

        tx.verify_tx_amt_proofs(&secp, std::slice::from_ref(&swap_tx.funding_utxo))
            .unwrap();

        assert_eq!(
            tx.output[1].script_pubkey,
            swap_tx.output_address.script_pubkey()
        );
        let primary = tx.output[1]
            .unblind(&secp, primary_blinder.secret_key())
            .unwrap();
        assert_eq!(primary.value, FUNDING_SAT - FEE_SAT - 700);
        assert_eq!(primary.asset, asset_id);

        assert_eq!(tx.output[2].script_pubkey, extra_address.script_pubkey());
        let extra = tx.output[2]
            .unblind(&secp, extra_blinder.secret_key())
            .unwrap();
        assert_eq!(extra.value, 700);
    }

    #[macros::test_all]
    fn test_claim_additional_outputs_exceed_input() {
        let (swap_tx, keys, preimage, _, _) = claim_fixture();
        let secp = Secp256k1::new();

        let (extra_address, _) = confidential_address(&secp);
        let swap_tx = swap_tx.with_additional_outputs(vec![(extra_address, FUNDING_SAT)]);

        let err = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("less than fees"));
    }

    #[macros::test_all]
    fn test_additional_output_validation() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();
        let secp = Secp256k1::new();

        // Zero amounts are rejected.
        let (extra_address, _) = confidential_address(&secp);
        let err = swap_tx
            .clone()
            .with_additional_outputs(vec![(extra_address, 0)])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("greater than zero"));

        // Unblinded addresses are rejected.
        let spend_keypair = Keypair::new(&secp, &mut thread_rng());
        let unblinded = Address::p2wpkh(
            &PublicKey {
                compressed: true,
                inner: spend_keypair.public_key(),
            },
            None,
            &AddressParams::LIQUID,
        );
        let err = swap_tx
            .with_additional_outputs(vec![(unblinded, 800)])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("blinding key"));
    }

    #[macros::test_all]
    fn test_zero_primary_rejected_without_additional_outputs() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();

        // input == fee leaves a zero primary, which cannot be blinded.
        let err = swap_tx
            .create_claim(&keys, &preimage, FUNDING_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("Primary output value is zero"));
    }

    #[macros::test_all]
    fn test_zero_primary_rejected_with_additional_outputs() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();
        let secp = Secp256k1::new();

        let (extra_address, _) = confidential_address(&secp);
        let err = swap_tx
            .with_additional_outputs(vec![(extra_address, FUNDING_SAT - FEE_SAT)])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("Primary output value is zero"));
    }

    #[macros::test_all]
    fn test_additional_output_one_satoshi_blinds_and_verifies() {
        let (swap_tx, keys, preimage, primary_blinder, asset_id) = claim_fixture();
        let secp = Secp256k1::new();

        let (extra_address, extra_blinder) = confidential_address(&secp);
        let swap_tx = swap_tx.with_additional_outputs(vec![(extra_address.clone(), 1)]);

        let tx = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap();

        tx.verify_tx_amt_proofs(&secp, std::slice::from_ref(&swap_tx.funding_utxo))
            .unwrap();

        assert_eq!(tx.output[1].script_pubkey, extra_address.script_pubkey());
        let extra = tx.output[1]
            .unblind(&secp, extra_blinder.secret_key())
            .unwrap();
        assert_eq!(extra.value, 1);
        assert_eq!(extra.asset, asset_id);

        let primary = tx.output[0]
            .unblind(&secp, primary_blinder.secret_key())
            .unwrap();
        assert_eq!(primary.value, FUNDING_SAT - FEE_SAT - 1);
    }

    #[macros::test_all]
    fn test_additional_outputs_overflow() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();
        let secp = Secp256k1::new();

        let (extra_1, _) = confidential_address(&secp);
        let (extra_2, _) = confidential_address(&secp);
        let err = swap_tx
            .with_additional_outputs(vec![(extra_1, u64::MAX), (extra_2, 1)])
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().contains("overflow"));
    }

    #[test]
    fn output_address_rejects_wrong_network() {
        let secp = Secp256k1::new();
        let keypair = ZKKeyPair::new(&secp, &mut OsRng);
        let address = Address::p2wpkh(
            &PublicKey::new(keypair.public_key()),
            None,
            &elements::AddressParams::LIQUID,
        );

        assert!(parse_output_address(&address.to_string(), LiquidChain::LiquidRegtest).is_err());
    }

    #[test]
    fn swap_script_debug_redacts_blinding_key() {
        let secp = Secp256k1::new();
        let receiver_keys = ZKKeyPair::new(&secp, &mut OsRng);
        let sender_keys = ZKKeyPair::new(&secp, &mut OsRng);
        let blinding_key = ZKKeyPair::new(&secp, &mut OsRng);
        let script = LBtcSwapScript {
            swap_type: SwapType::ReverseSubmarine,
            side: None,
            funding_addrs: None,
            hashlock: hash160::Hash::hash(&[0; 32]),
            receiver_pubkey: PublicKey::new(receiver_keys.public_key()),
            locktime: LockTime::from_height(200).unwrap(),
            sender_pubkey: PublicKey::new(sender_keys.public_key()),
            blinding_key,
        };

        assert!(!format!("{script:?}").contains(&blinding_key.display_secret().to_string()));
    }

    /// An output paying `script_pubkey` with `value` of `asset_id`, blinded
    /// to `blinding_pubkey`.
    pub(crate) fn blinded_output(
        script_pubkey: &Script,
        asset_id: elements::AssetId,
        value: u64,
        blinding_pubkey: elements::secp256k1_zkp::PublicKey,
    ) -> TxOut {
        let secp = Secp256k1::new();
        let mut rng = OsRng;
        let asset_bf = AssetBlindingFactor::new(&mut rng);
        let surjection_domain = TxOutSecrets {
            asset: asset_id,
            asset_bf: AssetBlindingFactor::zero(),
            value,
            value_bf: ValueBlindingFactor::zero(),
        };
        let (asset, surjection_proof) = Asset::Explicit(asset_id)
            .blind(&mut rng, &secp, asset_bf, &[surjection_domain])
            .unwrap();
        let (value, nonce, rangeproof) = elements::confidential::Value::Explicit(value)
            .blind(
                &secp,
                ValueBlindingFactor::new(&mut rng),
                blinding_pubkey,
                SecretKey::new(&mut rng),
                script_pubkey,
                &elements::RangeProofMessage::new(asset_id, asset_bf),
            )
            .unwrap();
        TxOut {
            script_pubkey: script_pubkey.clone(),
            value,
            asset,
            nonce,
            witness: TxOutWitness {
                surjection_proof,
                rangeproof,
            },
        }
    }

    fn outpoint(vout: u32) -> OutPoint {
        OutPoint::new(elements::Txid::from_byte_array([vout as u8 + 1; 32]), vout)
    }

    /// What sits at a swap address when others pay it too: the lockup, a
    /// later and smaller L-BTC output blinded to the swap's key, and outputs
    /// that are no lockup of the swap at all.
    fn crowded_swap_address() -> (LBtcSwapScript, Vec<(OutPoint, TxOut)>) {
        let (swap_tx, ..) = claim_fixture();
        let script = swap_tx.swap_script;
        let script_pubkey = script
            .to_address(LiquidChain::Liquid)
            .unwrap()
            .script_pubkey();
        let lbtc = LiquidChain::Liquid.bitcoin();
        let other_asset = elements::AssetId::from_byte_array([7; 32]);
        let swap_key = script.blinding_key.public_key();
        let other_key = ZKKeyPair::new(&Secp256k1::new(), &mut OsRng).public_key();

        let lockup = blinded_output(&script_pubkey, lbtc, FUNDING_SAT, swap_key);
        let later_dust = blinded_output(&script_pubkey, lbtc, 2_000, swap_key);
        let other_asset_output =
            blinded_output(&script_pubkey, other_asset, FUNDING_SAT * 50, swap_key);
        let other_key_output = blinded_output(&script_pubkey, lbtc, FUNDING_SAT * 50, other_key);
        let explicit_output = TxOut {
            script_pubkey: script_pubkey.clone(),
            value: elements::confidential::Value::Explicit(FUNDING_SAT * 50),
            asset: Asset::Explicit(lbtc),
            nonce: elements::confidential::Nonce::Null,
            witness: TxOutWitness::default(),
        };
        (
            script,
            vec![
                (outpoint(0), lockup),
                (outpoint(1), explicit_output),
                (outpoint(2), other_asset_output),
                (outpoint(3), other_key_output),
                (outpoint(4), later_dust),
            ],
        )
    }

    #[macros::test_all]
    fn lockup_is_the_largest_lbtc_output_the_swap_key_unblinds() {
        let (script, utxos) = crowded_swap_address();
        let key = script.blinding_key.secret_key();

        let chosen = largest_lbtc_output(utxos.clone(), LiquidChain::Liquid, key).unwrap();
        assert_eq!(chosen.0, outpoint(0));

        let mut dust_first = utxos.clone();
        dust_first.reverse();
        let chosen = largest_lbtc_output(dust_first, LiquidChain::Liquid, key).unwrap();
        assert_eq!(chosen.0, outpoint(0));

        let without_lockup: Vec<_> = utxos[1..].to_vec();
        let chosen = largest_lbtc_output(without_lockup, LiquidChain::Liquid, key).unwrap();
        assert_eq!(chosen.0, outpoint(4));

        let foreign_only: Vec<_> = utxos[1..4].to_vec();
        assert!(largest_lbtc_output(foreign_only, LiquidChain::Liquid, key).is_none());
        assert!(largest_lbtc_output(Vec::new(), LiquidChain::Liquid, key).is_none());

        let testnet = largest_lbtc_output(utxos, LiquidChain::LiquidTestnet, key);
        assert!(testnet.is_none());
    }

    /// A client that reports the latest output as `get_address_utxo` did
    /// before, next to the full list.
    struct CrowdedLiquidClient {
        utxos: Vec<(OutPoint, TxOut)>,
    }

    #[macros::async_trait]
    impl LiquidClient for CrowdedLiquidClient {
        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(OutPoint, TxOut)>, Error> {
            Ok(self.utxos.last().cloned())
        }

        async fn get_address_utxos(
            &self,
            _address: &elements::Address,
        ) -> Result<Vec<(OutPoint, TxOut)>, Error> {
            Ok(self.utxos.clone())
        }

        async fn get_genesis_hash(&self) -> Result<BlockHash, Error> {
            Ok(BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<Transaction, Error> {
            Err(Error::Protocol("transaction not found".to_string()))
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<String, Error> {
            Err(Error::Protocol("not broadcasting".to_string()))
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    #[macros::async_test_all]
    async fn a_later_output_at_the_swap_address_does_not_replace_the_lockup() {
        let (script, utxos) = crowded_swap_address();
        let client = CrowdedLiquidClient { utxos };

        let latest = client
            .get_address_utxo(&script.to_address(LiquidChain::Liquid).unwrap())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(latest.0, outpoint(4));

        let lockup = script.fetch_utxo(&client).await.unwrap().unwrap();
        assert_eq!(lockup.0, outpoint(0));
        let secrets = unblind_utxo(
            LiquidChain::Liquid,
            lockup.1,
            script.blinding_key.secret_key(),
        )
        .unwrap();
        assert_eq!(secrets.value, FUNDING_SAT);
    }

    struct StubLiquidClient {
        utxo_error: Option<String>,
        tx: Option<Transaction>,
    }

    #[macros::async_trait]
    impl LiquidClient for StubLiquidClient {
        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(OutPoint, TxOut)>, Error> {
            match &self.utxo_error {
                Some(message) => Err(Error::Protocol(message.clone())),
                None => Ok(None),
            }
        }

        async fn get_genesis_hash(&self) -> Result<BlockHash, Error> {
            Ok(BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<Transaction, Error> {
            self.tx
                .clone()
                .ok_or(Error::Protocol("transaction not found".to_string()))
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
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
        let (swap_tx, ..) = claim_fixture();
        let client = StubLiquidClient {
            utxo_error: None,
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
        let (swap_tx, ..) = claim_fixture();
        let client = StubLiquidClient {
            utxo_error: Some("electrum unavailable".to_string()),
            tx: None,
        };

        let err = swap_tx
            .swap_script
            .fetch_swap_utxo(None, &client, &unreachable_boltz(), "id", SwapTxKind::Claim)
            .await
            .unwrap_err();

        assert_eq!(err.message(), "electrum unavailable");
    }

    fn lockup_tx_paying(output: TxOut) -> Transaction {
        Transaction {
            version: 2,
            lock_time: elements::LockTime::ZERO,
            input: vec![],
            output: vec![output],
        }
    }

    #[macros::async_test_all]
    async fn refund_accepts_boltz_lockup_confirmed_by_chain_client() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz_tx = lockup_tx_paying(swap_tx.funding_utxo.clone());
        let client = StubLiquidClient {
            utxo_error: None,
            tx: Some(boltz_tx.clone()),
        };

        let (outpoint, txout) = swap_tx
            .swap_script
            .confirm_lockup_tx(&boltz_tx, &client)
            .await
            .unwrap();

        assert_eq!(outpoint, OutPoint::new(boltz_tx.txid(), 0));
        assert_eq!(txout, swap_tx.funding_utxo);
    }

    #[macros::async_test_all]
    async fn refund_rejects_boltz_lockup_unknown_to_chain_client() {
        let (swap_tx, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz_tx = lockup_tx_paying(swap_tx.funding_utxo.clone());
        let client = StubLiquidClient {
            utxo_error: None,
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
        let boltz_tx = lockup_tx_paying(swap_tx.funding_utxo.clone());
        let mut other_tx = boltz_tx.clone();
        other_tx.lock_time = elements::LockTime::from_height(1).unwrap();
        let client = StubLiquidClient {
            utxo_error: None,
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
        let mut output = swap_tx.funding_utxo.clone();
        output.script_pubkey = elements::Script::new();
        let boltz_tx = lockup_tx_paying(output);
        let client = StubLiquidClient {
            utxo_error: None,
            tx: Some(boltz_tx.clone()),
        };

        let err = swap_tx
            .swap_script
            .confirm_lockup_tx(&boltz_tx, &client)
            .await
            .unwrap_err();

        assert_eq!(err.message(), "No Liquid UTXO detected for this script");
    }

    fn other_asset() -> elements::AssetId {
        elements::AssetId::from_byte_array([0x11; 32])
    }

    #[macros::test_all]
    fn claim_rejects_non_lbtc_asset() {
        let (swap_tx, keys, preimage, ..) = swap_tx_fixture_with_asset(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            other_asset(),
        );

        let err = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));

        let err = swap_tx.size(&keys, true, true).unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::async_test_all]
    async fn sign_claim_rejects_an_unexpected_lockup_amount() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();

        for wrong in [0, FUNDING_SAT - 1, FUNDING_SAT + 1] {
            let err = swap_tx
                .sign_claim(&keys, &preimage, wrong, Fee::Absolute(FEE_SAT), None, true)
                .await
                .unwrap_err();
            assert!(err.message().starts_with("Lockup amount mismatch"));
        }
    }

    #[macros::async_test_all]
    async fn sign_claim_accepts_the_expected_lockup_amount() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();

        swap_tx
            .sign_claim(
                &keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                None,
                true,
            )
            .await
            .unwrap();
    }

    #[macros::async_test_all]
    async fn sign_claim_rejects_non_lbtc_asset() {
        let (swap_tx, keys, preimage, ..) = swap_tx_fixture_with_asset(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            other_asset(),
        );

        let err = swap_tx
            .sign_claim(&keys, &preimage, 0, Fee::Absolute(FEE_SAT), None, true)
            .await
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::async_test_all]
    async fn refund_rejects_non_lbtc_asset() {
        let (swap_tx, keys, ..) =
            swap_tx_fixture_with_asset(SwapType::Submarine, SwapTxKind::Refund, other_asset());

        let err = swap_tx.create_refund(&keys, FEE_SAT, false).unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));

        let err = swap_tx
            .sign_refund(&keys, Fee::Absolute(FEE_SAT), None, true)
            .await
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::test_all]
    fn claim_rejects_lbtc_of_another_network() {
        let (swap_tx, keys, preimage, ..) = swap_tx_fixture_with_asset(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            LiquidChain::LiquidTestnet.bitcoin(),
        );

        let err = swap_tx
            .create_claim(&keys, &preimage, FEE_SAT, false)
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    struct FundedLiquidClient {
        utxo: (OutPoint, TxOut),
    }

    #[macros::async_trait]
    impl LiquidClient for FundedLiquidClient {
        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(OutPoint, TxOut)>, Error> {
            Ok(Some(self.utxo.clone()))
        }

        async fn is_unspent(
            &self,
            _address: &elements::Address,
            outpoint: OutPoint,
        ) -> Result<bool, Error> {
            assert_eq!(outpoint, self.utxo.0);
            Ok(true)
        }

        async fn get_genesis_hash(&self) -> Result<BlockHash, Error> {
            Ok(BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            Ok(100)
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    fn wrapper_fixture(
        swap_type: SwapType,
        kind: SwapTxKind,
        asset_id: elements::AssetId,
    ) -> (
        crate::swaps::SwapScript,
        crate::swaps::ChainClient,
        Keypair,
        Preimage,
        String,
    ) {
        let (swap_tx, keys, preimage, ..) = swap_tx_fixture_with_asset(swap_type, kind, asset_id);
        let chain_client = crate::swaps::ChainClient::new().with_liquid(FundedLiquidClient {
            utxo: (swap_tx.funding_outpoint, swap_tx.funding_utxo.clone()),
        });
        let script = crate::swaps::SwapScript::from_liquid(swap_tx.swap_script.clone());
        (
            script,
            chain_client,
            keys,
            preimage,
            swap_tx.output_address.to_string(),
        )
    }

    fn script_path_options() -> Option<crate::swaps::TransactionOptions> {
        Some(
            crate::swaps::TransactionOptions::default()
                .with_cooperative(false)
                .with_zero_conf(ZeroConfGuard {
                    bitcoin: true,
                    liquid: true,
                }),
        )
    }

    #[macros::async_test_all]
    async fn wrapper_claim_rejects_non_lbtc_asset() {
        let (script, chain_client, keys, preimage, output_address) =
            wrapper_fixture(SwapType::ReverseSubmarine, SwapTxKind::Claim, other_asset());

        let err = script
            .with_expected_lockup_amount(Amount::from_sat(FUNDING_SAT))
            .construct_claim(
                &preimage,
                crate::swaps::SwapTransactionParams {
                    keys,
                    output_address,
                    fee: Fee::Absolute(FEE_SAT),
                    swap_id: "id".to_string(),
                    chain_client: &chain_client,
                    boltz_client: &unreachable_boltz(),
                    options: script_path_options(),
                },
            )
            .await
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::async_test_all]
    async fn wrapper_refund_rejects_non_lbtc_asset() {
        let (script, chain_client, keys, _, output_address) =
            wrapper_fixture(SwapType::Submarine, SwapTxKind::Refund, other_asset());

        let err = script
            .construct_refund(crate::swaps::SwapTransactionParams {
                keys,
                output_address,
                fee: Fee::Absolute(FEE_SAT),
                swap_id: "id".to_string(),
                chain_client: &chain_client,
                boltz_client: &unreachable_boltz(),
                options: script_path_options(),
            })
            .await
            .unwrap_err();
        assert!(err.message().starts_with("Asset is not bitcoin"));
    }

    #[macros::async_test_all]
    async fn wrapper_claim_checks_lockup_amount_of_restored_script() {
        let (script, chain_client, keys, preimage, output_address) = wrapper_fixture(
            SwapType::ReverseSubmarine,
            SwapTxKind::Claim,
            LiquidChain::Liquid.bitcoin(),
        );
        let boltz_client = unreachable_boltz();
        let params = crate::swaps::SwapTransactionParams {
            keys,
            output_address,
            fee: Fee::Absolute(FEE_SAT),
            swap_id: "id".to_string(),
            chain_client: &chain_client,
            boltz_client: &boltz_client,
            options: script_path_options(),
        };

        let err = script
            .clone()
            .with_expected_lockup_amount(Amount::from_sat(FUNDING_SAT + 1))
            .construct_claim(&preimage, params.clone())
            .await
            .unwrap_err();
        assert!(err
            .message()
            .starts_with("Lockup amount is below the expected amount"));

        let err = script
            .clone()
            .with_expected_lockup_amount(Amount::ZERO)
            .construct_claim(&preimage, params.clone())
            .await
            .unwrap_err();
        assert_eq!(err.message(), "Expected lockup amount has to be above zero");

        script
            .clone()
            .with_expected_lockup_amount(Amount::from_sat(FUNDING_SAT - 1))
            .construct_claim(&preimage, params.clone())
            .await
            .unwrap();

        script
            .with_expected_lockup_amount(Amount::from_sat(FUNDING_SAT))
            .construct_claim(&preimage, params)
            .await
            .unwrap();
    }

    #[macros::test_all]
    fn reverse_script_rejects_onchain_amount_below_claim_fee() {
        use crate::network::Chain;
        use crate::swaps::boltz::{Leaf, SwapTree};

        let (swap_tx, ..) = claim_fixture();
        let script = swap_tx.swap_script;
        let chain = Chain::Liquid(LiquidChain::Liquid);
        let mut response = CreateReverseResponse {
            id: "test".to_string(),
            invoice: None,
            swap_tree: SwapTree {
                claim_leaf: Leaf {
                    output: script.claim_script().as_bytes().to_lower_hex_string(),
                    version: 0xc4,
                },
                refund_leaf: Leaf {
                    output: script.refund_script().as_bytes().to_lower_hex_string(),
                    version: 0xc4,
                },
            },
            lockup_address: script.to_address(LiquidChain::Liquid).unwrap().to_string(),
            refund_public_key: script.sender_pubkey,
            timeout_block_height: 200,
            onchain_amount: 19,
            blinding_key: Some(script.blinding_key.display_secret().to_string()),
        };

        let err = crate::swaps::SwapScript::reverse_from_swap_resp(
            chain,
            &response,
            script.receiver_pubkey,
        )
        .unwrap_err();
        assert!(err
            .message()
            .starts_with("Onchain amount is below the claim fee"));

        response.onchain_amount = 20;
        crate::swaps::SwapScript::reverse_from_swap_resp(chain, &response, script.receiver_pubkey)
            .unwrap();
    }

    const TIMEOUT_HEIGHT: u32 = 200;

    fn cooperative(boltz_api: &BoltzApiClientV2) -> Option<Cooperative<'_>> {
        Some(Cooperative {
            boltz_api,
            swap_id: "id".to_string(),
            signature: None,
        })
    }

    fn fee_paid(tx: &Transaction) -> u64 {
        tx.output
            .iter()
            .find(|output| output.is_fee())
            .and_then(|output| output.value.explicit())
            .unwrap()
    }

    fn assert_script_path_claim(tx: &Transaction, preimage: &Preimage) {
        let witness = &tx.input[0].witness.script_witness;
        assert_eq!(witness.len(), 4);
        assert_eq!(witness[1], preimage.bytes.unwrap().to_vec());
        assert_eq!(tx.input[0].sequence, Sequence::ZERO);
    }

    fn assert_script_path_refund(tx: &Transaction) {
        assert_eq!(tx.input[0].witness.script_witness.len(), 3);
        assert_eq!(tx.input[0].sequence, Sequence::ZERO);
        assert_eq!(
            tx.lock_time,
            elements::LockTime::from_height(TIMEOUT_HEIGHT).unwrap()
        );
    }

    #[macros::test_all]
    fn timeout_margin_defaults_to_three_and_rejects_zero() {
        let (swap_tx, ..) = claim_fixture();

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
        let (swap_tx, keys, preimage, ..) = claim_fixture();
        let boltz = unreachable_boltz();

        let err = swap_tx
            .with_tip_height(TIMEOUT_HEIGHT - 4)
            .sign_claim(
                &keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                cooperative(&boltz),
                false,
            )
            .await
            .unwrap_err();

        assert!(matches!(err.preimage_sent_cause(), Error::HTTP(_)));
    }

    #[macros::async_test_all]
    async fn cooperative_claim_inside_the_margin_takes_the_script_path() {
        let boltz = unreachable_boltz();

        for swap_type in [SwapType::ReverseSubmarine, SwapType::Chain] {
            let (swap_tx, keys, preimage, ..) = swap_tx_fixture(swap_type, SwapTxKind::Claim);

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
                        false,
                    )
                    .await
                    .unwrap();

                assert_script_path_claim(&tx, &preimage);
                assert_eq!(
                    fee_paid(&tx),
                    swap_tx.size(&keys, false, false).unwrap() as u64
                );
            }
        }
    }

    #[macros::async_test_all]
    async fn cooperative_claim_honours_a_wider_margin() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();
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
                false,
            )
            .await
            .unwrap();

        assert_script_path_claim(&tx, &preimage);
    }

    #[macros::async_test_all]
    async fn claim_at_or_after_the_timeout_needs_the_opt_in() {
        let (swap_tx, keys, preimage, ..) = claim_fixture();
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
                        false,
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
                        false,
                    )
                    .await
                    .unwrap();
                assert_script_path_claim(&tx, &preimage);
            }
        }
    }

    #[macros::async_test_all]
    async fn cooperative_refund_before_the_margin_asks_boltz() {
        let (swap_tx, keys, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let boltz = unreachable_boltz();

        let err = swap_tx
            .with_tip_height(TIMEOUT_HEIGHT - 4)
            .sign_refund(&keys, Fee::Absolute(FEE_SAT), cooperative(&boltz), false)
            .await
            .unwrap_err();

        assert!(matches!(err, Error::HTTP(_)));
    }

    #[macros::async_test_all]
    async fn cooperative_refund_near_or_after_the_timeout_takes_the_script_path() {
        let boltz = unreachable_boltz();

        for swap_type in [SwapType::Submarine, SwapType::Chain] {
            let (swap_tx, keys, ..) = swap_tx_fixture(swap_type, SwapTxKind::Refund);

            for tip in [TIMEOUT_HEIGHT - 3, TIMEOUT_HEIGHT, TIMEOUT_HEIGHT + 50] {
                let tx = swap_tx
                    .clone()
                    .with_tip_height(tip)
                    .sign_refund(&keys, Fee::Relative(1.0), cooperative(&boltz), false)
                    .await
                    .unwrap();

                assert_script_path_refund(&tx);
                assert_eq!(
                    fee_paid(&tx),
                    swap_tx.size(&keys, false, false).unwrap() as u64
                );
            }
        }
    }

    #[macros::async_test_all]
    async fn cooperative_signing_without_a_tip_is_refused() {
        let boltz = unreachable_boltz();

        let (claim, claim_keys, preimage, ..) = claim_fixture();
        assert_eq!(claim.timeout_guard.tip_height(), None);
        let err = claim
            .sign_claim(
                &claim_keys,
                &preimage,
                FUNDING_SAT,
                Fee::Absolute(FEE_SAT),
                cooperative(&boltz),
                false,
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
                false,
            )
            .await
            .unwrap();
        assert_script_path_claim(&tx, &preimage);

        let (refund, refund_keys, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let err = refund
            .sign_refund(
                &refund_keys,
                Fee::Absolute(FEE_SAT),
                cooperative(&boltz),
                false,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
        let tx = refund
            .sign_refund(&refund_keys, Fee::Absolute(FEE_SAT), None, false)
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
            let (swap_tx, keys, ..) = swap_tx_fixture(swap_type, kind);
            let cooperative_size = swap_tx.size(&keys, true, false).unwrap();
            let script_path_size = swap_tx.size(&keys, false, false).unwrap();
            assert!(cooperative_size < script_path_size);

            for tip in [TIMEOUT_HEIGHT - 1, TIMEOUT_HEIGHT + 50] {
                let swap_tx = swap_tx.clone().with_tip_height(tip);
                assert_eq!(swap_tx.size(&keys, true, false).unwrap(), cooperative_size);
                assert_eq!(swap_tx.size(&keys, false, false).unwrap(), script_path_size);
            }
        }
    }

    struct TipLiquidClient {
        utxo: (OutPoint, TxOut),
        tip_height: Option<u32>,
    }

    #[macros::async_trait]
    impl LiquidClient for TipLiquidClient {
        async fn get_address_utxo(
            &self,
            _address: &elements::Address,
        ) -> Result<Option<(OutPoint, TxOut)>, Error> {
            Ok(Some(self.utxo.clone()))
        }

        async fn get_genesis_hash(&self) -> Result<BlockHash, Error> {
            Ok(BlockHash::from_byte_array([0; 32]))
        }

        async fn get_tip_height(&self) -> Result<u32, Error> {
            self.tip_height
                .ok_or(Error::Protocol("tip unavailable".to_string()))
        }

        async fn get_tx(&self, _txid: elements::Txid) -> Result<Transaction, Error> {
            unreachable!()
        }

        async fn broadcast_tx(&self, _signed_tx: &Transaction) -> Result<String, Error> {
            unreachable!()
        }

        fn network(&self) -> LiquidChain {
            LiquidChain::Liquid
        }
    }

    async fn construct_all(tip_height: Option<u32>) -> [Result<LBtcSwapTx, Error>; 4] {
        let (claim, ..) = claim_fixture();
        let (refund, ..) = swap_tx_fixture(SwapType::Submarine, SwapTxKind::Refund);
        let address = claim.output_address.to_string();
        let boltz = unreachable_boltz();
        let claim_client = TipLiquidClient {
            utxo: (claim.funding_outpoint, claim.funding_utxo.clone()),
            tip_height,
        };
        let refund_client = TipLiquidClient {
            utxo: (refund.funding_outpoint, refund.funding_utxo.clone()),
            tip_height,
        };

        [
            LBtcSwapTx::new_claim(
                claim.swap_script.clone(),
                address.clone(),
                &claim_client,
                &boltz,
                "id".to_string(),
            )
            .await,
            LBtcSwapTx::new_claim_with_utxo(
                claim.swap_script,
                address.clone(),
                &claim_client,
                claim_client.utxo.clone(),
            )
            .await,
            LBtcSwapTx::new_refund(
                refund.swap_script.clone(),
                &address,
                &refund_client,
                &boltz,
                "id".to_string(),
            )
            .await,
            LBtcSwapTx::new_refund_with_utxo(
                refund.swap_script,
                &address,
                &refund_client,
                refund_client.utxo.clone(),
            )
            .await,
        ]
    }

    #[macros::async_test_all]
    async fn constructors_take_the_tip_from_the_chain_client() {
        for tx in construct_all(Some(150)).await {
            assert_eq!(tx.unwrap().timeout_guard.tip_height(), Some(150));
        }
    }

    #[macros::async_test_all]
    async fn constructors_propagate_a_tip_error() {
        for tx in construct_all(None).await {
            assert_eq!(tx.unwrap_err().message(), "tip unavailable");
        }
    }
}
