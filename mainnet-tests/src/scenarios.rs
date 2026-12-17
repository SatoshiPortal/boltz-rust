//! Chain swap flows, each driven through the `ChainSwap` handle from the
//! creation at Boltz to the transaction that ends it.

use std::fs;
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, ensure, Context, Result};
use boltz_client::boltz::{
    BoltzApiClientV2, ChainFees, ChainPair, CreateChainRequest, CreateChainResponse,
    GetChainPairsResponse, Side, SwapRestoreResponse, SwapRestoreType,
};
use boltz_client::error::Error;
use boltz_client::fees::Fee;
use boltz_client::network::{BitcoinChain, Chain, LiquidChain, Network};
use boltz_client::swaps::{
    BtcLikeTransaction, ChainClaimParams, ChainClient, ChainSwap, RefundParams, SwapScript,
    TransactionOptions, VerifiedLockup, ZeroConfGuard,
};
use boltz_client::util::secrets::{Preimage, SwapMasterKey};
use boltz_client::{Keypair, PublicKey};
use serde::{Deserialize, Serialize};

use crate::btc::BtcWallet;
use crate::lbtc::LbtcWallet;
use crate::vault::Vault;

const BITCOIN: Chain = Chain::Bitcoin(BitcoinChain::Bitcoin);
const LIQUID: Chain = Chain::Liquid(LiquidChain::Liquid);

const LIQUID_FEE_RATE: f64 = 0.1;
const POLL: Duration = Duration::from_secs(10);
const LOCKUP_WAIT: Duration = Duration::from_secs(6 * 60 * 60);
const SETTLE_WAIT: Duration = Duration::from_secs(60 * 60);
const INDEX_WAIT: Duration = Duration::from_secs(10 * 60);
const QUOTE_OVERPAYMENT_SAT: u64 = 3_000;

const FAILED: [&str; 3] = ["swap.expired", "transaction.failed", "transaction.refunded"];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    /// Cooperative claim of Boltz's lockup.
    Claim,
    /// Cooperative claim of Boltz's lockup while it is unconfirmed, under
    /// the zero-conf option of its chain.
    ClaimZeroconf,
    /// Script-path claim, without Boltz and without the refund keys.
    ClaimScript,
    /// Cooperative refund of a lockup Boltz rejected.
    Refund,
    /// Script-path refund of a rejected lockup once its timeout has passed.
    RefundScript,
    /// Claim of a swap rebuilt from Boltz's restore endpoint.
    RestoreClaim,
    /// Refund of a swap rebuilt from Boltz's restore endpoint.
    RestoreRefund,
    /// A lockup above the agreed amount, renegotiated through a quote.
    Quote,
    /// A swap created without amounts, agreed through a quote.
    Amountless,
    /// The whole wallet into one swap: the lockup amount is what a drain
    /// leaves after its own fee, worked out before the swap is created.
    SendMax,
}

impl Scenario {
    fn parse(name: &str) -> Result<Self> {
        serde_json::from_value(serde_json::Value::String(name.to_string()))
            .map_err(|_| anyhow!("Unknown scenario {name}"))
    }

    fn name(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(name)) => name,
            _ => String::new(),
        }
    }

    fn refunds(self) -> bool {
        matches!(
            self,
            Self::Refund | Self::RefundScript | Self::RestoreRefund
        )
    }

    fn negotiates(self) -> bool {
        matches!(self, Self::Quote | Self::Amountless)
    }

    /// What the wallet pays to the lockup address for an agreed lockup of
    /// `amount_sat`.
    fn funded_sat(self, amount_sat: u64) -> u64 {
        match self {
            Self::Refund | Self::RefundScript | Self::RestoreRefund => amount_sat / 2,
            Self::Quote => amount_sat + QUOTE_OVERPAYMENT_SAT,
            _ => amount_sat,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Direction {
    BtcLbtc,
    LbtcBtc,
}

impl Direction {
    fn parse(name: &str) -> Result<Self> {
        serde_json::from_value(serde_json::Value::String(name.to_string()))
            .map_err(|_| anyhow!("Unknown direction {name}: btc-lbtc or lbtc-btc"))
    }

    fn from(self) -> Chain {
        match self {
            Self::BtcLbtc => BITCOIN,
            Self::LbtcBtc => LIQUID,
        }
    }

    fn to(self) -> Chain {
        match self {
            Self::BtcLbtc => LIQUID,
            Self::LbtcBtc => BITCOIN,
        }
    }

    fn pair(self, pairs: &GetChainPairsResponse) -> Result<ChainPair> {
        let pair = match self {
            Self::BtcLbtc => pairs.btc.get("L-BTC"),
            Self::LbtcBtc => pairs.lbtc.get("BTC"),
        };
        pair.cloned()
            .context("Boltz does not offer this chain pair")
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Spec {
    scenario: Scenario,
    direction: Direction,
    amount_sat: Option<u64>,
}

impl Spec {
    /// `scenario:direction[:amount]`, the amount being the agreed lockup of
    /// the user.
    pub fn parse(text: &str) -> Result<Self> {
        let mut parts = text.split(':');
        let scenario = Scenario::parse(parts.next().unwrap_or_default())?;
        let direction = Direction::parse(parts.next().context("A spec needs a direction")?)?;
        let amount_sat = parts.next().map(str::parse).transpose()?;
        Ok(Self {
            scenario,
            direction,
            amount_sat,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Outcome {
    kind: String,
    txid: String,
    path: String,
    at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Record {
    id: String,
    scenario: Scenario,
    direction: Direction,
    /// What the pair's fees give for Boltz's lockup, worked out before the
    /// swap was created.
    #[serde(default)]
    predicted_server_lock_sat: u64,
    /// Fee of the wallet's lockup transaction, shared by every lockup it
    /// pays.
    #[serde(default)]
    lockup_tx_fee_sat: Option<u64>,
    /// Fee and size of the claim or refund.
    #[serde(default)]
    end_fee_sat: Option<u64>,
    #[serde(default)]
    end_vsize: Option<u64>,
    claim_key_index: u64,
    refund_key_index: u64,
    response: CreateChainResponse,
    fees: ChainFees,
    funded_sat: u64,
    fund_txid: Option<String>,
    claim_destination: String,
    refund_destination: String,
    accepted_quote_sat: Option<u64>,
    server_lockup_sat: Option<u64>,
    outcome: Option<Outcome>,
    final_status: Option<String>,
    error: Option<String>,
    /// When each step and each Boltz status was first seen, in Unix seconds.
    #[serde(default)]
    timeline: Vec<(String, u64)>,
}

impl Record {
    fn mark(&mut self, event: &str) {
        if !self.timeline.iter().any(|(seen, _)| seen == event) {
            self.timeline.push((event.to_string(), now()));
        }
    }

    fn seconds_between(&self, from: &str, to: &str) -> Option<u64> {
        let at = |event: &str| {
            self.timeline
                .iter()
                .find(|(seen, _)| seen == event)
                .map(|(_, at)| *at)
        };
        Some(at(to)?.saturating_sub(at(from)?))
    }
}

pub struct Env {
    pub vault: Vault,
    pub boltz: BoltzApiClientV2,
    pub chain_client: ChainClient,
    pub master: SwapMasterKey,
    pub btc_fee_rate: f64,
}

impl Env {
    fn keys(&self, index: u64) -> Result<(Keypair, PublicKey)> {
        let keys = self.master.derive_swapkey(index).map_err(lib)?;
        Ok((keys, PublicKey::new(keys.public_key())))
    }

    fn save(&self, record: &Record) -> Result<()> {
        let path = self.vault.swap_path(&record.id);
        let staging = path.with_extension("json.tmp");
        fs::write(&staging, serde_json::to_vec_pretty(record)?)?;
        fs::rename(staging, path)?;
        Ok(())
    }

    pub fn records(&self) -> Result<Vec<Record>> {
        self.vault
            .swap_files()?
            .into_iter()
            .map(|path| Ok(serde_json::from_slice(&fs::read(path)?)?))
            .collect()
    }

    fn fee(&self, chain: Chain) -> Fee {
        match chain {
            Chain::Bitcoin(_) => Fee::Relative(self.btc_fee_rate),
            Chain::Liquid(_) => Fee::Relative(LIQUID_FEE_RATE),
        }
    }

    async fn tip(&self, chain: Chain) -> Result<u32> {
        let tip = match chain {
            Chain::Bitcoin(_) => {
                self.chain_client
                    .bitcoin_client()
                    .context("No bitcoin client")?
                    .get_tip_height()
                    .await
            }
            Chain::Liquid(_) => {
                self.chain_client
                    .liquid_client()
                    .context("No Liquid client")?
                    .get_tip_height()
                    .await
            }
        };
        tip.map_err(|error| anyhow!(error.message()))
    }

    async fn status(&self, swap_id: &str) -> Result<String> {
        Ok(self
            .boltz
            .get_swap(swap_id)
            .await
            .map_err(|error| anyhow!(error.message()))?
            .status)
    }

    /// Polls Boltz until the swap reports one of `wanted`. Fails on one of
    /// `fatal` and when `limit` runs out.
    async fn wait_status(
        &self,
        record: &mut Record,
        wanted: &[&str],
        fatal: &[&str],
        limit: Duration,
    ) -> Result<String> {
        let started = Instant::now();
        let mut last = String::new();
        loop {
            match self.status(&record.id).await {
                Ok(status) => {
                    if status != last {
                        say(record, &format!("Boltz status: {status}"));
                        record.mark(&status);
                        last = status.clone();
                    }
                    if wanted.contains(&status.as_str()) {
                        return Ok(status);
                    }
                    if fatal.contains(&status.as_str()) {
                        bail!("Boltz reports {status} while waiting for {wanted:?}");
                    }
                }
                Err(error) => say(record, &format!("Status request failed: {error}")),
            }
            if started.elapsed() > limit {
                bail!("Gave up waiting for {wanted:?}; last status {last}");
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn restore_entry(&self, swap_id: &str) -> Result<SwapRestoreResponse> {
        let entries = self
            .boltz
            .post_swap_restore(
                &self.master.get_master_xpub().to_string(),
                Some("m".to_string()),
                None,
            )
            .await
            .map_err(|error| anyhow!(error.message()))?;
        entries
            .into_iter()
            .find(|entry| entry.id == swap_id)
            .context("Boltz's restore endpoint does not return this swap")
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

fn clock() -> String {
    let seconds = now() % 86_400;
    format!(
        "{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

fn say(record: &Record, message: &str) {
    println!(
        "[{}] {} {}:{} | {message}",
        clock(),
        record.id,
        record.scenario.name(),
        match record.direction {
            Direction::BtcLbtc => "btc-lbtc",
            Direction::LbtcBtc => "lbtc-btc",
        }
    );
}

fn lib(error: Error) -> anyhow::Error {
    anyhow!("{}", error.message())
}

fn not_yet_indexed(error: &Error) -> bool {
    matches!(error, Error::LockupNotConfirmed | Error::LockupNotVisible)
}

/// Retries while the wallet's own chain source has not caught up with what
/// Boltz announced.
macro_rules! when_indexed {
    ($call:expr) => {{
        let started = Instant::now();
        loop {
            match $call.await {
                Err(error) if not_yet_indexed(&error) && started.elapsed() < INDEX_WAIT => {
                    tokio::time::sleep(POLL).await;
                }
                result => break result.map_err(lib),
            }
        }
    }};
}

fn witness_len(tx: &BtcLikeTransaction) -> usize {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.input[0].witness.len(),
        BtcLikeTransaction::Liquid(tx) => tx.input[0].witness.script_witness.len(),
    }
}

/// Fee of a transaction spending `input_sat`.
fn fee_of(tx: &BtcLikeTransaction, input_sat: u64) -> u64 {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => {
            input_sat.saturating_sub(tx.output.iter().map(|output| output.value.to_sat()).sum())
        }
        BtcLikeTransaction::Liquid(tx) => tx
            .output
            .iter()
            .filter(|output| output.is_fee())
            .filter_map(|output| output.value.explicit())
            .sum(),
    }
}

fn vsize_of(tx: &BtcLikeTransaction) -> u64 {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.vsize() as u64,
        BtcLikeTransaction::Liquid(tx) => tx.discount_vsize() as u64,
    }
}

fn path_of(tx: &BtcLikeTransaction) -> &'static str {
    if witness_len(tx) == 1 {
        "key-path"
    } else {
        "script-path"
    }
}

fn chain_of_symbol(symbol: &str) -> Result<Chain> {
    match symbol {
        "BTC" => Ok(BITCOIN),
        "L-BTC" => Ok(LIQUID),
        other => bail!("Unexpected currency {other}"),
    }
}

/// Prints what `specs` would lock and what the pair charges, and checks the
/// wallet can pay for it.
fn plan(
    specs: &[Spec],
    pairs: &GetChainPairsResponse,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
    btc_fee_rate: f64,
) -> Result<Vec<(Spec, ChainPair, u64)>> {
    ensure!(
        specs.len() == 1 || specs.iter().all(|spec| spec.scenario != Scenario::SendMax),
        "send-max spends the whole wallet and has to run alone"
    );
    let mut planned = Vec::new();
    let (mut btc_total, mut lbtc_total) = (0, 0);
    for spec in specs {
        let pair = spec.direction.pair(pairs)?;
        let amount_sat = if spec.scenario == Scenario::SendMax {
            let (amount_sat, fee_sat) = match spec.direction {
                Direction::BtcLbtc => btc.drain_amount(btc_fee_rate)?,
                Direction::LbtcBtc => lbtc.drain_amount()?,
            };
            println!(
                "send-max: draining the wallet pays {amount_sat} sat after its own fee of {fee_sat} sat"
            );
            amount_sat
        } else {
            spec.amount_sat.unwrap_or(pair.limits.minimal)
        };
        ensure!(
            (pair.limits.minimal..=pair.limits.maximal).contains(&amount_sat),
            "{amount_sat} sat is outside the pair limits {}..={}",
            pair.limits.minimal,
            pair.limits.maximal
        );
        let funded_sat = spec.scenario.funded_sat(amount_sat);
        let server_lock = pair.fees.server_lock_amount(amount_sat).map_err(lib)?;
        println!(
            "{:<15} {:<9} agreed lockup {amount_sat} sat, wallet pays {funded_sat} sat, Boltz would lock {server_lock} sat ({}% + {} sat)",
            spec.scenario.name(),
            format!("{}->{}", spec.direction.from(), spec.direction.to()),
            pair.fees.percentage,
            pair.fees.miner_fees.server,
        );
        match spec.direction {
            Direction::BtcLbtc => btc_total += funded_sat,
            Direction::LbtcBtc => lbtc_total += funded_sat,
        }
        planned.push((*spec, pair, amount_sat));
    }
    println!(
        "Bitcoin needed: {btc_total} sat of {} spendable. Liquid needed: {lbtc_total} sat of {}.",
        btc.spendable_sat(),
        lbtc.balance_sat()?
    );
    if specs.iter().all(|spec| spec.scenario != Scenario::SendMax) {
        ensure!(
            btc_total == 0 || btc_total + 2_000 <= btc.spendable_sat(),
            "Not enough bitcoin in the test wallet"
        );
        ensure!(
            lbtc_total == 0 || lbtc_total + 500 <= lbtc.balance_sat()?,
            "Not enough L-BTC in the test wallet"
        );
    }
    Ok(planned)
}

/// Creates one swap through the handle, which validates Boltz's response,
/// and stores its record before anything is paid.
async fn create(
    env: &Env,
    spec: Spec,
    pair: &ChainPair,
    amount_sat: u64,
    key_floor: u64,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
) -> Result<(Record, ChainSwap)> {
    let claim_key_index = env.vault.take_key_index(key_floor)?;
    let refund_key_index = env.vault.take_key_index(key_floor)?;
    let (claim_keys, claim_public_key) = env.keys(claim_key_index)?;
    let (_, refund_public_key) = env.keys(refund_key_index)?;
    let preimage = Preimage::from_swap_key(&claim_keys);
    let (from, to) = (spec.direction.from(), spec.direction.to());
    let request = CreateChainRequest {
        from: from.to_string(),
        to: to.to_string(),
        preimage_hash: preimage.sha256,
        claim_public_key: Some(claim_public_key),
        refund_public_key: Some(refund_public_key),
        user_lock_amount: (spec.scenario != Scenario::Amountless).then_some(amount_sat),
        server_lock_amount: None,
        pair_hash: Some(pair.hash.clone()),
        referral_id: None,
        webhook: None,
    };
    let swap = ChainSwap::create(&env.boltz, &env.chain_client, request, &pair.fees)
        .await
        .map_err(lib)?;
    let response = swap
        .response()
        .context("A created swap carries its response")?
        .clone();
    let (btc_address, lbtc_address) = (btc.new_address(), lbtc.new_address()?);
    let (claim_destination, refund_destination) = match spec.direction {
        Direction::BtcLbtc => (lbtc_address, btc_address),
        Direction::LbtcBtc => (btc_address, lbtc_address),
    };
    let record = Record {
        id: response.id.clone(),
        scenario: spec.scenario,
        direction: spec.direction,
        predicted_server_lock_sat: pair
            .fees
            .server_lock_amount(spec.scenario.funded_sat(amount_sat))
            .map_err(lib)?,
        lockup_tx_fee_sat: None,
        end_fee_sat: None,
        end_vsize: None,
        claim_key_index,
        refund_key_index,
        response,
        fees: pair.fees.clone(),
        funded_sat: spec.scenario.funded_sat(amount_sat),
        fund_txid: None,
        claim_destination,
        refund_destination,
        accepted_quote_sat: None,
        server_lockup_sat: None,
        outcome: None,
        final_status: None,
        error: None,
        timeline: Vec::new(),
    };
    let mut record = record;
    record.mark("created");
    env.save(&record)?;
    say(
        &record,
        &format!(
            "Boltz agreed to lock {} sat for {} sat; the pair's fees gave {} beforehand",
            record.response.claim_details.amount,
            record.response.lockup_details.amount,
            record.predicted_server_lock_sat
        ),
    );
    say(
        &record,
        &format!(
            "Created. Lockup timeout {} at height {}, Boltz's at {} height {}",
            from,
            record.response.lockup_details.timeout_block_height,
            to,
            record.response.claim_details.timeout_block_height
        ),
    );
    Ok((record, swap))
}

/// Plans `specs`, and with `execute` creates the swaps, pays every lockup
/// from the wallet in one transaction per chain and drives them to the end.
pub async fn run(
    env: &Env,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
    specs: &[Spec],
    execute: bool,
) -> Result<()> {
    let pairs = env.boltz.get_chain_pairs().await.map_err(lib)?;
    let planned = plan(specs, &pairs, btc, lbtc, env.btc_fee_rate)?;
    if !execute {
        println!("Plan only: nothing was created or paid. Add --execute to run it.");
        return Ok(());
    }

    let highest_seen = env
        .boltz
        .post_swap_restore_index(
            &env.master.get_master_xpub().to_string(),
            Some("m".to_string()),
            None,
        )
        .await
        .map_err(lib)?
        .index;
    let key_floor = u64::try_from(highest_seen + 1).unwrap_or(0);

    let mut flows = Vec::new();
    for (spec, pair, amount_sat) in &planned {
        flows.push(create(env, *spec, pair, *amount_sat, key_floor, btc, lbtc).await?);
    }

    for chain in [BITCOIN, LIQUID] {
        let outputs: Vec<(String, u64)> = flows
            .iter()
            .filter(|(record, _)| record.direction.from() == chain)
            .map(|(record, _)| {
                (
                    record.response.lockup_details.lockup_address.clone(),
                    record.funded_sat,
                )
            })
            .collect();
        if outputs.is_empty() {
            continue;
        }
        let drains = flows
            .iter()
            .any(|(record, _)| record.scenario == Scenario::SendMax);
        let (txid, fee_sat) = match (chain, drains) {
            (Chain::Bitcoin(_), false) => {
                let sent = btc.send(&outputs, env.btc_fee_rate)?;
                (sent.txid, sent.fee_sat)
            }
            (Chain::Bitcoin(_), true) => {
                let sent = btc.drain(&outputs[0].0, env.btc_fee_rate, outputs[0].1)?;
                (sent.txid, sent.fee_sat)
            }
            (Chain::Liquid(_), false) => {
                let sent = lbtc.send(&outputs)?;
                (sent.txid, sent.fee_sat)
            }
            (Chain::Liquid(_), true) => {
                let sent = lbtc.drain(&outputs[0].0, outputs[0].1)?;
                (sent.txid, sent.fee_sat)
            }
        };
        println!(
            "[{}] Paid {} lockup(s) on {chain} in {txid}, fee {fee_sat} sat",
            clock(),
            outputs.len()
        );
        for (record, _) in flows
            .iter_mut()
            .filter(|(record, _)| record.direction.from() == chain)
        {
            record.fund_txid = Some(txid.clone());
            record.lockup_tx_fee_sat = Some(fee_sat);
            record.mark("funded");
            env.save(record)?;
        }
    }

    drive_all(
        env,
        flows
            .into_iter()
            .map(|(record, swap)| (record, Some(swap)))
            .collect(),
    )
    .await
}

/// Picks up every paid swap that has not reached its outcome.
pub async fn resume(env: &Env, only: &[String]) -> Result<()> {
    let open: Vec<(Record, Option<ChainSwap>)> = env
        .records()?
        .into_iter()
        .filter(|record| record.fund_txid.is_some() && record.outcome.is_none())
        .filter(|record| only.is_empty() || only.contains(&record.id))
        .map(|record| (record, None))
        .collect();
    if open.is_empty() {
        println!("No open swaps.");
        return Ok(());
    }
    drive_all(env, open).await
}

async fn drive_all(env: &Env, flows: Vec<(Record, Option<ChainSwap>)>) -> Result<()> {
    let drives = flows.into_iter().map(|(mut record, swap)| async move {
        record.error = None;
        if let Err(error) = drive(env, &mut record, swap).await {
            say(&record, &format!("FAILED: {error:#}"));
            record.error = Some(format!("{error:#}"));
        }
        if let Err(error) = env.save(&record) {
            say(&record, &format!("Could not store the record: {error:#}"));
        }
        record
    });
    let records = futures_util::future::join_all(drives).await;
    let failed = records
        .iter()
        .filter(|record| record.error.is_some())
        .count();
    println!(
        "[{}] {} swap(s) driven, {failed} failed.",
        clock(),
        records.len()
    );
    ensure!(failed == 0, "{failed} swap(s) failed");
    Ok(())
}

/// The handle of a swap of this process's own storage, rebuilt from the
/// scripts of the stored response.
fn stored_swap(env: &Env, record: &Record) -> Result<ChainSwap> {
    let (_, claim_public_key) = env.keys(record.claim_key_index)?;
    let (_, refund_public_key) = env.keys(record.refund_key_index)?;
    let lockup_script = SwapScript::chain_from_swap_resp(
        record.direction.from(),
        Side::Lockup,
        record.response.lockup_details.clone(),
        refund_public_key,
    )
    .map_err(lib)?;
    let claim_script = SwapScript::chain_from_swap_resp(
        record.direction.to(),
        Side::Claim,
        record.response.claim_details.clone(),
        claim_public_key,
    )
    .map_err(lib)?;
    ChainSwap::from_script(lockup_script, claim_script, record.id.clone()).map_err(lib)
}

/// The handle rebuilt from nothing but the seed and Boltz's restore
/// endpoint, as after the loss of all local state.
async fn restored_swap(env: &Env, record: &Record) -> Result<ChainSwap> {
    let entry = env.restore_entry(&record.id).await?;
    ensure!(
        matches!(entry.swap_type, SwapRestoreType::Chain),
        "Restore entry is not a chain swap"
    );
    let claim_index = entry
        .claim_details
        .as_ref()
        .map(|details| details.key_index);
    let refund_index = entry
        .refund_details
        .as_ref()
        .map(|details| details.key_index);
    say(
        record,
        &format!(
            "Restore entry: status {}, claim key index {claim_index:?}, refund key index {refund_index:?}",
            entry.status
        ),
    );
    let claim_public_key = claim_index
        .map(|index| env.keys(u64::from(index)))
        .transpose()?
        .map(|(_, public_key)| public_key);
    let refund_public_key = refund_index
        .map(|index| env.keys(u64::from(index)))
        .transpose()?
        .map(|(_, public_key)| public_key);
    if let Some(index) = claim_index {
        ensure!(
            u64::from(index) == record.claim_key_index,
            "Restore returned claim key index {index}, the swap was made with {}",
            record.claim_key_index
        );
    }
    if let Some(index) = refund_index {
        ensure!(
            u64::from(index) == record.refund_key_index,
            "Restore returned refund key index {index}, the swap was made with {}",
            record.refund_key_index
        );
    }
    ChainSwap::from_restore(
        &entry,
        claim_public_key,
        refund_public_key,
        chain_of_symbol(&entry.from)?,
        chain_of_symbol(&entry.to)?,
    )
    .map_err(lib)
}

async fn drive(env: &Env, record: &mut Record, created: Option<ChainSwap>) -> Result<()> {
    let swap = match created {
        Some(swap) => swap,
        None => stored_swap(env, record)?,
    };
    if record.scenario.refunds() {
        drive_refund(env, record, swap).await
    } else {
        drive_claim(env, record, swap).await
    }
}

async fn drive_claim(env: &Env, record: &mut Record, swap: ChainSwap) -> Result<()> {
    let scenario = record.scenario;
    let to = record.direction.to();
    let (claim_keys, _) = env.keys(record.claim_key_index)?;
    let (refund_keys, _) = env.keys(record.refund_key_index)?;
    let preimage = Preimage::from_swap_key(&claim_keys);

    let expected_sat = if scenario.negotiates() {
        match record.accepted_quote_sat {
            Some(quote) => quote,
            None => {
                env.wait_status(record, &["transaction.lockupFailed"], &FAILED, LOCKUP_WAIT)
                    .await?;
                let quote =
                    when_indexed!(swap.accept_quote(&env.boltz, &env.chain_client, &record.fees))?;
                let fair = record
                    .fees
                    .server_lock_amount(record.funded_sat)
                    .map_err(lib)?;
                say(
                    record,
                    &format!(
                        "Accepted quote {quote} sat for {} sat locked; the pair's fees give {fair}",
                        record.funded_sat
                    ),
                );
                ensure!(
                    quote.abs_diff(fair) <= 1,
                    "Quote {quote} is not what the fees give ({fair})"
                );
                record.accepted_quote_sat = Some(quote);
                env.save(record)?;
                quote
            }
        }
    } else {
        record.response.claim_details.amount
    };

    let mut fatal = FAILED.to_vec();
    if !scenario.negotiates() {
        fatal.push("transaction.lockupFailed");
    }
    let wanted: &[&str] = if scenario == Scenario::ClaimZeroconf {
        &["transaction.server.mempool", "transaction.server.confirmed"]
    } else {
        &["transaction.server.confirmed"]
    };
    env.wait_status(record, wanted, &fatal, LOCKUP_WAIT).await?;

    let options = match scenario {
        Scenario::ClaimScript => TransactionOptions::default().with_cooperative(false),
        Scenario::ClaimZeroconf => TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: matches!(to, Chain::Bitcoin(_)),
            liquid: matches!(to, Chain::Liquid(_)),
        }),
        _ => TransactionOptions::default(),
    };
    let (swap, lockup): (ChainSwap, VerifiedLockup) = if scenario == Scenario::RestoreClaim {
        drop(swap);
        let restored = restored_swap(env, record).await?;
        ensure!(
            restored.restored_claim_amount_sat() == Some(expected_sat),
            "Restore reports {:?} sat for Boltz's lockup, the swap agreed {expected_sat}",
            restored.restored_claim_amount_sat()
        );
        let lockup = when_indexed!(restored.server_lockup(&env.chain_client, &options))?;
        (restored, lockup)
    } else {
        let lockup =
            when_indexed!(swap.verify_server_lockup(&env.chain_client, expected_sat, &options))?;
        let above = swap
            .verify_server_lockup(&env.chain_client, lockup.amount_sat() + 1, &options)
            .await;
        ensure!(
            above.is_err(),
            "A lockup of {} sat passed for an expected {} sat",
            lockup.amount_sat(),
            lockup.amount_sat() + 1
        );
        (swap, lockup)
    };
    say(
        record,
        &format!(
            "Boltz's lockup verified on our own chain source: {} sat in {}:{}, confirmed {}, expected at least {expected_sat}",
            lockup.amount_sat(),
            lockup.txid(),
            lockup.vout(),
            lockup.confirmed()
        ),
    );
    ensure!(
        lockup.confirmed() || scenario == Scenario::ClaimZeroconf,
        "Lockup verified while unconfirmed"
    );
    record.mark("lockup_verified");
    say(
        record,
        &format!(
            "Amounts: fees predicted {} sat, Boltz agreed {expected_sat}, on chain {} (prediction off by {}, agreement off by {})",
            record.predicted_server_lock_sat,
            lockup.amount_sat(),
            i128::from(lockup.amount_sat()) - i128::from(record.predicted_server_lock_sat),
            i128::from(lockup.amount_sat()) - i128::from(expected_sat),
        ),
    );
    record.server_lockup_sat = Some(lockup.amount_sat());
    env.save(record)?;

    let refund_keys = (scenario != Scenario::ClaimScript).then_some(&refund_keys);
    let tx = swap
        .claim(
            &lockup,
            ChainClaimParams {
                claim_keys: &claim_keys,
                refund_keys,
                preimage: &preimage,
                destination: &record.claim_destination,
                fee: env.fee(to),
                options: &options,
            },
            &env.chain_client,
            &env.boltz,
        )
        .await
        .map_err(lib)?;
    let path = path_of(&tx);
    let wanted_path = if scenario == Scenario::ClaimScript {
        "script-path"
    } else {
        "key-path"
    };
    ensure!(
        path == wanted_path,
        "Claim was built on the {path}, this scenario takes the {wanted_path}"
    );
    let (fee_sat, vsize) = (fee_of(&tx, lockup.amount_sat()), vsize_of(&tx));
    record.end_fee_sat = Some(fee_sat);
    record.end_vsize = Some(vsize);
    let txid = env.chain_client.broadcast_tx(&tx).await.map_err(lib)?;
    say(
        record,
        &format!(
            "Claim broadcast on the {path}: {txid}, fee {fee_sat} sat for {vsize} vB (Boltz's estimate for the pair: {})",
            record.fees.miner_fees.user.claim
        ),
    );
    record.mark("end_broadcast");
    record.outcome = Some(Outcome {
        kind: "claim".to_string(),
        txid,
        path: path.to_string(),
        at: now(),
    });
    env.save(record)?;

    let settled = env
        .wait_status(record, &["transaction.claimed"], &FAILED, SETTLE_WAIT)
        .await?;
    record.final_status = Some(settled);
    Ok(())
}

async fn drive_refund(env: &Env, record: &mut Record, swap: ChainSwap) -> Result<()> {
    let scenario = record.scenario;
    let from = record.direction.from();
    let (refund_keys, _) = env.keys(record.refund_key_index)?;

    env.wait_status(record, &["transaction.lockupFailed"], &FAILED, LOCKUP_WAIT)
        .await?;

    if scenario == Scenario::RefundScript {
        let timeout = record.response.lockup_details.timeout_block_height;
        loop {
            match env.tip(from).await {
                Ok(tip) if tip >= timeout => break,
                Ok(tip) => say(
                    record,
                    &format!("Waiting for the timeout: {from} tip {tip}, timeout {timeout}"),
                ),
                Err(error) => say(record, &format!("Tip request failed: {error}")),
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
        }
    }

    let swap = if scenario == Scenario::RestoreRefund {
        drop(swap);
        let restored = restored_swap(env, record).await?;
        say(
            record,
            &format!(
                "Restore reports {:?} sat locked by the user",
                restored.restored_lockup_amount_sat()
            ),
        );
        restored
    } else {
        swap
    };

    let options = TransactionOptions::default();
    let started = Instant::now();
    let tx = loop {
        let refund = swap
            .refund(
                RefundParams {
                    keys: &refund_keys,
                    destination: &record.refund_destination,
                    fee: env.fee(from),
                    options: &options,
                },
                &env.chain_client,
                &env.boltz,
            )
            .await;
        match refund {
            Ok(tx) => break tx,
            Err(error) if started.elapsed() < INDEX_WAIT => {
                say(
                    record,
                    &format!("Refund not possible yet: {}", error.message()),
                );
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            Err(error) => return Err(lib(error)),
        }
    };
    let path = path_of(&tx);
    let wanted_path = if scenario == Scenario::RefundScript {
        "script-path"
    } else {
        "key-path"
    };
    ensure!(
        path == wanted_path,
        "Refund was built on the {path}, this scenario takes the {wanted_path}"
    );
    let (fee_sat, vsize) = (fee_of(&tx, record.funded_sat), vsize_of(&tx));
    record.end_fee_sat = Some(fee_sat);
    record.end_vsize = Some(vsize);
    let txid = env.chain_client.broadcast_tx(&tx).await.map_err(lib)?;
    say(
        record,
        &format!("Refund broadcast on the {path}: {txid}, fee {fee_sat} sat for {vsize} vB"),
    );
    record.mark("end_broadcast");
    record.outcome = Some(Outcome {
        kind: "refund".to_string(),
        txid,
        path: path.to_string(),
        at: now(),
    });
    record.final_status = env.status(&record.id).await.ok();
    Ok(())
}

/// What every stored swap came to, and what the wallet holds for it.
pub fn report(env: &Env, btc: &BtcWallet, lbtc: &LbtcWallet) -> Result<()> {
    for record in env.records()? {
        let pays_on = if record.scenario.refunds() {
            record.direction.from()
        } else {
            record.direction.to()
        };
        let received = match &record.outcome {
            Some(outcome) => match pays_on {
                Chain::Bitcoin(_) => btc.received_in(&outcome.txid)?,
                Chain::Liquid(_) => lbtc.received_in(&outcome.txid)?,
            },
            None => None,
        };
        let spent_sat = if record.scenario.refunds() {
            Some(record.funded_sat)
        } else {
            record.server_lockup_sat
        };
        let exact = match (spent_sat, record.end_fee_sat, received) {
            (Some(spent), Some(fee), Some(received)) if spent - fee == received => {
                format!("EXACT: {spent} - {fee} fee = {received}")
            }
            (Some(spent), Some(fee), Some(received)) => {
                format!("MISMATCH: {spent} - {fee} fee != {received}")
            }
            _ => "not settled".to_string(),
        };
        let took = |from: &str, to: &str| {
            record
                .seconds_between(from, to)
                .map_or("-".to_string(), |seconds| format!("{seconds}s"))
        };
        println!(
            "  time from the wallet's lockup: Boltz lockup seen {} / confirmed {} | claim or refund broadcast {} | Boltz settled {}",
            took("funded", "transaction.server.mempool"),
            took("funded", "transaction.server.confirmed"),
            took("funded", "end_broadcast"),
            took("funded", "transaction.claimed"),
        );
        println!(
            "  predicted lock {} | agreed {} | on chain {} | lockup tx fee {} | end fee {} sat / {} vB | {exact}",
            record.predicted_server_lock_sat,
            record
                .accepted_quote_sat
                .unwrap_or(record.response.claim_details.amount),
            record
                .server_lockup_sat
                .map_or("-".to_string(), |sat| sat.to_string()),
            record
                .lockup_tx_fee_sat
                .map_or("-".to_string(), |sat| sat.to_string()),
            record
                .end_fee_sat
                .map_or("-".to_string(), |sat| sat.to_string()),
            record
                .end_vsize
                .map_or("-".to_string(), |size| size.to_string()),
        );
        println!(
            "{} {:<15} {}->{} paid {} sat | Boltz locked {} | {} | wallet received {} | Boltz: {}{}",
            record.id,
            record.scenario.name(),
            record.direction.from(),
            record.direction.to(),
            record.funded_sat,
            record
                .server_lockup_sat
                .map_or("-".to_string(), |sat| format!("{sat} sat")),
            record.outcome.as_ref().map_or("open".to_string(), |outcome| {
                format!("{} {} {}", outcome.kind, outcome.path, outcome.txid)
            }),
            received.map_or("not seen yet".to_string(), |sat| format!("{sat} sat")),
            record.final_status.as_deref().unwrap_or("-"),
            record
                .error
                .as_ref()
                .map_or(String::new(), |error| format!(" | ERROR {error}")),
        );
    }
    Ok(())
}

pub fn mainnet_master_key(mnemonic: &bip39::Mnemonic) -> Result<SwapMasterKey> {
    SwapMasterKey::new(&mnemonic.to_string(), None, Network::Mainnet).map_err(lib)
}

pub fn parse_fee_rate(text: &str) -> Result<f64> {
    let rate = f64::from_str(text)?;
    ensure!(
        (1.0..=50.0).contains(&rate),
        "Bitcoin fee rate has to be between 1 and 50 sat/vB"
    );
    Ok(rate)
}
