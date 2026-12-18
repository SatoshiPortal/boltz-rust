//! Chain swap flows, each driven through the `ChainSwap` handle from the
//! creation at Boltz to the transaction that ends it.

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use boltz_client::boltz::{
    ChainFees, ChainPair, CreateChainRequest, CreateChainResponse, GetChainPairsResponse, Side,
    SwapRestoreType,
};
use boltz_client::error::Error;
use boltz_client::network::{Chain, Network};
use boltz_client::swaps::{
    ChainClaimParams, ChainSwap, RefundParams, SwapScript, TransactionOptions, VerifiedLockup,
    ZeroConfGuard,
};
use boltz_client::util::secrets::{Preimage, SwapMasterKey};
use serde::{Deserialize, Serialize};

use crate::btc::BtcWallet;
use crate::lbtc::LbtcWallet;
use crate::shared::{
    await_refundable, await_timeout, build_refund, chain_of_symbol, clock, finish, fund, lib,
    load_all, mentions, ready_to_drive, received_in, refused, say, store, store_new, wait_for,
    when_indexed, End, Env, Fundable, Reached, SignedTx, Tracked, BITCOIN, KEY_PATH, LIQUID,
    LOCKUP_WAIT, REFUNDABLE, SCRIPT_PATH, SETTLE_WAIT,
};
use crate::websocket::{self, Observer};

const POLL: Duration = Duration::from_secs(10);
const TIMEOUT_POLL: Duration = Duration::from_secs(5 * 60);
const OVERPAYMENT_SAT: u64 = 3_000;
const UNDERPAYMENT_SAT: u64 = 3_000;
const UNDERPAID_ABOVE_MINIMUM_SAT: u64 = 5_000;
const BITCOIN_LOCKUP_FEE_RESERVE_SAT: u64 = 2_000;
const LIQUID_LOCKUP_FEE_RESERVE_SAT: u64 = 500;

const FAILED: [&str; 3] = ["swap.expired", "transaction.failed", "transaction.refunded"];
/// Boltz has funded its side.
const SERVER_LOCKED: [&str; 2] = ["transaction.server.mempool", "transaction.server.confirmed"];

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
    /// Cooperative refund of a lockup above the agreed amount, instead of
    /// accepting the quote for it.
    RefundOverpaid,
    /// Script-path refund of a rejected lockup once its timeout has passed.
    RefundScript,
    /// Claim of a swap rebuilt from Boltz's restore endpoint.
    RestoreClaim,
    /// Refund of a swap rebuilt from Boltz's restore endpoint.
    RestoreRefund,
    /// A lockup above the agreed amount, renegotiated through a quote.
    Quote,
    /// A lockup below the agreed amount and within the pair limits,
    /// renegotiated the same way.
    QuoteUnderpaid,
    /// The quote of an overpaid swap accepted, and its lockup claimed, by a
    /// swap rebuilt from Boltz's restore endpoint.
    RestoreQuote,
    /// Refund of an overpaid lockup after its quote was fetched and left
    /// alone, and then the attempt to accept that quote all the same.
    RefundQuotedLate,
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
            Self::Refund
                | Self::RefundOverpaid
                | Self::RefundScript
                | Self::RestoreRefund
                | Self::RefundQuotedLate
        )
    }

    fn negotiates(self) -> bool {
        matches!(
            self,
            Self::Quote | Self::QuoteUnderpaid | Self::RestoreQuote | Self::Amountless
        )
    }

    fn restores_claim(self) -> bool {
        matches!(self, Self::RestoreClaim | Self::RestoreQuote)
    }

    /// The agreed lockup of a spec that names none.
    fn default_sat(self, minimal_sat: u64) -> u64 {
        match self {
            Self::QuoteUnderpaid => minimal_sat.saturating_add(UNDERPAID_ABOVE_MINIMUM_SAT),
            _ => minimal_sat,
        }
    }

    /// What the wallet pays to the lockup address for an agreed lockup of
    /// `amount_sat`.
    fn funded_sat(self, amount_sat: u64) -> Result<u64> {
        match self {
            Self::Refund | Self::RefundScript | Self::RestoreRefund => Ok(amount_sat / 2),
            Self::Quote | Self::RestoreQuote | Self::RefundOverpaid | Self::RefundQuotedLate => {
                amount_sat
                    .checked_add(OVERPAYMENT_SAT)
                    .context("The amount is out of range")
            }
            Self::QuoteUnderpaid => amount_sat
                .checked_sub(UNDERPAYMENT_SAT)
                .context("The amount is below the underpayment"),
            _ => Ok(amount_sat),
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
        let parts: Vec<&str> = text.split(':').collect();
        let (scenario, direction, amount) = match parts[..] {
            [scenario, direction] => (scenario, direction, None),
            [scenario, direction, amount] => (scenario, direction, Some(amount)),
            _ => bail!("{text} is not scenario:direction[:amount]"),
        };
        let scenario = Scenario::parse(scenario)?;
        let direction = Direction::parse(direction)?;
        let amount_sat = amount.map(str::parse).transpose()?;
        ensure!(
            scenario != Scenario::SendMax || amount_sat.is_none(),
            "send-max works its amount out from the wallet and takes none"
        );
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
    /// The signed lockup transaction, which can pay several swaps, and
    /// whether it is known to be out. Missing in records made before both
    /// were kept, whose `fund_txid` was stored after the broadcast.
    #[serde(default)]
    fund_tx_hex: Option<String>,
    #[serde(default)]
    fund_broadcast: Option<bool>,
    /// Set before Boltz is asked to accept a quote.
    #[serde(default)]
    quote_requested: bool,
    /// A quote that was fetched and not accepted before the refund, and what
    /// Boltz answered to accepting it after the refund.
    #[serde(default)]
    declined_quote_sat: Option<u64>,
    #[serde(default)]
    late_quote_answer: Option<String>,
    /// Whether Boltz's lockup was seen unconfirmed right before the claim.
    #[serde(default)]
    claimed_unconfirmed: Option<bool>,
    /// Our claim or refund, stored before it is broadcast.
    #[serde(default)]
    end: Option<End>,
    #[serde(default)]
    last_status: String,
    /// What did not go as the scenario demands, although the money is safe.
    #[serde(default)]
    problems: Vec<String>,
}

impl Record {
    /// Whether the refund is out and the quote declined before it still has
    /// to be tried.
    fn late_quote_due(&self) -> bool {
        self.outcome.is_some()
            && self.declined_quote_sat.is_some()
            && self.late_quote_answer.is_none()
    }
}

impl Tracked for Record {
    fn id(&self) -> &str {
        &self.id
    }

    fn label(&self) -> String {
        let direction = match self.direction {
            Direction::BtcLbtc => "btc-lbtc",
            Direction::LbtcBtc => "lbtc-btc",
        };
        format!("{}:{direction}", self.scenario.name())
    }

    fn save(&self, env: &Env) -> Result<()> {
        store(&env.vault.swap_path(&self.id)?, self)
    }

    fn timeline(&self) -> &[(String, u64)] {
        &self.timeline
    }

    fn timeline_mut(&mut self) -> &mut Vec<(String, u64)> {
        &mut self.timeline
    }

    fn problems_mut(&mut self) -> &mut Vec<String> {
        &mut self.problems
    }

    fn error_mut(&mut self) -> &mut Option<String> {
        &mut self.error
    }

    fn last_status(&self) -> &str {
        &self.last_status
    }

    fn last_status_mut(&mut self) -> &mut String {
        &mut self.last_status
    }

    fn end(&self) -> Option<&End> {
        self.end.as_ref()
    }

    fn end_mut(&mut self) -> &mut Option<End> {
        &mut self.end
    }
}

impl Fundable for Record {
    fn pays_lockup(&self) -> bool {
        true
    }

    fn lockup_chain(&self) -> Chain {
        self.direction.from()
    }

    fn lockup_output(&self) -> (String, u64) {
        (
            self.response.lockup_details.lockup_address.clone(),
            self.funded_sat,
        )
    }

    fn ended(&self) -> bool {
        self.outcome.is_some() && !self.late_quote_due()
    }

    fn lockup_txid(&self) -> Option<&str> {
        self.fund_txid.as_deref()
    }

    fn unsent_lockup_tx(&self) -> Option<&str> {
        self.fund_tx_hex
            .as_deref()
            .filter(|_| self.fund_broadcast != Some(true))
    }

    fn set_lockup_tx(&mut self, tx: Option<&SignedTx>, _position: u64, _lockups: u64) {
        self.fund_txid = tx.map(|tx| tx.txid.clone());
        self.fund_tx_hex = tx.map(|tx| tx.hex.clone());
        self.lockup_tx_fee_sat = tx.map(|tx| tx.fee_sat);
        self.fund_broadcast = tx.map(|_| false);
    }

    fn set_lockup_sent(&mut self) {
        self.fund_broadcast = Some(true);
    }

    fn set_lockup_found(&mut self, txid: String, fee_sat: u64) {
        self.fund_txid = Some(txid);
        self.lockup_tx_fee_sat = Some(fee_sat);
        self.fund_broadcast = Some(true);
    }

    fn payout_chain(&self) -> Chain {
        match &self.end {
            Some(end) if end.kind == "refund" => self.direction.from(),
            Some(_) => self.direction.to(),
            None if self.scenario.refunds() => self.direction.from(),
            None => self.direction.to(),
        }
    }

    fn end_found(&mut self) {
        if let Some(end) = &self.end {
            self.end_fee_sat = end.fee_sat;
            self.end_vsize = Some(end.vsize);
            self.outcome = Some(Outcome {
                kind: end.kind.clone(),
                txid: end.txid.clone(),
                path: end.path.clone(),
                at: end.at,
            });
        }
    }
}

/// What an agreed lockup of `amount_sat` is checked for before anything is
/// created: the pair limits, and that every output the scenario makes can be
/// spent again.
fn check_amounts(
    scenario: Scenario,
    direction: Direction,
    pair: &ChainPair,
    amount_sat: u64,
    least_spendable_sat: impl Fn(Chain) -> u64,
) -> Result<u64> {
    let (minimal, maximal) = (pair.limits.minimal, pair.limits.maximal);
    ensure!(
        (minimal..=maximal).contains(&amount_sat),
        "{amount_sat} sat is outside the pair limits {minimal}..={maximal}"
    );
    let funded_sat = scenario.funded_sat(amount_sat)?;
    ensure!(
        funded_sat <= maximal,
        "{} pays {funded_sat} sat, above the pair limit of {maximal}",
        scenario.name()
    );
    ensure!(
        !scenario.negotiates() || funded_sat >= minimal,
        "{} pays {funded_sat} sat; Boltz makes no quote below the pair limit of {minimal}",
        scenario.name()
    );
    let least = least_spendable_sat(direction.from());
    ensure!(
        funded_sat >= least,
        "{} pays {funded_sat} sat; a refund needs at least {least} to pay its fee and leave more than dust",
        scenario.name()
    );
    let server_lock = pair.fees.server_lock_amount(amount_sat).map_err(lib)?;
    let least = least_spendable_sat(direction.to());
    ensure!(
        server_lock >= least,
        "Boltz would lock {server_lock} sat; a claim needs at least {least}"
    );
    Ok(funded_sat)
}

/// Prints what `specs` would lock and what the pair charges, and checks the
/// wallet can pay for it.
fn plan(
    specs: &[Spec],
    pairs: &GetChainPairsResponse,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
    env: &Env,
) -> Result<Vec<(Spec, ChainPair, u64)>> {
    ensure!(
        specs.len() == 1 || specs.iter().all(|spec| spec.scenario != Scenario::SendMax),
        "send-max spends the whole wallet and has to run alone"
    );
    let mut planned = Vec::new();
    let (mut btc_total, mut lbtc_total) = (0u64, 0u64);
    for spec in specs {
        let pair = spec.direction.pair(pairs)?;
        let amount_sat = if spec.scenario == Scenario::SendMax {
            let (amount_sat, fee_sat) = match spec.direction {
                Direction::BtcLbtc => btc.drain_amount(env.btc_fee_rate)?,
                Direction::LbtcBtc => lbtc.drain_amount()?,
            };
            println!(
                "send-max: draining the wallet pays {amount_sat} sat after its own fee of {fee_sat} sat"
            );
            amount_sat
        } else {
            spec.amount_sat
                .unwrap_or(spec.scenario.default_sat(pair.limits.minimal))
        };
        let funded_sat =
            check_amounts(spec.scenario, spec.direction, &pair, amount_sat, |chain| {
                env.least_spendable_sat(chain)
            })?;
        let server_lock = pair.fees.server_lock_amount(amount_sat).map_err(lib)?;
        println!(
            "{:<18} {:<9} agreed lockup {amount_sat} sat, wallet pays {funded_sat} sat, Boltz would lock {server_lock} sat ({}% + {} sat)",
            spec.scenario.name(),
            format!("{}->{}", spec.direction.from(), spec.direction.to()),
            pair.fees.percentage,
            pair.fees.miner_fees.server,
        );
        match spec.direction {
            Direction::BtcLbtc => btc_total = btc_total.saturating_add(funded_sat),
            Direction::LbtcBtc => lbtc_total = lbtc_total.saturating_add(funded_sat),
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
            btc_total == 0
                || btc_total.saturating_add(BITCOIN_LOCKUP_FEE_RESERVE_SAT) <= btc.spendable_sat(),
            "Not enough bitcoin in the test wallet"
        );
        ensure!(
            lbtc_total == 0
                || lbtc_total.saturating_add(LIQUID_LOCKUP_FEE_RESERVE_SAT)
                    <= lbtc.balance_sat()?,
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
    let funded_sat = spec.scenario.funded_sat(amount_sat)?;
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
    let mut record = Record {
        id: response.id.clone(),
        scenario: spec.scenario,
        direction: spec.direction,
        predicted_server_lock_sat: pair.fees.server_lock_amount(funded_sat).map_err(lib)?,
        lockup_tx_fee_sat: None,
        end_fee_sat: None,
        end_vsize: None,
        claim_key_index,
        refund_key_index,
        response,
        fees: pair.fees.clone(),
        funded_sat,
        fund_txid: None,
        claim_destination,
        refund_destination,
        accepted_quote_sat: None,
        server_lockup_sat: None,
        outcome: None,
        final_status: None,
        error: None,
        timeline: Vec::new(),
        fund_tx_hex: None,
        fund_broadcast: None,
        quote_requested: false,
        declined_quote_sat: None,
        late_quote_answer: None,
        claimed_unconfirmed: None,
        end: None,
        last_status: String::new(),
        problems: Vec::new(),
    };
    record.mark("created");
    store_new(&env.vault.swap_path(&record.id)?, &record)?;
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

/// Plans `specs`, and with `execute` creates the swaps, pays every lockup
/// from the wallet in one transaction per chain and drives them to the end.
/// With `ws_check` the swaps are watched on Boltz's websocket as well.
pub async fn run(
    env: &Env,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
    specs: &[Spec],
    execute: bool,
    ws_check: bool,
) -> Result<()> {
    let pairs = when_indexed(POLL, async || env.boltz.get_chain_pairs().await).await?;
    let planned = plan(specs, &pairs, btc, lbtc, env)?;
    if ws_check {
        println!("Websocket check: every swap is subscribed on Boltz's websocket and checked against the status requests.");
    }
    if !execute {
        println!("Plan only: nothing was created or paid. Add --execute to run it.");
        return Ok(());
    }

    let key_floor = env.key_floor().await?;
    let mut flows = Vec::new();
    for (spec, pair, amount_sat) in &planned {
        flows.push(create(env, *spec, pair, *amount_sat, key_floor, btc, lbtc).await?);
    }
    let ids: Vec<String> = flows.iter().map(|(record, _)| record.id.clone()).collect();
    let observer = match ws_check {
        true => {
            let mut observer = Observer::start(&env.boltz).await;
            observer.subscribe(&ids).await;
            Some(observer)
        }
        false => None,
    };

    for chain in [BITCOIN, LIQUID] {
        let records: Vec<&mut Record> = flows
            .iter_mut()
            .map(|(record, _)| record)
            .filter(|record| record.direction.from() == chain)
            .collect();
        let drain = records
            .iter()
            .any(|record| record.scenario == Scenario::SendMax);
        fund(env, chain, records, drain, btc, lbtc).await;
    }

    let (paid, unpaid): (Vec<_>, Vec<_>) = flows
        .into_iter()
        .partition(|(record, _)| record.fund_broadcast == Some(true));
    let paid = paid
        .into_iter()
        .map(|(record, swap)| (record, Some(swap)))
        .collect();
    let driven = drive_all(env, paid, unpaid.len()).await;
    let Some(observer) = observer else {
        return driven;
    };
    let watched = records(env)?
        .into_iter()
        .filter(|record| ids.contains(&record.id))
        .collect();
    let watched = websocket::conclude(env, observer, watched).await;
    driven.and(watched)
}

/// Picks up every swap that has not reached its outcome, including one whose
/// lockup transaction was signed and may not have gone out.
pub async fn resume(env: &Env, btc: &BtcWallet, lbtc: &LbtcWallet, only: &[String]) -> Result<()> {
    let (open, failed) = ready_to_drive(env, records(env)?, only, btc, lbtc).await;
    if open.is_empty() && failed == 0 {
        println!("No open swaps to drive.");
        return Ok(());
    }
    let open = open.into_iter().map(|record| (record, None)).collect();
    drive_all(env, open, failed).await
}

fn records(env: &Env) -> Result<Vec<Record>> {
    Ok(load_all(env.vault.swap_files()?))
}

async fn drive_all(
    env: &Env,
    flows: Vec<(Record, Option<ChainSwap>)>,
    failed_before: usize,
) -> Result<()> {
    let drives = flows.into_iter().map(|(mut record, swap)| async move {
        record.error = None;
        match drive(env, &mut record, swap).await {
            Ok(()) if record.problems.is_empty() => say(&record, "Done"),
            Ok(()) => say(&record, &format!("FAILED: {}", record.problems.join("; "))),
            Err(error) => {
                say(&record, &format!("FAILED: {error:#}"));
                record.error = Some(format!("{error:#}"));
            }
        }
        record.keep(env);
        record
    });
    let records = futures_util::future::join_all(drives).await;
    let failed = failed_before
        + records
            .iter()
            .filter(|record| record.error.is_some() || !record.problems.is_empty())
            .count();
    println!(
        "[{}] {} swap(s) driven, {failed} failed.",
        clock(),
        records.len()
    );
    ensure!(failed == 0, "{failed} swap(s) failed");
    Ok(())
}

/// A swap rebuilt from nothing but the seed and Boltz's restore endpoint, as
/// after the loss of all local state, with the key indices the endpoint
/// named.
struct Restored {
    swap: ChainSwap,
    claim_key_index: u64,
    refund_key_index: u64,
}

async fn restored_swap(env: &Env, record: &Record) -> Result<Restored> {
    let entry = env.restore_entry(&record.id).await?;
    ensure!(
        matches!(entry.swap_type, SwapRestoreType::Chain),
        "Restore entry is not a chain swap"
    );
    let claim = entry.claim_details.as_ref();
    let refund = entry.refund_details.as_ref();
    let claim_key_index = restored_index(
        "claim",
        claim.map(|details| details.key_index),
        record.claim_key_index,
    )?;
    let refund_key_index = restored_index(
        "refund",
        refund.map(|details| details.key_index),
        record.refund_key_index,
    )?;
    let (_, claim_public_key) = env.keys(claim_key_index)?;
    let (_, refund_public_key) = env.keys(refund_key_index)?;
    let swap = ChainSwap::from_restore(
        &entry,
        Some(claim_public_key),
        Some(refund_public_key),
        chain_of_symbol(&entry.from)?,
        chain_of_symbol(&entry.to)?,
    )
    .map_err(lib)?;
    say(
        record,
        &format!(
            "Rebuilt from the restore endpoint: status {}, claim key {claim_key_index}, refund key {refund_key_index}",
            entry.status
        ),
    );
    Ok(Restored {
        swap,
        claim_key_index,
        refund_key_index,
    })
}

/// The key index the restore endpoint names, which has to be there and to be
/// the one the swap was made with.
pub(crate) fn restored_index(side: &str, returned: Option<u32>, made_with: u64) -> Result<u64> {
    let index = u64::from(
        returned.with_context(|| format!("The restore entry names no {side} key index"))?,
    );
    ensure!(
        index == made_with,
        "Restore returned {side} key index {index}, the swap was made with {made_with}"
    );
    Ok(index)
}

async fn drive(env: &Env, record: &mut Record, created: Option<ChainSwap>) -> Result<()> {
    if record.late_quote_due() {
        return accept_declined_quote(env, record).await;
    }
    let swap = match created {
        Some(swap) => swap,
        None => stored_swap(env, record)?,
    };
    if record.scenario.refunds() {
        return drive_refund(env, record, swap).await;
    }
    let Err(error) = drive_claim(env, record, &swap).await else {
        return Ok(());
    };
    let timeout = record.response.lockup_details.timeout_block_height;
    let timed_out = env.reached(record.direction.from(), timeout).await;
    if !may_refund_instead(record, timed_out) {
        return Err(error);
    }
    record.problem(format!(
        "Nothing to claim, refunding the lockup instead: {error:#}"
    ));
    drive_refund(env, record, swap).await
}

/// Whether the user's lockup is to be refunded after a claim came to
/// nothing. Not once a claim is out, which gives Boltz the preimage for that
/// lockup; and after one was only built, not before the lockup timed out.
fn may_refund_instead(record: &Record, timed_out: bool) -> bool {
    !record.end_broadcast()
        && (timed_out || record.end.is_none() && REFUNDABLE.contains(&record.last_status.as_str()))
}

/// The least Boltz has to lock for what the user locked, when the amount was
/// settled by a quote: what the approved fees leave, less the satoshi of
/// rounding the library allows.
fn least_quote_sat(record: &Record) -> Result<u64> {
    record
        .fees
        .server_lock_amount(record.funded_sat)
        .map_err(lib)?
        .checked_sub(1)
        .filter(|sat| *sat > 0)
        .context("The fees leave nothing of the lockup")
}

/// Whether a swap that reports `status` after a quote was requested has
/// already left the state in which one can be accepted.
fn quote_is_settled(quote_requested: bool, status: &str) -> bool {
    quote_requested && !status.is_empty() && !REFUNDABLE.contains(&status)
}

/// Accepts Boltz's quote, or finds that an earlier run did. Returns what
/// Boltz has to lock at least. A quote whose answer was lost is not taken
/// from Boltz again: the approved fees give the amount to insist on.
async fn settle_quote(env: &Env, record: &mut Record, swap: &ChainSwap) -> Result<u64> {
    if let Some(quote) = record.accepted_quote_sat {
        return Ok(quote);
    }
    let least_sat = least_quote_sat(record)?;
    let requested = record.quote_requested;
    let mut wanted = vec!["transaction.lockupFailed"];
    if requested {
        wanted.extend(["transaction.mempool", "transaction.confirmed"]);
        wanted.extend(SERVER_LOCKED);
    }
    let options = claim_options(record);
    let reached = wait_for(
        env,
        record,
        POLL,
        &wanted,
        &FAILED,
        LOCKUP_WAIT,
        async || {
            requested
                && swap
                    .verify_server_lockup(&env.chain_client, least_sat, &options)
                    .await
                    .is_ok()
        },
    )
    .await?;
    if !reached.is_status(&["transaction.lockupFailed"]) {
        say(
            record,
            &format!("An earlier run accepted the quote; insisting on {least_sat} sat"),
        );
        return Ok(least_sat);
    }
    let restored = if record.scenario == Scenario::RestoreQuote {
        restored_for_quote(env, record).await
    } else {
        None
    };
    let quoted = restored.as_ref().map_or(swap, |restored| &restored.swap);
    record.quote_requested = true;
    record.save(env)?;
    let accepted = when_indexed(POLL, async || {
        quoted
            .accept_quote(&env.boltz, &env.chain_client, &record.fees)
            .await
    })
    .await;
    let quote = match accepted {
        Ok(quote) => quote,
        Err(error) => {
            let state = env.swap_state(&record.id).await?;
            record.mark(&state.status);
            if quote_is_settled(record.quote_requested, &state.status) {
                say(
                    record,
                    &format!("The quote was accepted although the answer was lost: {error:#}"),
                );
                return Ok(least_sat);
            }
            return Err(error);
        }
    };
    record.accepted_quote_sat = Some(quote);
    record.keep(env);
    let fair = least_sat + 1;
    say(
        record,
        &format!(
            "Accepted quote {quote} sat for {} sat locked; the pair's fees give {fair}",
            record.funded_sat
        ),
    );
    if quote.abs_diff(fair) > 1 {
        record.problem(format!("Quote {quote} is not what the fees give ({fair})"));
    }
    Ok(quote)
}

/// The restored swap to accept a quote with. Without it the quote is accepted
/// with our own record, and the scenario fails.
async fn restored_for_quote(env: &Env, record: &mut Record) -> Option<Restored> {
    match restored_swap(env, record).await {
        Ok(restored) => {
            check_restored_funding(record, &restored);
            Some(restored)
        }
        Err(error) => {
            record.problem(format!(
                "Restore failed, accepting the quote from our own record instead: {error:#}"
            ));
            None
        }
    }
}

fn check_restored_funding(record: &mut Record, restored: &Restored) {
    let reported = restored.swap.restored_lockup_amount_sat();
    if reported != Some(record.funded_sat) {
        record.problem(format!(
            "Restore reports {reported:?} sat locked, the wallet paid {}",
            record.funded_sat
        ));
    }
}

fn claim_options(record: &Record) -> TransactionOptions {
    let to = record.direction.to();
    match record.scenario {
        Scenario::ClaimScript => TransactionOptions::default().with_cooperative(false),
        Scenario::ClaimZeroconf => TransactionOptions::default().with_zero_conf(ZeroConfGuard {
            bitcoin: matches!(to, Chain::Bitcoin(_)),
            liquid: matches!(to, Chain::Liquid(_)),
        }),
        _ => TransactionOptions::default(),
    }
}

/// Whether a lockup that verifies under the zero-conf option is unconfirmed:
/// the default options have to refuse it. `None` when that was not told.
/// The proof itself does not say, as the option skips the check.
pub(crate) fn seen_unconfirmed<T>(by_default: &Result<T, Error>) -> Option<bool> {
    match by_default {
        Ok(_) => Some(false),
        Err(Error::LockupNotConfirmed | Error::LockupNotVisible) => Some(true),
        Err(_) => None,
    }
}

async fn drive_claim(env: &Env, record: &mut Record, stored: &ChainSwap) -> Result<()> {
    let scenario = record.scenario;
    let to = record.direction.to();
    let expected_sat = if scenario.negotiates() {
        settle_quote(env, record, stored).await?
    } else {
        record.response.claim_details.amount
    };

    let mut fatal = FAILED.to_vec();
    if !scenario.negotiates() {
        fatal.push("transaction.lockupFailed");
    }
    let wanted = if scenario == Scenario::ClaimZeroconf {
        &SERVER_LOCKED[..]
    } else {
        &SERVER_LOCKED[1..]
    };
    let options = claim_options(record);
    wait_for(env, record, POLL, wanted, &fatal, LOCKUP_WAIT, async || {
        stored
            .verify_server_lockup(&env.chain_client, expected_sat, &options)
            .await
            .is_ok()
    })
    .await?;

    let mut restored = None;
    if scenario.restores_claim() {
        match restored_lockup(env, record, expected_sat, &options).await {
            Ok(found) => restored = Some(found),
            Err(error) => record.problem(format!(
                "Restore failed, claiming from our own record instead: {error:#}"
            )),
        }
    }
    let (swap, claim_key_index, refund_key_index, lockup) = match &restored {
        Some((restored, lockup)) => (
            &restored.swap,
            restored.claim_key_index,
            restored.refund_key_index,
            lockup.clone(),
        ),
        None => {
            let lockup = when_indexed(POLL, async || {
                stored
                    .verify_server_lockup(&env.chain_client, expected_sat, &options)
                    .await
            })
            .await?;
            (
                stored,
                record.claim_key_index,
                record.refund_key_index,
                lockup,
            )
        }
    };
    if restored.is_none() {
        let above_sat = lockup.amount_sat().saturating_add(1);
        let above = swap
            .verify_server_lockup(&env.chain_client, above_sat, &options)
            .await;
        if above.is_ok() {
            record.problem(format!(
                "A lockup of {} sat passed for an expected {above_sat} sat",
                lockup.amount_sat()
            ));
        }
    }
    if scenario == Scenario::ClaimZeroconf {
        let by_default = swap
            .verify_server_lockup(
                &env.chain_client,
                expected_sat,
                &TransactionOptions::default(),
            )
            .await;
        record.claimed_unconfirmed = seen_unconfirmed(&by_default);
        if record.claimed_unconfirmed != Some(true) {
            record.problem(
                "NOT PROVEN: Boltz's lockup was not seen unconfirmed right before the claim"
                    .to_string(),
            );
        }
    } else {
        ensure!(lockup.confirmed(), "Lockup verified while unconfirmed");
    }
    record.mark("lockup_verified");
    say(
        record,
        &format!(
            "Boltz's lockup verified on our own chain source: {} sat in {}:{}, confirmed {}; predicted {}, agreed {expected_sat}",
            lockup.amount_sat(),
            lockup.txid(),
            lockup.vout(),
            lockup.confirmed(),
            record.predicted_server_lock_sat
        ),
    );
    record.server_lockup_sat = Some(lockup.amount_sat());
    record.keep(env);

    let (claim_keys, _) = env.keys(claim_key_index)?;
    let (refund_keys, _) = env.keys(refund_key_index)?;
    let preimage = Preimage::from_swap_key(&claim_keys);
    let script_only = scenario == Scenario::ClaimScript;
    let destination = record.claim_destination.clone();
    let claim = async |options: &TransactionOptions, cooperative: bool| {
        when_indexed(POLL, async || {
            swap.claim(
                &lockup,
                ChainClaimParams {
                    claim_keys: &claim_keys,
                    refund_keys: cooperative.then_some(&refund_keys),
                    preimage: &preimage,
                    destination: &destination,
                    fee: env.fee(to),
                    options,
                },
                &env.chain_client,
                &env.boltz,
            )
            .await
        })
        .await
    };
    let tx = match claim(&options, !script_only).await {
        Err(error) if !script_only => {
            record.problem(format!(
                "The cooperative claim failed, claiming on the script path: {error:#}"
            ));
            claim(&options.clone().with_cooperative(false), false).await?
        }
        result => result?,
    };
    let wanted_path = if script_only { SCRIPT_PATH } else { KEY_PATH };
    finish(env, record, "claim", &tx, lockup.amount_sat(), wanted_path).await?;
    record.end_found();
    record.keep(env);

    let settled = wait_for(
        env,
        record,
        POLL,
        &["transaction.claimed"],
        &FAILED,
        SETTLE_WAIT,
        async || false,
    )
    .await?;
    if let Reached::Status(status) = settled {
        record.final_status = Some(status);
    }
    Ok(())
}

/// The restored swap and Boltz's lockup as it reads it, which has to hold
/// what the swap agreed.
async fn restored_lockup(
    env: &Env,
    record: &Record,
    expected_sat: u64,
    options: &TransactionOptions,
) -> Result<(Restored, VerifiedLockup)> {
    let restored = restored_swap(env, record).await?;
    let reported = restored.swap.restored_claim_amount_sat();
    let exact = !record.scenario.negotiates() || record.accepted_quote_sat.is_some();
    ensure!(
        restored_amount_fits(reported, expected_sat, exact),
        "Restore reports {reported:?} sat for Boltz's lockup, the swap agreed {expected_sat}"
    );
    let lockup = when_indexed(POLL, async || {
        restored
            .swap
            .server_lockup(&env.chain_client, options)
            .await
    })
    .await?;
    ensure!(
        lockup.amount_sat() >= expected_sat,
        "The restored swap finds {} sat locked, the swap agreed {expected_sat}",
        lockup.amount_sat()
    );
    Ok((restored, lockup))
}

/// Whether the amount the restore endpoint reports is the one to expect. It
/// is only a lower bound when the answer to accepting a quote was lost.
fn restored_amount_fits(reported_sat: Option<u64>, expected_sat: u64, exact: bool) -> bool {
    reported_sat.is_some_and(|sat| sat == expected_sat || !exact && sat > expected_sat)
}

async fn drive_refund(env: &Env, record: &mut Record, stored: ChainSwap) -> Result<()> {
    refund_lockup(env, record, stored).await?;
    if record.late_quote_due() {
        accept_declined_quote(env, record).await?;
    }
    Ok(())
}

/// Fetches the quote Boltz offers and leaves it alone.
async fn decline_quote(env: &Env, record: &mut Record) {
    if record.declined_quote_sat.is_some() {
        return;
    }
    match when_indexed(POLL, async || env.boltz.get_quote(&record.id).await).await {
        Ok(quote) => {
            say(
                record,
                &format!("Boltz offers {} sat; not accepting it", quote.amount),
            );
            record.declined_quote_sat = Some(quote.amount);
            record.keep(env);
        }
        Err(error) => record.problem(format!("NOT PROVEN: Boltz offered no quote: {error:#}")),
    }
}

/// Tries to accept the quote declined before the refund. The lockup is spent
/// by then, so the raw request is sent: the checked one needs the lockup.
#[allow(deprecated)]
async fn accept_declined_quote(env: &Env, record: &mut Record) -> Result<()> {
    let quote_sat = record
        .declined_quote_sat
        .context("No quote was declined for this swap")?;
    if record.end.as_ref().is_none_or(|end| end.path != KEY_PATH) {
        record.late_quote_answer = Some("not asked".to_string());
        record.problem(
            "NOT PROVEN: Boltz did not sign the refund, so the quote was not tried again"
                .to_string(),
        );
        record.keep(env);
        return Ok(());
    }
    let refusal = when_indexed(POLL, async || {
        match env.boltz.accept_quote(&record.id, quote_sat).await {
            Ok(()) => Ok(None),
            Err(error) if refused(&error) => Ok(Some(error.message())),
            Err(error) => Err(error),
        }
    })
    .await
    .context("The refund is out; resume to try the declined quote again")?;
    record.late_quote_answer = Some(refusal.clone().unwrap_or("accepted".to_string()));
    say(
        record,
        &format!(
            "Accepting the quote of {quote_sat} sat after the refund: {}",
            refusal.as_deref().unwrap_or("accepted")
        ),
    );
    if let Some(problem) = late_quote_problem(refusal.as_deref()) {
        record.problem(problem);
    }
    record.keep(env);
    Ok(())
}

/// What is wrong with Boltz's answer to accepting a quote after it signed the
/// refund. It has to refuse for that reason and no other.
fn late_quote_problem(refusal: Option<&str>) -> Option<String> {
    match refusal {
        None => Some("Boltz accepted a quote after it had signed the refund".to_string()),
        Some(text) if mentions(text, &["signed already"]) => None,
        Some(text) => Some(format!(
            "NOT PROVEN: Boltz refused the late quote for another reason: {text}"
        )),
    }
}

async fn refund_lockup(env: &Env, record: &mut Record, stored: ChainSwap) -> Result<()> {
    let scenario = record.scenario;
    let from = record.direction.from();
    let timeout = record.response.lockup_details.timeout_block_height;
    if scenario == Scenario::RefundScript {
        await_timeout(env, record, from, timeout, TIMEOUT_POLL).await;
    } else {
        await_refundable(env, record, POLL, from, timeout, LOCKUP_WAIT).await?;
    }
    if scenario == Scenario::RefundQuotedLate {
        decline_quote(env, record).await;
    }

    let (mut swap, mut key_index) = (stored, record.refund_key_index);
    if scenario == Scenario::RestoreRefund {
        match restored_swap(env, record).await {
            Ok(restored) => {
                check_restored_funding(record, &restored);
                (swap, key_index) = (restored.swap, restored.refund_key_index);
            }
            Err(error) => record.problem(format!(
                "Restore failed, refunding from our own record instead: {error:#}"
            )),
        }
    }

    let (keys, _) = env.keys(key_index)?;
    let options = TransactionOptions::default();
    let tx = build_refund(env, record, from, timeout, async || {
        swap.refund(
            RefundParams {
                keys: &keys,
                destination: &record.refund_destination,
                fee: env.fee(from),
                options: &options,
            },
            &env.chain_client,
            &env.boltz,
        )
        .await
    })
    .await?;
    let wanted_path = if scenario == Scenario::RefundScript {
        SCRIPT_PATH
    } else {
        KEY_PATH
    };
    let funded_sat = record.funded_sat;
    finish(env, record, "refund", &tx, funded_sat, wanted_path).await?;
    record.end_found();
    let state = env.swap_state(&record.id).await.ok();
    if let Some(state) = &state {
        record.mark(&state.status);
    }
    record.final_status = state.map(|state| state.status);
    Ok(())
}

/// What every stored swap came to, and what the wallet holds for it.
pub fn report(env: &Env, btc: &BtcWallet, lbtc: &LbtcWallet) -> Result<()> {
    for record in records(env)? {
        let refunded = record
            .outcome
            .as_ref()
            .map_or(record.scenario.refunds(), |outcome| {
                outcome.kind == "refund"
            });
        let pays_on = if refunded {
            record.direction.from()
        } else {
            record.direction.to()
        };
        let received = match &record.outcome {
            Some(outcome) => received_in(pays_on, &outcome.txid, btc, lbtc)?,
            None => None,
        };
        let spent_sat = if refunded {
            Some(record.funded_sat)
        } else {
            record.server_lockup_sat
        };
        let exact = match (spent_sat, record.end_fee_sat, received) {
            (Some(spent), Some(fee), Some(received))
                if spent.checked_sub(fee) == Some(received) =>
            {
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
        let sat = |sat: Option<u64>| sat.map_or("-".to_string(), |sat| sat.to_string());
        println!(
            "{} {:<18} {}->{} paid {} sat | Boltz locked {} | {} | wallet received {} | Boltz: {}{}",
            record.id,
            record.scenario.name(),
            record.direction.from(),
            record.direction.to(),
            record.funded_sat,
            sat(record.server_lockup_sat),
            record
                .outcome
                .as_ref()
                .map_or(open_text(&record).to_string(), |outcome| {
                    format!("{} {} {}", outcome.kind, outcome.path, outcome.txid)
                }),
            received.map_or("not seen yet".to_string(), |sat| format!("{sat} sat")),
            record.final_status.as_deref().unwrap_or("-"),
            record
                .error
                .as_ref()
                .map_or(String::new(), |error| format!(" | ERROR {error}")),
        );
        println!(
            "  predicted lock {} | agreed {} | on chain {} | lockup tx fee {} | end fee {} sat / {} vB | {exact}",
            record.predicted_server_lock_sat,
            record
                .accepted_quote_sat
                .unwrap_or(record.response.claim_details.amount),
            sat(record.server_lockup_sat),
            sat(record.lockup_tx_fee_sat),
            sat(record.end_fee_sat),
            sat(record.end_vsize),
        );
        println!(
            "  time from the wallet's lockup: Boltz lockup seen {} / confirmed {} | claim or refund broadcast {} | Boltz settled {}",
            took("funded", "transaction.server.mempool"),
            took("funded", "transaction.server.confirmed"),
            took("funded", "end_broadcast"),
            took("funded", "transaction.claimed"),
        );
        if record.scenario == Scenario::ClaimZeroconf {
            println!(
                "  zero-conf: {}",
                match record.claimed_unconfirmed {
                    Some(true) => "claimed while Boltz's lockup was unconfirmed",
                    Some(false) => "NOT PROVEN, the lockup was confirmed when claimed",
                    None => "NOT PROVEN, not recorded",
                }
            );
        }
        if let Some(quote_sat) = record.declined_quote_sat {
            println!(
                "  declined quote {quote_sat} sat, accepted after the refund: {}",
                record
                    .late_quote_answer
                    .as_deref()
                    .unwrap_or("not tried yet, resume")
            );
        }
        for problem in &record.problems {
            println!("  PROBLEM {problem}");
        }
    }
    Ok(())
}

fn open_text(record: &Record) -> &'static str {
    if record.unsent_lockup_tx().is_some() {
        "LOCKUP SIGNED, NOT KNOWN TO BE SENT: resume"
    } else if record.fund_txid.is_none() {
        "NOT FUNDED"
    } else {
        "open"
    }
}

pub fn mainnet_master_key(mnemonic: &bip39::Mnemonic) -> Result<SwapMasterKey> {
    SwapMasterKey::new(&mnemonic.to_string(), None, Network::Mainnet).map_err(lib)
}

#[cfg(test)]
mod tests {
    use boltz_client::swaps::{BtcLikeTransaction, ChainClient};

    use super::*;
    use crate::shared::testing::{
        boltz_answering, boltz_saying, env, spend, FakeBitcoin, BOLTZ_DOWN,
    };
    use crate::shared::{next_step, rebroadcast_lockup, send_lockups, txid_of, Step};
    use crate::vault::testing::TempDir;

    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    /// A record as the first version of this tool stored it.
    fn old_record() -> serde_json::Value {
        let side = |amount: u64| {
            serde_json::json!({
                "swapTree": {
                    "claimLeaf": {"output": "51", "version": 192},
                    "refundLeaf": {"output": "51", "version": 192}
                },
                "lockupAddress": "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
                "serverPublicKey": KEY,
                "timeoutBlockHeight": 900_000,
                "amount": amount
            })
        };
        serde_json::json!({
            "id": "oldRecord1",
            "scenario": "refund",
            "direction": "btc-lbtc",
            "claim_key_index": 14,
            "refund_key_index": 15,
            "response": {
                "id": "oldRecord1",
                "claimDetails": side(29_792),
                "lockupDetails": side(30_000)
            },
            "fees": {
                "percentage": 0.1,
                "minerFees": {"server": 178, "user": {"lockup": 154, "claim": 20}}
            },
            "funded_sat": 15_000,
            "fund_txid": "aa",
            "claim_destination": "lq1",
            "refund_destination": "bc1",
            "accepted_quote_sat": null,
            "server_lockup_sat": null,
            "outcome": null,
            "final_status": null,
            "error": null
        })
    }

    fn record() -> Record {
        serde_json::from_value(old_record()).unwrap()
    }

    fn pair(minimal: u64, maximal: u64) -> ChainPair {
        serde_json::from_value(serde_json::json!({
            "hash": "", "rate": 1.0,
            "limits": {"minimal": minimal, "maximal": maximal, "maximalZeroConf": 0},
            "fees": {
                "percentage": 0.1,
                "minerFees": {"server": 178, "user": {"lockup": 154, "claim": 20}}
            }
        }))
        .unwrap()
    }

    #[test]
    fn old_records_load_and_are_driven() {
        let record = record();
        assert_eq!(next_step(&record), Step::Drive);
        assert!(record.fund_tx_hex.is_none() && record.problems.is_empty());
    }

    /// Loads real records of an earlier version from a copy of them.
    #[test]
    #[ignore = "needs BOLTZ_MAINNET_RECORDS_COPY, a directory with copies of records"]
    fn copies_of_real_records_load() {
        let dir = std::env::var("BOLTZ_MAINNET_RECORDS_COPY").unwrap();
        for entry in std::fs::read_dir(dir).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            let record: Record = serde_json::from_slice(&bytes).unwrap();
            println!(
                "{} {} {:?}",
                record.id,
                record.scenario.name(),
                next_step(&record)
            );
        }
    }

    #[test]
    fn a_signed_lockup_is_resumed_until_it_is_known_to_be_out() {
        let dir = TempDir::new();
        let env = env(&dir, BOLTZ_DOWN);
        let mut record = record();
        record.fund_txid = None;
        assert_eq!(next_step(&record), Step::Unfunded);
        let tx = SignedTx {
            txid: "bb".to_string(),
            fee_sat: 100,
            hex: "00".to_string(),
        };
        record.set_lockup_tx(Some(&tx), 0, 1);
        record.save(&env).unwrap();

        let mut stored = records(&env).unwrap().remove(0);
        assert_eq!(next_step(&stored), Step::Rebroadcast);
        assert_eq!(stored.fund_txid.as_deref(), Some("bb"));
        stored.set_lockup_sent();
        assert_eq!(next_step(&stored), Step::Drive);
    }

    fn signed(witness: usize) -> SignedTx {
        let tx = spend(witness);
        SignedTx {
            txid: tx.compute_txid().to_string(),
            fee_sat: 100,
            hex: boltz_client::bitcoin::consensus::encode::serialize_hex(&tx),
        }
    }

    fn unfunded(id: &str) -> Record {
        let mut record = record();
        record.id = id.to_string();
        record.fund_txid = None;
        record
    }

    #[tokio::test]
    async fn a_lockup_is_stored_in_every_record_before_it_is_sent() {
        let dir = TempDir::new();
        let mut env = env(&dir, BOLTZ_DOWN);
        let paths = [
            env.vault.swap_path("one").unwrap(),
            env.vault.swap_path("two").unwrap(),
        ];
        let tx = signed(1);
        let hex = tx.hex.clone();
        env.chain_client = ChainClient::new().with_bitcoin(FakeBitcoin {
            tip: 1,
            answer: move |sent: &boltz_client::bitcoin::Transaction| {
                for path in &paths {
                    let stored = std::fs::read(path).expect("stored before the broadcast");
                    let stored: Record = serde_json::from_slice(&stored).unwrap();
                    assert_eq!(stored.fund_tx_hex.as_ref(), Some(&hex));
                    assert_eq!(next_step(&stored), Step::Rebroadcast);
                }
                Ok(sent.compute_txid())
            },
        });
        let (mut one, mut two) = (unfunded("one"), unfunded("two"));
        send_lockups(&env, BITCOIN, &mut [&mut one, &mut two], &tx)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_lockup_that_cannot_be_stored_is_not_sent() {
        let dir = TempDir::new();
        let mut env = env(&dir, BOLTZ_DOWN);
        env.chain_client = ChainClient::new().with_bitcoin(FakeBitcoin {
            tip: 1,
            answer: |_: &boltz_client::bitcoin::Transaction| panic!("sent"),
        });
        let (mut one, mut two) = (unfunded("one"), unfunded("../two"));
        let sent = send_lockups(&env, BITCOIN, &mut [&mut one, &mut two], &signed(1)).await;
        assert!(sent.is_err());
        assert_eq!(next_step(&one), Step::Unfunded);
        assert_eq!(next_step(&records(&env).unwrap()[0]), Step::Unfunded);
    }

    #[tokio::test]
    async fn a_stored_lockup_is_sent_again_as_it_is() {
        for (answer, goes_on) in [
            ("Transaction already in block chain", true),
            ("bad-txns-inputs-missingorspent", false),
        ] {
            let dir = TempDir::new();
            let mut env = env(&dir, BOLTZ_DOWN);
            env.chain_client = ChainClient::new().with_bitcoin(FakeBitcoin {
                tip: 1,
                answer: move |_: &boltz_client::bitcoin::Transaction| {
                    Err(Error::Generic(answer.to_string()))
                },
            });
            let mut record = unfunded("one");
            record.set_lockup_tx(Some(&signed(1)), 0, 1);
            let sent = rebroadcast_lockup(&env, &mut record).await;
            assert_eq!(sent.is_ok(), goes_on);
            let step = if goes_on {
                Step::Drive
            } else {
                assert!(sent.unwrap_err().to_string().contains("NO LONGER BE SENT"));
                Step::Rebroadcast
            };
            assert_eq!(next_step(&record), step);
        }
    }

    #[tokio::test]
    async fn a_refund_on_the_other_path_is_broadcast_and_then_reported() {
        let dir = TempDir::new();
        let mut env = env(&dir, BOLTZ_DOWN);
        let path = env.vault.swap_path("oldRecord1").unwrap();
        env.chain_client = ChainClient::new().with_bitcoin(FakeBitcoin {
            tip: 1,
            answer: move |sent: &boltz_client::bitcoin::Transaction| {
                let stored = std::fs::read(&path).expect("stored before the broadcast");
                let stored: Record = serde_json::from_slice(&stored).unwrap();
                let end = stored.end.unwrap();
                assert_eq!(end.txid, sent.compute_txid().to_string());
                assert!(!end.broadcast);
                Ok(sent.compute_txid())
            },
        });
        let mut record = record();
        let tx = BtcLikeTransaction::Bitcoin(spend(3));
        finish(&env, &mut record, "refund", &tx, 1_200, KEY_PATH)
            .await
            .unwrap();
        assert!(record.end_broadcast());
        assert_eq!(record.problems.len(), 1);
        record.end_found();
        assert_eq!(record.outcome.as_ref().unwrap().txid, txid_of(&tx));
        assert_eq!(record.end_fee_sat, Some(200));
    }

    #[tokio::test]
    async fn a_passed_timeout_is_enough_for_a_refund() {
        let dir = TempDir::new();
        let mut env = env(&dir, BOLTZ_DOWN);
        env.chain_client = ChainClient::new().with_bitcoin(FakeBitcoin {
            tip: 900_000,
            answer: |_: &boltz_client::bitcoin::Transaction| panic!("sent"),
        });
        let wait = async |timeout| {
            await_refundable(&env, &mut record(), POLL, BITCOIN, timeout, Duration::ZERO).await
        };
        assert_eq!(wait(900_000).await.unwrap(), Reached::OnChain);
        assert!(wait(900_001).await.is_err());
    }

    #[tokio::test]
    async fn an_expired_swap_is_refunded() {
        for body in [
            r#"{"status":"swap.expired"}"#,
            r#"{"status":"transaction.lockupFailed"}"#,
        ] {
            let dir = TempDir::new();
            let env = env(&dir, &boltz_saying(body));
            let reached =
                await_refundable(&env, &mut record(), POLL, BITCOIN, 900_000, Duration::ZERO)
                    .await
                    .unwrap();
            assert!(reached.is_status(&REFUNDABLE));
        }
    }

    #[tokio::test]
    async fn our_own_chain_source_overrules_boltz() {
        for url in [
            BOLTZ_DOWN.to_string(),
            boltz_saying(r#"{"status":"swap.expired"}"#),
        ] {
            let dir = TempDir::new();
            let env = env(&dir, &url);
            let wait = async |claimable: bool| {
                wait_for(
                    &env,
                    &mut record(),
                    POLL,
                    &SERVER_LOCKED,
                    &FAILED,
                    Duration::ZERO,
                    async || claimable,
                )
                .await
            };
            assert_eq!(wait(true).await.unwrap(), Reached::OnChain);
            assert!(wait(false).await.is_err());
        }
    }

    #[test]
    fn a_claim_that_came_to_nothing_is_refunded() {
        let mut record = record();
        assert!(!may_refund_instead(&record, false));
        assert!(may_refund_instead(&record, true));
        record.last_status = "swap.expired".to_string();
        assert!(may_refund_instead(&record, false));
        let mut end = End {
            kind: "claim".to_string(),
            txid: "cc".to_string(),
            path: KEY_PATH.to_string(),
            input_sat: 1,
            fee_sat: None,
            vsize: 1,
            at: 0,
            broadcast: false,
        };
        record.end = Some(end.clone());
        assert!(!may_refund_instead(&record, false));
        assert!(may_refund_instead(&record, true));
        end.broadcast = true;
        record.end = Some(end);
        assert!(!may_refund_instead(&record, true));
    }

    #[test]
    fn a_quote_accepted_before_a_crash_is_recovered_from_the_fees() {
        assert!(!quote_is_settled(false, "transaction.server.mempool"));
        assert!(quote_is_settled(true, "transaction.server.mempool"));
        assert!(!quote_is_settled(true, "transaction.lockupFailed"));
        assert!(!quote_is_settled(true, "swap.expired"));
        assert!(!quote_is_settled(true, ""));
        let record = record();
        assert_eq!(least_quote_sat(&record).unwrap(), 15_000 - 15 - 178 - 1);
    }

    #[test]
    fn amounts_are_checked_before_anything_is_created() {
        let check = |scenario, amount_sat, rate: f64| {
            check_amounts(
                scenario,
                Direction::BtcLbtc,
                &pair(1_000, 50_000),
                amount_sat,
                |chain| crate::shared::least_spendable_sat(chain, rate),
            )
        };
        assert_eq!(check(Scenario::Quote, 47_000, 2.0).unwrap(), 50_000);
        assert!(check(Scenario::Quote, 47_001, 2.0).is_err());
        assert_eq!(
            check(Scenario::RefundOverpaid, 47_000, 2.0).unwrap(),
            50_000
        );
        assert_eq!(check(Scenario::Refund, 1_400, 2.0).unwrap(), 700);
        assert!(check(Scenario::Refund, 1_200, 2.0).is_err());
        assert!(check(Scenario::Refund, 1_400, 10.0).is_err());
        assert!(check(Scenario::Claim, 999, 2.0).is_err());
        assert!(check(Scenario::Claim, 50_001, 2.0).is_err());
    }

    #[test]
    fn an_underpaid_quote_stays_within_the_pair_limits() {
        let scenario = Scenario::parse("quote-underpaid").unwrap();
        let check = |amount_sat| {
            check_amounts(
                scenario,
                Direction::BtcLbtc,
                &pair(25_000, 50_000),
                amount_sat,
                |_| 0,
            )
        };
        assert_eq!(scenario.default_sat(25_000), 30_000);
        assert_eq!(Scenario::Quote.default_sat(25_000), 25_000);
        assert_eq!(check(30_000).unwrap(), 27_000);
        assert_eq!(check(28_000).unwrap(), 25_000);
        assert!(check(27_999).is_err());
        assert!(scenario.negotiates() && !scenario.refunds() && !scenario.restores_claim());
    }

    #[test]
    fn a_restored_quote_is_negotiated_and_claimed_by_the_restored_swap() {
        let scenario = Scenario::parse("restore-quote").unwrap();
        assert!(scenario.negotiates() && scenario.restores_claim() && !scenario.refunds());
        assert_eq!(scenario.funded_sat(25_000).unwrap(), 28_000);
        assert!(restored_amount_fits(Some(10), 10, true));
        assert!(!restored_amount_fits(Some(11), 10, true));
        assert!(restored_amount_fits(Some(11), 10, false));
        assert!(!restored_amount_fits(Some(9), 10, false));
        assert!(!restored_amount_fits(None, 10, false));
    }

    fn refunded(path: &str) -> Record {
        let mut record = record();
        record.scenario = Scenario::parse("refund-quoted-late").unwrap();
        record.declined_quote_sat = Some(27_000);
        record.end = Some(End {
            kind: "refund".to_string(),
            txid: "cc".to_string(),
            path: path.to_string(),
            input_sat: 1,
            fee_sat: None,
            vsize: 1,
            at: 0,
            broadcast: true,
        });
        record.end_found();
        record
    }

    #[test]
    fn a_refunded_swap_is_open_until_the_declined_quote_was_tried() {
        let mut record = refunded(KEY_PATH);
        assert!(record.scenario.refunds());
        assert_eq!(record.scenario.funded_sat(25_000).unwrap(), 28_000);
        assert_eq!(next_step(&record), Step::Drive);
        record.late_quote_answer = Some("refused".to_string());
        assert_eq!(next_step(&record), Step::Ended);
        record.late_quote_answer = None;
        record.declined_quote_sat = None;
        assert_eq!(next_step(&record), Step::Ended);
        record.declined_quote_sat = Some(27_000);
        record.outcome = None;
        assert!(!record.late_quote_due());
    }

    #[tokio::test]
    async fn boltz_has_to_refuse_a_quote_for_the_refund_it_signed() {
        let signed = r#"{"error":"a refund for this swap was signed already"}"#;
        for (status, body, problems) in [
            ("400 Bad Request", signed, 0),
            ("400 Bad Request", r#"{"error":"invalid quote"}"#, 1),
            ("200 OK", "{}", 1),
        ] {
            let dir = TempDir::new();
            let env = env(&dir, &boltz_answering(status, body));
            let mut record = refunded(KEY_PATH);
            drive(&env, &mut record, None).await.unwrap();
            assert_eq!(record.problems.len(), problems, "{body}");
            assert_eq!(next_step(&record), Step::Ended);
            assert_eq!(next_step(&records(&env).unwrap()[0]), Step::Ended);
        }
    }

    #[tokio::test]
    async fn a_quote_is_not_tried_after_a_refund_boltz_did_not_sign() {
        let dir = TempDir::new();
        let env = env(&dir, &boltz_saying("{}"));
        let mut record = refunded(SCRIPT_PATH);
        drive(&env, &mut record, None).await.unwrap();
        assert_eq!(record.late_quote_answer.as_deref(), Some("not asked"));
        assert_eq!(record.problems.len(), 1);
    }

    #[tokio::test]
    async fn a_quote_is_noted_and_its_absence_stops_no_refund() {
        let dir = TempDir::new();
        let offering = env(&dir, &boltz_saying(r#"{"amount":27000}"#));
        let mut declined = record();
        decline_quote(&offering, &mut declined).await;
        assert_eq!(declined.declined_quote_sat, Some(27_000));
        assert_eq!(
            records(&offering).unwrap()[0].declined_quote_sat,
            Some(27_000)
        );

        let refusing = env(&dir, &boltz_answering("400 Bad Request", "{}"));
        let mut refused = record();
        decline_quote(&refusing, &mut refused).await;
        assert_eq!(refused.declined_quote_sat, None);
        assert_eq!(refused.problems.len(), 1);
    }

    #[test]
    fn an_overpaid_lockup_is_refunded_and_not_renegotiated() {
        let scenario = Scenario::parse("refund-overpaid").unwrap();
        assert!(scenario.refunds() && !scenario.negotiates());
    }

    #[test]
    fn specs_are_read_strictly() {
        assert!(Spec::parse("claim:btc-lbtc:30000").is_ok());
        assert!(Spec::parse("send-max:btc-lbtc").is_ok());
        for text in [
            "send-max:btc-lbtc:30000",
            "claim",
            "claim:btc-lbtc:1:2",
            "claim:btc-lbtc:x",
            "claim:btc",
        ] {
            assert!(Spec::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_restored_key_index_has_to_be_there_and_match() {
        assert_eq!(restored_index("claim", Some(4), 4).unwrap(), 4);
        assert!(restored_index("claim", None, 4).is_err());
        assert!(restored_index("claim", Some(5), 4).is_err());
    }

    #[test]
    fn only_a_refusal_by_default_proves_zero_conf() {
        let seen = |by_default: Result<(), Error>| seen_unconfirmed(&by_default);
        assert_eq!(seen(Err(Error::LockupNotConfirmed)), Some(true));
        assert_eq!(seen(Err(Error::LockupNotVisible)), Some(true));
        assert_eq!(seen(Ok(())), Some(false));
        assert_eq!(seen(Err(Error::HTTP(String::new()))), None);
    }
}
