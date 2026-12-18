//! Lightning swap flows: reverse swaps paid by the local node, and submarine
//! swaps that pay an invoice of it. Each is driven through its handle from
//! the creation at Boltz to the transaction that ends it.

use std::str::FromStr;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, ensure, Context, Result};
use boltz_client::bitcoin::secp256k1::SecretKey;
use boltz_client::boltz::{
    CreateReverseRequest, CreateReverseResponse, CreateSubmarineRequest, CreateSubmarineResponse,
    GetBolt12FetchRequest, GetReversePairsResponse, GetSubmarinePairsResponse, GetSwapResponse,
    ReverseFees, ReversePair, SubmarineFees, SubmarinePair, SwapRestoreResponse,
};
use boltz_client::error::Error;
use boltz_client::network::{Chain, LockupStatus, Network};
use boltz_client::swaps::magic_routing::{check_for_mrh, sign_address};
use boltz_client::swaps::{
    BtcLikeTransaction, ClaimParams, RefundParams, ReverseSwap, SubmarineSwap, SwapScript,
    TransactionOptions, VerifiedLockup, ZeroConfGuard,
};
use boltz_client::util::bolt12::parse_bolt12_invoice;
use boltz_client::util::secrets::Preimage;
use boltz_client::{bitcoin, elements};
use serde::{Deserialize, Serialize};

use crate::btc::BtcWallet;
use crate::lbtc::LbtcWallet;
use crate::node::{Channel, InvoiceState, Node, PaymentStatus};
use crate::scenarios::{restored_index, seen_unconfirmed};
use crate::shared::{
    build_refund, chain_of_symbol, clock, decode_bolt11, fee_share_sat, finish, fund, lib,
    load_all, next_step, now, ready_to_drive, received_in, say, store, store_new, wait_for,
    when_indexed, End, Env, Fundable, Reached, SignedTx, Step, Tracked, BITCOIN, KEY_PATH, LIQUID,
    LOCKUP_WAIT, REFUNDABLE, RESTORE_GAP, SCRIPT_PATH, SETTLE_WAIT,
};
use crate::websocket::{self, Observer};

const POLL: Duration = Duration::from_millis(2_500);
/// How long a resumed reverse swap is watched when the node has no payment
/// in flight for it.
const RESUME_GRACE: Duration = Duration::from_secs(60);
const NODE_WAIT: Duration = Duration::from_secs(10 * 60);
const BITCOIN_CONFIRMATION_WAIT: Duration = Duration::from_secs(3 * 60 * 60);
const LIQUID_CONFIRMATION_WAIT: Duration = Duration::from_secs(15 * 60);
const INVOICE_EXPIRY: Duration = Duration::from_secs(2 * 24 * 60 * 60);

const MIN_ROUTING_FEE_LIMIT_MSAT: u64 = 50_000;
const BITCOIN_LOCKUP_FEE_RESERVE_SAT: u64 = 2_000;
const LIQUID_LOCKUP_FEE_RESERVE_SAT: u64 = 500;
const OVERPAYMENT_SAT: u64 = 3_000;
/// What the test wallet sends to the lockup address of a dust-first swap
/// before Boltz locks: enough to relay, and far below any lockup.
const BITCOIN_DUST_SAT: u64 = 1_000;
const LIQUID_DUST_SAT: u64 = 300;
/// The invoice of a dust-first swap without an amount is at least this many
/// times the dust, so that the two outputs are never close.
const DUST_LOCKUP_MULTIPLE: u64 = 4;
const DUST_POLL: Duration = Duration::from_secs(10);
/// How long our own chain source may take to list Boltz's lockup once Boltz
/// reports it.
const LISTED_WAIT: Duration = Duration::from_secs(10 * 60);
/// An invoice is not paid when it expires within this.
const INVOICE_MARGIN: Duration = Duration::from_secs(60);
const EXPIRED_INVOICE_EXPIRY: Duration = Duration::from_secs(5);
/// How long after its expiry an invoice is offered to Boltz.
const EXPIRED_FOR: Duration = Duration::from_secs(3);
const EXPIRED_INVOICE_ERROR: &str = "Invoice is expired";

/// Boltz has locked its side, so there is something to claim.
const BOLTZ_LOCKED: [&str; 3] = [
    "transaction.mempool",
    "transaction.confirmed",
    "invoice.settled",
];
const REVERSE_FAILED: [&str; 4] = [
    "swap.expired",
    "invoice.expired",
    "transaction.failed",
    "transaction.refunded",
];
const INVOICE_PAID: [&str; 2] = ["transaction.claim.pending", "transaction.claimed"];
/// Boltz has started to act on the user's lockup.
const LOCKUP_ACCEPTED: [&str; 4] = [
    "invoice.pending",
    "invoice.paid",
    "transaction.claim.pending",
    "transaction.claimed",
];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    /// Cooperative claim of Boltz's confirmed lockup.
    Reverse,
    /// Cooperative claim of Boltz's lockup while it is unconfirmed, under
    /// the zero-conf option of its chain only.
    ReverseZeroconf,
    /// Script-path claim, without Boltz.
    ReverseScript,
    /// Claim of a swap rebuilt from the seed and Boltz's restore endpoint.
    ReverseRestore,
    /// A swap with a magic routing hint whose address the test wallet pays
    /// directly. The Lightning invoice is never paid.
    ReverseMrh,
    /// Boltz pays our node's invoice and we co-sign its claim.
    Submarine,
    /// The same with a BOLT12 invoice Boltz fetched for an offer of our node.
    SubmarineBolt12,
    /// Cooperative refund of a lockup of the wrong amount.
    SubmarineRefund,
    /// The same refund, of a lockup too far above the expected amount.
    SubmarineOverpaid,
    /// The refund of `SubmarineRefund`, of a swap rebuilt from Boltz's restore endpoint.
    SubmarineRestoreRefund,
    /// A small output of the test wallet confirmed at the lockup address
    /// before the invoice is paid. Boltz's lockup has to be refused as not
    /// confirmed while it confirms, and claimed alone afterwards.
    ReverseDustFirst,
    /// An expired invoice of our node, which `SubmarineSwap::create` has to
    /// refuse before Boltz sees it. Nothing is created or paid.
    SubmarineExpired,
}

impl Scenario {
    fn parse(name: &str) -> Result<Self> {
        serde_json::from_value(serde_json::Value::String(name.to_string()))
            .map_err(|_| anyhow!("Unknown Lightning scenario {name}"))
    }

    fn name(self) -> String {
        match serde_json::to_value(self) {
            Ok(serde_json::Value::String(name)) => name,
            _ => String::new(),
        }
    }

    fn is_reverse(self) -> bool {
        matches!(
            self,
            Self::Reverse
                | Self::ReverseZeroconf
                | Self::ReverseScript
                | Self::ReverseRestore
                | Self::ReverseMrh
                | Self::ReverseDustFirst
        )
    }

    fn refunds(self) -> bool {
        matches!(
            self,
            Self::SubmarineRefund | Self::SubmarineOverpaid | Self::SubmarineRestoreRefund
        )
    }

    /// Whether a swap is created at Boltz at all.
    fn creates_swap(self) -> bool {
        self != Self::SubmarineExpired
    }

    /// Whether our node pays the invoice of the swap.
    fn pays_invoice(self) -> bool {
        self.is_reverse() && self != Self::ReverseMrh
    }

    /// Whether the test wallet pays on chain.
    fn pays_onchain(self) -> bool {
        match self {
            Self::ReverseMrh | Self::ReverseDustFirst => true,
            Self::SubmarineExpired => false,
            _ => !self.is_reverse(),
        }
    }

    /// What the test wallet locks in a submarine swap Boltz expects
    /// `expected_sat` for.
    fn lockup_sat(self, expected_sat: u64) -> u64 {
        match self {
            Self::SubmarineRefund | Self::SubmarineRestoreRefund => expected_sat / 2,
            Self::SubmarineOverpaid => overpaid_sat(expected_sat),
            Self::SubmarineExpired => 0,
            _ => expected_sat,
        }
    }

    /// The invoice amount of a spec that names none.
    fn default_sat(self, chain: OnChain, minimal_sat: u64) -> u64 {
        match self {
            Self::ReverseDustFirst => minimal_sat.max(chain.dust_sat() * DUST_LOCKUP_MULTIPLE),
            _ => minimal_sat,
        }
    }
}

/// More than twice `expected_sat`. Boltz keeps a smaller excess up to a
/// tolerance its operator sets, and rejects more than twice the amount
/// whatever that tolerance is.
fn overpaid_sat(expected_sat: u64) -> u64 {
    let excess_sat = OVERPAYMENT_SAT.max(expected_sat.saturating_add(1));
    expected_sat.saturating_add(excess_sat)
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum OnChain {
    Bitcoin,
    Liquid,
}

impl OnChain {
    fn chain(self) -> Chain {
        match self {
            Self::Bitcoin => BITCOIN,
            Self::Liquid => LIQUID,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Liquid => "liquid",
        }
    }

    fn zero_conf(self) -> ZeroConfGuard {
        ZeroConfGuard {
            bitcoin: self == Self::Bitcoin,
            liquid: self == Self::Liquid,
        }
    }

    fn other(self) -> Self {
        match self {
            Self::Bitcoin => Self::Liquid,
            Self::Liquid => Self::Bitcoin,
        }
    }

    /// What a dust-first swap sends to the lockup address first.
    fn dust_sat(self) -> u64 {
        match self {
            Self::Bitcoin => BITCOIN_DUST_SAT,
            Self::Liquid => LIQUID_DUST_SAT,
        }
    }

    fn confirmation_wait(self) -> Duration {
        match self {
            Self::Bitcoin => BITCOIN_CONFIRMATION_WAIT,
            Self::Liquid => LIQUID_CONFIRMATION_WAIT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Spec {
    scenario: Scenario,
    chain: OnChain,
    amount_sat: Option<u64>,
}

impl Spec {
    /// `scenario:chain[:amount]`, the amount being the one of the invoice.
    pub fn parse(text: &str) -> Result<Self> {
        let parts: Vec<&str> = text.split(':').collect();
        let (scenario, chain, amount) = match parts[..] {
            [scenario, chain] => (scenario, chain, None),
            [scenario, chain, amount] => (scenario, chain, Some(amount)),
            _ => bail!("{text} is not scenario:chain[:amount]"),
        };
        let scenario = Scenario::parse(scenario)?;
        let chain = match chain {
            "bitcoin" => OnChain::Bitcoin,
            "liquid" => OnChain::Liquid,
            other => bail!("Unknown chain {other}: liquid or bitcoin"),
        };
        ensure!(
            scenario != Scenario::ReverseMrh || chain == OnChain::Liquid,
            "reverse-mrh runs on liquid only: the library verifies a direct payment on Liquid alone"
        );
        Ok(Self {
            scenario,
            chain,
            amount_sat: amount
                .map(|amount| {
                    amount
                        .parse()
                        .with_context(|| format!("{amount} is not an amount in sat"))
                })
                .transpose()?,
        })
    }
}

#[derive(Clone, Debug)]
enum Pair {
    Reverse(ReversePair),
    Submarine(SubmarinePair),
}

impl Pair {
    fn of(
        spec: Spec,
        reverse: &GetReversePairsResponse,
        submarine: &GetSubmarinePairsResponse,
    ) -> Result<Self> {
        let pair = match (spec.scenario.is_reverse(), spec.chain) {
            (true, OnChain::Bitcoin) => reverse.get_btc_to_btc_pair().map(Self::Reverse),
            (true, OnChain::Liquid) => reverse.get_btc_to_lbtc_pair().map(Self::Reverse),
            (false, OnChain::Bitcoin) => submarine.get_btc_to_btc_pair().map(Self::Submarine),
            (false, OnChain::Liquid) => submarine.get_lbtc_to_btc_pair().map(Self::Submarine),
        };
        pair.context("Boltz does not offer this pair")
    }

    fn limits(&self) -> (u64, u64) {
        match self {
            Self::Reverse(pair) => (pair.limits.minimal, pair.limits.maximal),
            Self::Submarine(pair) => (pair.limits.minimal, pair.limits.maximal),
        }
    }

    /// What the pair's fees give for the amount on chain.
    fn predicted_sat(&self, invoice_sat: u64) -> Result<u64> {
        match self {
            Self::Reverse(pair) => pair.fees.onchain_amount(invoice_sat),
            Self::Submarine(pair) => pair.fees.expected_amount(invoice_sat),
        }
        .map_err(lib)
    }

    fn charges(&self) -> String {
        match self {
            Self::Reverse(pair) => format!(
                "{}% + {} sat lockup",
                pair.fees.percentage, pair.fees.miner_fees.lockup
            ),
            Self::Submarine(pair) => {
                format!("{}% + {} sat", pair.fees.percentage, pair.fees.miner_fees)
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Planned {
    spec: Spec,
    pair: Pair,
    amount_sat: u64,
    predicted_sat: u64,
}

impl Planned {
    /// Checks the amount against the pair limits, and that whatever ends up
    /// on chain for us can be spent again.
    fn new(spec: Spec, pair: Pair, least_spendable_sat: u64) -> Result<Self> {
        let (minimal, maximal) = pair.limits();
        let amount_sat = spec
            .amount_sat
            .unwrap_or_else(|| spec.scenario.default_sat(spec.chain, minimal));
        ensure!(
            (minimal..=maximal).contains(&amount_sat),
            "{}:{}: {amount_sat} sat is outside the pair limits {minimal}..={maximal}",
            spec.scenario.name(),
            spec.chain.name()
        );
        let predicted_sat = pair.predicted_sat(amount_sat)?;
        let planned = Self {
            spec,
            pair,
            amount_sat,
            predicted_sat,
        };
        if !spec.scenario.creates_swap() {
            return Ok(planned);
        }
        let onchain_sat = if spec.scenario.pays_invoice() {
            predicted_sat
        } else {
            planned.funded_sat()
        };
        ensure!(
            onchain_sat >= least_spendable_sat,
            "{}:{}: the lockup of {onchain_sat} sat is below the {least_spendable_sat} sat a claim or refund needs to pay its fee and leave more than dust",
            spec.scenario.name(),
            spec.chain.name()
        );
        let dust_sat = spec.chain.dust_sat();
        ensure!(
            spec.scenario != Scenario::ReverseDustFirst
                || predicted_sat >= dust_sat * DUST_LOCKUP_MULTIPLE / 2,
            "{}:{}: Boltz would lock {predicted_sat} sat, less than twice the {dust_sat} sat sent first",
            spec.scenario.name(),
            spec.chain.name()
        );
        Ok(planned)
    }

    /// What the test wallet pays on chain: to the lockup address, or to our
    /// own address under a magic routing hint.
    fn funded_sat(&self) -> u64 {
        let scenario = self.spec.scenario;
        match &self.pair {
            Pair::Reverse(pair) if scenario == Scenario::ReverseMrh => {
                direct_sat(self.predicted_sat, &pair.fees)
            }
            Pair::Reverse(_) if scenario == Scenario::ReverseDustFirst => {
                self.spec.chain.dust_sat()
            }
            Pair::Reverse(_) => 0,
            Pair::Submarine(_) => scenario.lockup_sat(self.predicted_sat),
        }
    }

    /// The most that can leave the node.
    fn outbound_msat(&self) -> u64 {
        if self.spec.scenario.pays_invoice() {
            self.amount_sat * 1_000 + routing_fee_limit_msat(self.amount_sat)
        } else {
            0
        }
    }

    /// What Boltz has to be able to send to the node. Nothing for a swap
    /// made to fail.
    fn inbound_msat(&self) -> u64 {
        let scenario = self.spec.scenario;
        if !scenario.is_reverse() && !scenario.refunds() && scenario.creates_swap() {
            self.amount_sat * 1_000
        } else {
            0
        }
    }

    fn describe(&self) -> String {
        let (minimal, maximal) = self.pair.limits();
        let amounts = match &self.pair {
            Pair::Reverse(_) if self.spec.scenario == Scenario::ReverseMrh => format!(
                "invoice {} sat stays unpaid, wallet pays {} sat directly to our own address, Boltz would lock {} sat",
                self.amount_sat,
                self.funded_sat(),
                self.predicted_sat
            ),
            Pair::Reverse(_) if self.spec.scenario == Scenario::ReverseDustFirst => format!(
                "wallet first sends {} sat to the lockup address and waits for its confirmation, then node pays {} sat plus at most {} in routing fees, Boltz would lock {} sat. KNOWN LOSS: the {} sat stay at the lockup address, ours with the preimage until the timeout and Boltz's after",
                self.funded_sat(),
                self.amount_sat,
                sat_text(i128::from(routing_fee_limit_msat(self.amount_sat))),
                self.predicted_sat,
                self.funded_sat()
            ),
            Pair::Reverse(_) => format!(
                "node pays {} sat plus at most {} in routing fees, Boltz would lock {} sat",
                self.amount_sat,
                sat_text(i128::from(routing_fee_limit_msat(self.amount_sat))),
                self.predicted_sat
            ),
            Pair::Submarine(_) if !self.spec.scenario.creates_swap() => format!(
                "node invoice {} sat that expires after {}s, offered to SubmarineSwap::create {}s later; it has to fail before Boltz sees it. Nothing is created or paid",
                self.amount_sat,
                EXPIRED_INVOICE_EXPIRY.as_secs(),
                EXPIRED_FOR.as_secs()
            ),
            Pair::Submarine(pair) => format!(
                "invoice {} sat, Boltz would ask for {} sat, wallet pays {} sat; Boltz takes up to {} sat unconfirmed",
                self.amount_sat,
                self.predicted_sat,
                self.funded_sat(),
                pair.limits.maximal_zero_conf
            ),
        };
        format!(
            "{:<24} {:<7} {amounts} ({}; limits {minimal}..={maximal})",
            self.spec.scenario.name(),
            self.spec.chain.name(),
            self.pair.charges()
        )
    }
}

/// What Boltz announces to a payer of the magic routing hint: the amount it
/// would lock, less what it estimates a claim to cost.
fn direct_sat(onchain_sat: u64, fees: &ReverseFees) -> u64 {
    onchain_sat.saturating_sub(fees.miner_fees.claim)
}

/// The larger of 0.5% of the invoice and 50 sat.
fn routing_fee_limit_msat(invoice_sat: u64) -> u64 {
    (invoice_sat * 5).max(MIN_ROUTING_FEE_LIMIT_MSAT)
}

/// What the node and the test wallet can pay and receive now.
#[derive(Clone, Copy, Debug, Default)]
struct Capacity {
    spendable_msat: u64,
    receivable_msat: u64,
    bitcoin_sat: u64,
    liquid_sat: u64,
}

impl Capacity {
    fn of(channels: &[Channel], btc: &BtcWallet, lbtc: &LbtcWallet) -> Result<Self> {
        let usable = || channels.iter().filter(|channel| channel.usable());
        Ok(Self {
            spendable_msat: usable().map(|channel| channel.spendable_msat).sum(),
            receivable_msat: usable().map(|channel| channel.receivable_msat).sum(),
            bitcoin_sat: btc.spendable_sat(),
            liquid_sat: lbtc.balance_sat()?,
        })
    }

    /// What is missing to run all of `planned` at once. Outbound paid by one
    /// swap is not counted as inbound for another of the same run.
    fn shortages(&self, planned: &[Planned]) -> Vec<String> {
        let outbound: u64 = planned.iter().map(Planned::outbound_msat).sum();
        let inbound: u64 = planned.iter().map(Planned::inbound_msat).sum();
        let mut missing = Vec::new();
        if outbound > self.spendable_msat {
            missing.push(format!(
                "The node has to pay up to {} and can spend {}",
                sat_text(i128::from(outbound)),
                sat_text(i128::from(self.spendable_msat))
            ));
        }
        if inbound > self.receivable_msat {
            missing.push(format!(
                "The node has to receive {} and can receive {}: run reverse swaps first",
                sat_text(i128::from(inbound)),
                sat_text(i128::from(self.receivable_msat))
            ));
        }
        for (chain, available, reserve) in [
            (
                OnChain::Bitcoin,
                self.bitcoin_sat,
                BITCOIN_LOCKUP_FEE_RESERVE_SAT,
            ),
            (
                OnChain::Liquid,
                self.liquid_sat,
                LIQUID_LOCKUP_FEE_RESERVE_SAT,
            ),
        ] {
            let needed = lockup_total_sat(planned, chain);
            if needed > 0 && needed + reserve > available {
                missing.push(format!(
                    "The {} lockups need {needed} sat plus {reserve} sat kept for the fee, the test wallet has {available} sat",
                    chain.name()
                ));
            }
        }
        missing
    }
}

fn lockup_total_sat(planned: &[Planned], chain: OnChain) -> u64 {
    planned
        .iter()
        .filter(|planned| planned.spec.chain == chain)
        .map(Planned::funded_sat)
        .sum()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "kebab-case")]
enum Agreement {
    Reverse {
        response: CreateReverseResponse,
        fees: ReverseFees,
    },
    Submarine {
        response: CreateSubmarineResponse,
        fees: SubmarineFees,
    },
}

impl Agreement {
    fn onchain_sat(&self) -> u64 {
        match self {
            Self::Reverse { response, .. } => response.onchain_amount,
            Self::Submarine { response, .. } => response.expected_amount,
        }
    }

    /// Height from which the user's lockup can be refunded without Boltz.
    fn timeout_height(&self) -> Result<u32> {
        match self {
            Self::Reverse { response, .. } => Ok(response.timeout_block_height),
            Self::Submarine { response, .. } => u32::try_from(response.timeout_block_height)
                .context("The lockup timeout is out of range"),
        }
    }

    fn lockup_address(&self) -> &str {
        match self {
            Self::Reverse { response, .. } => &response.lockup_address,
            Self::Submarine { response, .. } => &response.address,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Outpoint {
    txid: String,
    vout: u32,
}

/// The wallet's lockup transaction, or its direct payment under a magic
/// routing hint. It can pay several swaps, which share its fee.
#[derive(Serialize, Deserialize, Clone, Debug)]
struct Funding {
    amount_sat: u64,
    position: u64,
    lockups: u64,
    txid: Option<String>,
    tx_fee_sat: Option<u64>,
    /// The signed transaction, stored before it is sent.
    hex: Option<String>,
    broadcast: bool,
}

impl Funding {
    fn fee_share_sat(&self) -> Option<u64> {
        self.tx_fee_sat
            .map(|fee_sat| fee_share_sat(fee_sat, self.lockups, self.position))
    }
}

/// What the node paid for a reverse swap.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
struct NodePaid {
    amount_msat: u64,
    sent_msat: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Record {
    id: String,
    scenario: Scenario,
    chain: OnChain,
    key_index: u64,
    invoice_sat: u64,
    invoice: String,
    payment_hash: String,
    /// What the pair's fees give for the amount on chain, worked out before
    /// the swap was created.
    predicted_sat: u64,
    agreement: Agreement,
    /// Where a claim, a refund or a direct payment pays.
    destination: String,
    funding: Option<Funding>,
    lockup: Option<Outpoint>,
    /// The test wallet's output at the lockup address of a dust-first swap,
    /// as our own chain source lists it.
    #[serde(default)]
    dust: Option<Outpoint>,
    /// Whether Boltz's unconfirmed lockup was refused with
    /// `LockupNotConfirmed` next to the confirmed dust, and taken under the
    /// zero-conf option instead of the dust.
    #[serde(default)]
    unconfirmed_refused: Option<bool>,
    /// Boltz's lockup, or the direct payment, as verified on our own chain
    /// source.
    verified_sat: Option<u64>,
    claimed_unconfirmed: Option<bool>,
    end: Option<End>,
    node_paid: Option<NodePaid>,
    payment_error: Option<String>,
    node_received_msat: Option<u64>,
    zero_conf_rejected: Option<bool>,
    /// Whether the user's lockup was confirmed when Boltz acted on it.
    accepted_confirmed: Option<bool>,
    cosigned: bool,
    last_status: String,
    /// What did not go as the scenario demands, although the money is safe.
    problems: Vec<String>,
    error: Option<String>,
    /// How the swap ended. A record without it is driven on by `resume`.
    closed: Option<String>,
    /// When each step and each Boltz status was first seen, in Unix seconds.
    timeline: Vec<(String, u64)>,
}

impl Tracked for Record {
    fn id(&self) -> &str {
        &self.id
    }

    fn label(&self) -> String {
        format!("{}:{}", self.scenario.name(), self.chain.name())
    }

    fn save(&self, env: &Env) -> Result<()> {
        store(&env.vault.lightning_swap_path(&self.id)?, self)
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

    fn observe(&mut self, state: &GetSwapResponse) {
        if state.zero_conf_rejected.is_some() {
            self.zero_conf_rejected = state.zero_conf_rejected;
        }
    }

    async fn follow(&mut self, env: &Env) {
        follow_lockup(env, self).await;
    }
}

impl Fundable for Record {
    fn pays_lockup(&self) -> bool {
        self.funding.is_some()
    }

    fn lockup_chain(&self) -> Chain {
        self.chain.chain()
    }

    fn lockup_output(&self) -> (String, u64) {
        let address = if self.scenario == Scenario::ReverseMrh {
            &self.destination
        } else {
            self.agreement.lockup_address()
        };
        (
            address.to_string(),
            self.funding
                .as_ref()
                .map_or(0, |funding| funding.amount_sat),
        )
    }

    /// An address of our own is handed out again by a later run as long as
    /// nothing was paid to it.
    fn lockup_address_is_unique(&self) -> bool {
        self.scenario != Scenario::ReverseMrh
    }

    fn ended(&self) -> bool {
        self.closed.is_some()
    }

    fn lockup_txid(&self) -> Option<&str> {
        self.funding.as_ref()?.txid.as_deref()
    }

    fn unsent_lockup_tx(&self) -> Option<&str> {
        self.funding
            .as_ref()
            .filter(|funding| !funding.broadcast)?
            .hex
            .as_deref()
    }

    fn set_lockup_tx(&mut self, tx: Option<&SignedTx>, position: u64, lockups: u64) {
        if let Some(funding) = self.funding.as_mut() {
            funding.txid = tx.map(|tx| tx.txid.clone());
            funding.tx_fee_sat = tx.map(|tx| tx.fee_sat);
            funding.hex = tx.map(|tx| tx.hex.clone());
            funding.broadcast = false;
            funding.position = position;
            funding.lockups = lockups;
        }
    }

    fn set_lockup_sent(&mut self) {
        if let Some(funding) = self.funding.as_mut() {
            funding.broadcast = true;
        }
    }

    fn set_lockup_found(&mut self, txid: String, fee_sat: u64) {
        if let Some(funding) = self.funding.as_mut() {
            funding.txid = Some(txid);
            funding.tx_fee_sat = Some(fee_sat);
            funding.broadcast = true;
        }
    }

    fn payout_chain(&self) -> Chain {
        self.chain.chain()
    }

    fn end_found(&mut self) {}
}

impl Record {
    fn funded_sat(&self) -> Option<u64> {
        self.funding
            .as_ref()
            .filter(|funding| funding.broadcast)
            .map(|funding| funding.amount_sat)
    }

    /// Whether the confirmation of the lockup still has to be watched on our
    /// own chain source, because Boltz's status does not always tell it.
    fn follows_lockup(&self) -> bool {
        self.marked("lockup_confirmed").is_none()
            && if self.scenario.is_reverse() {
                self.scenario == Scenario::ReverseZeroconf && self.end_broadcast()
            } else {
                self.funded_sat().is_some()
            }
    }

    /// The moment the user's side is under way, which times count from.
    fn start_event(&self) -> &'static str {
        if self.scenario.pays_invoice() {
            "paying"
        } else {
            "funded"
        }
    }

    fn zero_conf_text(&self) -> String {
        match &self.agreement {
            Agreement::Reverse { .. } if self.scenario == Scenario::ReverseMrh => {
                "nothing to claim, the address is paid directly".to_string()
            }
            Agreement::Reverse { .. } => match self.claimed_unconfirmed {
                Some(true) => "claimed while Boltz's lockup was unconfirmed",
                Some(false) => "claimed once Boltz's lockup had confirmed",
                None if self.end.is_some() => {
                    "NOT PROVEN, the lockup could not be told unconfirmed"
                }
                None => "not claimed",
            }
            .to_string(),
            Agreement::Submarine { response, .. } => {
                let offered = if response.accept_zero_conf {
                    "Boltz offered zero-conf"
                } else {
                    "Boltz did not offer zero-conf"
                };
                let happened = match (self.zero_conf_rejected, self.accepted_confirmed) {
                    (Some(true), _) => "rejected our lockup while unconfirmed",
                    (_, Some(true)) => "acted once our lockup had confirmed",
                    (_, Some(false)) => "acted on our unconfirmed lockup",
                    (_, None) => "never acted on our lockup",
                };
                format!("{offered}, {happened}")
            }
        }
    }
}

/// Plans `specs`, and with `execute` creates the swaps, pays the on-chain
/// lockups in one transaction per chain and drives everything at once. With
/// `ws_check` the swaps are watched on Boltz's websocket as well.
pub async fn run(
    env: &Env,
    node: &Node,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
    specs: &[Spec],
    execute: bool,
    ws_check: bool,
) -> Result<()> {
    let reverse = when_indexed(POLL, async || env.boltz.get_reverse_pairs().await).await?;
    let submarine = when_indexed(POLL, async || env.boltz.get_submarine_pairs().await).await?;
    let planned = specs
        .iter()
        .map(|spec| {
            let pair = Pair::of(*spec, &reverse, &submarine)?;
            Planned::new(*spec, pair, env.least_spendable_sat(spec.chain.chain()))
        })
        .collect::<Result<Vec<_>>>()?;
    let channels = node.channels().await?;
    let capacity = Capacity::of(&channels, btc, lbtc)?;

    for swap in &planned {
        println!("{}", swap.describe());
    }
    print_capacity(&planned, &channels, &capacity);
    let missing = capacity.shortages(&planned);
    ensure!(missing.is_empty(), "Refused: {}", missing.join(". "));
    if ws_check {
        println!("Websocket check: every swap is subscribed on Boltz's websocket and checked against the status requests.");
    }
    if !execute {
        println!("Plan only: nothing was created or paid. Add --execute to run it.");
        return Ok(());
    }

    let key_floor = env.key_floor().await?;
    let (refusals, planned): (Vec<_>, Vec<_>) = planned
        .into_iter()
        .partition(|swap| !swap.spec.scenario.creates_swap());
    let mut refusals_failed = 0;
    for swap in &refusals {
        let label = format!("{}:{}", swap.spec.scenario.name(), swap.spec.chain.name());
        match expired_invoice_refused(env, node, swap, key_floor).await {
            Ok(()) => println!("[{}] {label} | Done", clock()),
            Err(error) => {
                refusals_failed += 1;
                println!("[{}] {label} | FAILED: {error:#}", clock());
            }
        }
    }
    let mut flows = Vec::new();
    for swap in &planned {
        flows.push(create(env, node, swap, key_floor, btc, lbtc).await?);
    }
    let ids: Vec<String> = flows.iter().map(|flow| flow.record.id.clone()).collect();
    if ws_check && ids.is_empty() {
        println!("Websocket check: no swap was created, so the websocket was not checked.");
    }
    let observer = match ws_check && !ids.is_empty() {
        true => {
            let mut observer = Observer::start(&env.boltz).await;
            observer.subscribe(&ids).await;
            Some(observer)
        }
        false => None,
    };
    for chain in [OnChain::Bitcoin, OnChain::Liquid] {
        let records = flows
            .iter_mut()
            .map(|flow| &mut flow.record)
            .filter(|record| record.chain == chain && record.pays_lockup())
            .collect();
        fund(env, chain.chain(), records, false, btc, lbtc).await;
    }
    let (ready, unpaid): (Vec<_>, Vec<_>) = flows
        .into_iter()
        .partition(|flow| !flow.record.pays_lockup() || flow.record.funded_sat().is_some());
    let driven = drive_all(env, node, ready, unpaid.len() + refusals_failed);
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

/// Has our node make an invoice that expires within seconds, and asks
/// `SubmarineSwap::create` for a swap paying it once it has expired. The
/// library has to refuse it with its own expiry error, which is also the
/// error of the check on Boltz's response; so Boltz's restore endpoint has to
/// show that no swap with that invoice or that key exists. Nothing is paid.
async fn expired_invoice_refused(
    env: &Env,
    node: &Node,
    planned: &Planned,
    key_floor: u64,
) -> Result<()> {
    let Pair::Submarine(pair) = &planned.pair else {
        bail!("Only a submarine swap pays an invoice of the node");
    };
    let key_index = env.vault.take_key_index(key_floor)?;
    let (_, public_key) = env.keys(key_index)?;
    let invoice = node
        .new_invoice(
            planned.amount_sat,
            &format!("boltz-mainnet-{key_index}"),
            EXPIRED_INVOICE_EXPIRY,
        )
        .await?;
    let expires_at = bolt11_expires_at(&invoice.bolt11)?;
    let offer_at = expires_at + EXPIRED_FOR.as_secs();
    tokio::time::sleep(Duration::from_secs(offer_at.saturating_sub(now()))).await;
    ensure!(
        decode_bolt11(&invoice.bolt11)?.would_expire(Duration::from_secs(now())),
        "The node's invoice has not expired"
    );
    println!(
        "[{}] Key {key_index}: offering an invoice that expired {}s ago",
        clock(),
        now().saturating_sub(expires_at)
    );
    let request = CreateSubmarineRequest {
        from: planned.spec.chain.chain().to_string(),
        to: "BTC".to_string(),
        invoice: invoice.bolt11.clone(),
        refund_public_key: public_key,
        pair_hash: Some(pair.hash.clone()),
        referral_id: None,
        webhook: None,
    };
    let created = SubmarineSwap::create(&env.boltz, &env.chain_client, request, &pair.fees)
        .await
        .map(|swap| swap.id().to_string());
    let mut problems: Vec<String> = expired_refusal_problem(&created).into_iter().collect();
    let entries = env.restore_entries().await?;
    ensure!(
        restore_covers(&entries, key_index),
        "NOT PROVEN: Boltz's restore scan cannot reach key {key_index}, as no swap it returns sits within {RESTORE_GAP} keys below it"
    );
    problems.extend(seen_by_boltz(&entries, &invoice.bolt11, key_index));
    match node.invoice(&invoice.payment_hash).await? {
        Some(state) if state.status == "paid" => {
            problems.push("the node's expired invoice is paid".to_string())
        }
        Some(_) => {}
        None => problems.push("the node no longer knows its invoice".to_string()),
    }
    ensure!(problems.is_empty(), "{}", problems.join("; "));
    println!(
        "[{}] Key {key_index}: refused with Protocol(\"{EXPIRED_INVOICE_ERROR}\"); none of the {} swaps Boltz restores carries the invoice or the key; nothing paid",
        clock(),
        entries.len()
    );
    Ok(())
}

/// When an invoice expires, in Unix seconds.
fn bolt11_expires_at(invoice: &str) -> Result<u64> {
    let invoice = decode_bolt11(invoice)?;
    Ok((invoice.duration_since_epoch() + invoice.expiry_time()).as_secs())
}

/// What is wrong with the answer of `SubmarineSwap::create` to an expired
/// invoice: anything but the library's own expiry error.
fn expired_refusal_problem(created: &Result<String, Error>) -> Option<String> {
    match created {
        Err(Error::Protocol(message)) if message == EXPIRED_INVOICE_ERROR => None,
        Err(Error::HTTPStatusNotSuccess(status, body)) => Some(format!(
            "Boltz was asked and answered {status}: {body}; the library has to refuse before"
        )),
        Err(error) => Some(format!(
            "refused with {error:?}, not Protocol(\"{EXPIRED_INVOICE_ERROR}\")"
        )),
        Ok(id) => Some(format!(
            "created swap {id} for an expired invoice; nothing was paid to it"
        )),
    }
}

/// The swaps of Boltz's restore endpoint that carry `invoice` or were made
/// with the key at `key_index`.
/// Whether Boltz's restore scan reaches `key_index`. It scans the keys in
/// blocks of [`RESTORE_GAP`] and stops at the first block without a swap, so it
/// always scans the block after the one of the highest key it returns.
fn restore_covers(entries: &[SwapRestoreResponse], key_index: u64) -> bool {
    entries
        .iter()
        .flat_map(|entry| {
            [
                entry
                    .refund_details
                    .as_ref()
                    .map(|details| details.key_index),
                entry
                    .claim_details
                    .as_ref()
                    .map(|details| details.key_index),
            ]
        })
        .flatten()
        .map(u64::from)
        .max()
        .is_some_and(|highest| key_index < highest.saturating_add(u64::from(RESTORE_GAP)))
}

fn seen_by_boltz(entries: &[SwapRestoreResponse], invoice: &str, key_index: u64) -> Vec<String> {
    entries
        .iter()
        .filter_map(|entry| {
            let keys = [
                entry
                    .refund_details
                    .as_ref()
                    .map(|details| details.key_index),
                entry
                    .claim_details
                    .as_ref()
                    .map(|details| details.key_index),
            ];
            let same_key = keys
                .into_iter()
                .flatten()
                .any(|index| u64::from(index) == key_index);
            let same_invoice = entry.invoice.as_deref() == Some(invoice);
            (same_key || same_invoice).then(|| {
                format!(
                    "Boltz has swap {} with {}",
                    entry.id,
                    if same_invoice {
                        "the expired invoice".to_string()
                    } else {
                        format!("key index {key_index}")
                    }
                )
            })
        })
        .collect()
}

fn print_capacity(planned: &[Planned], channels: &[Channel], capacity: &Capacity) {
    let outbound: u64 = planned.iter().map(Planned::outbound_msat).sum();
    let inbound: u64 = planned.iter().map(Planned::inbound_msat).sum();
    println!(
        "Node: pays at most {} of {} spendable, receives {} of {} receivable.",
        sat_text(i128::from(outbound)),
        sat_text(i128::from(capacity.spendable_msat)),
        sat_text(i128::from(inbound)),
        sat_text(i128::from(capacity.receivable_msat))
    );
    for channel in channels.iter().filter(|channel| !channel.usable()) {
        println!(
            "  a channel is not usable: {}, peer {}",
            channel.state,
            if channel.peer_connected {
                "connected"
            } else {
                "not connected"
            }
        );
    }
    println!(
        "Wallet: lockups take {} of {} sat bitcoin and {} of {} sat L-BTC, plus the fees.",
        lockup_total_sat(planned, OnChain::Bitcoin),
        capacity.bitcoin_sat,
        lockup_total_sat(planned, OnChain::Liquid),
        capacity.liquid_sat
    );
}

enum Handle {
    Reverse(ReverseSwap),
    Submarine(SubmarineSwap),
}

struct Flow {
    record: Record,
    /// The handle of a swap this process created. `None` for one resumed
    /// from its record.
    created: Option<Handle>,
    /// Unblinds a direct payment to our own address. Never stored.
    blinding_key: Option<SecretKey>,
}

/// The key that unblinds the direct payment of a swap with a magic routing
/// hint. `None` for any other swap.
fn direct_blinding_key(record: &Record, lbtc: &LbtcWallet) -> Result<Option<SecretKey>> {
    (record.scenario == Scenario::ReverseMrh)
        .then(|| lbtc.blinding_key(&record.destination))
        .transpose()
}

/// The BOLT11 invoice of our node, or the BOLT12 invoice Boltz fetched for a
/// new offer of it and the library found to answer that offer. With its
/// payment hash.
async fn submarine_invoice(
    env: &Env,
    node: &Node,
    planned: &Planned,
    key_index: u64,
) -> Result<(String, String)> {
    let label = format!("boltz-mainnet-{key_index}");
    if planned.spec.scenario != Scenario::SubmarineBolt12 {
        let invoice = node
            .new_invoice(planned.amount_sat, &label, INVOICE_EXPIRY)
            .await?;
        if let (Scenario::Submarine, Some(reason)) = (planned.spec.scenario, invoice.unpayable()) {
            bail!("The node's invoice cannot be paid: {reason}");
        }
        return Ok((invoice.bolt11, invoice.payment_hash));
    }
    let expires_at = now() + INVOICE_EXPIRY.as_secs();
    let offer = node
        .new_offer(
            planned.amount_sat,
            &format!("swap test {key_index}"),
            expires_at,
        )
        .await?;
    let fetched = when_indexed(POLL, async || {
        let request = GetBolt12FetchRequest {
            offer: offer.clone(),
            amount: planned.amount_sat,
            note: None,
        };
        env.boltz
            .get_bolt12_invoice(request, Network::Mainnet)
            .await
    })
    .await
    .context("Boltz fetched no valid invoice for the node's offer")?;
    let payment_hash = parse_bolt12_invoice(&fetched.invoice)
        .map_err(lib)?
        .payment_hash()
        .to_string();
    Ok((fetched.invoice, payment_hash))
}

/// What the magic routing hint of `invoice` asks a payer to pay to
/// `address`, our own, as the library verifies it.
async fn hinted_sat(env: &Env, invoice: &str, address: &str) -> Result<u64> {
    let hint = when_indexed(POLL, async || {
        check_for_mrh(&env.boltz, invoice, LIQUID).await
    })
    .await?;
    let (hinted, amount) = hint.context("The invoice carries no magic routing hint")?;
    ensure!(
        hinted == address,
        "The magic routing hint names an address that is not the one of the swap"
    );
    Ok(amount.to_sat())
}

/// Creates one swap through its handle, which validates Boltz's response,
/// and stores its record before anything is paid.
async fn create(
    env: &Env,
    node: &Node,
    planned: &Planned,
    key_floor: u64,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
) -> Result<Flow> {
    let spec = planned.spec;
    let key_index = env.vault.take_key_index(key_floor)?;
    let (keys, public_key) = env.keys(key_index)?;
    let chain = spec.chain.chain().to_string();
    let destination = match spec.chain {
        OnChain::Bitcoin => btc.new_address(),
        OnChain::Liquid => lbtc.new_address()?,
    };
    let hinted = spec.scenario == Scenario::ReverseMrh;
    let (handle, agreement, invoice, payment_hash) = match &planned.pair {
        Pair::Reverse(pair) => {
            let preimage = Preimage::from_swap_key(&keys);
            let signature = hinted
                .then(|| sign_address(&destination, &keys))
                .transpose()
                .map_err(lib)?;
            let request = CreateReverseRequest {
                from: "BTC".to_string(),
                to: chain,
                claim_public_key: public_key,
                invoice: None,
                invoice_amount: Some(planned.amount_sat),
                preimage_hash: Some(preimage.sha256),
                description: None,
                description_hash: None,
                address: hinted.then(|| destination.clone()),
                address_signature: signature.map(|signature| signature.to_string()),
                referral_id: None,
                webhook: None,
            };
            let swap = ReverseSwap::create(
                &env.boltz,
                &env.chain_client,
                request,
                &pair.fees,
                &preimage,
            )
            .await
            .map_err(lib)?;
            let response = swap
                .response()
                .context("A created swap carries its response")?
                .clone();
            let invoice = swap
                .invoice()
                .context("A created reverse swap carries its invoice")?
                .to_string();
            let agreement = Agreement::Reverse {
                response,
                fees: pair.fees.clone(),
            };
            (
                Handle::Reverse(swap),
                agreement,
                invoice,
                preimage.sha256.to_string(),
            )
        }
        Pair::Submarine(pair) => {
            let (invoice, payment_hash) = submarine_invoice(env, node, planned, key_index).await?;
            let request = CreateSubmarineRequest {
                from: chain,
                to: "BTC".to_string(),
                invoice: invoice.clone(),
                refund_public_key: public_key,
                pair_hash: Some(pair.hash.clone()),
                referral_id: None,
                webhook: None,
            };
            let swap = SubmarineSwap::create(&env.boltz, &env.chain_client, request, &pair.fees)
                .await
                .map_err(lib)?;
            let response = swap
                .response()
                .context("A created swap carries its response")?
                .clone();
            let agreement = Agreement::Submarine {
                response,
                fees: pair.fees.clone(),
            };
            (Handle::Submarine(swap), agreement, invoice, payment_hash)
        }
    };
    let funded_sat = match &agreement {
        Agreement::Reverse { .. } if hinted => hinted_sat(env, &invoice, &destination).await?,
        Agreement::Reverse { .. } if spec.scenario == Scenario::ReverseDustFirst => {
            spec.chain.dust_sat()
        }
        Agreement::Reverse { .. } => 0,
        Agreement::Submarine { response, .. } => spec.scenario.lockup_sat(response.expected_amount),
    };
    let id = match &handle {
        Handle::Reverse(swap) => swap.id(),
        Handle::Submarine(swap) => swap.id(),
    };
    let mut record = Record {
        id: id.to_string(),
        scenario: spec.scenario,
        chain: spec.chain,
        key_index,
        invoice_sat: planned.amount_sat,
        invoice,
        payment_hash,
        predicted_sat: planned.predicted_sat,
        agreement,
        destination,
        funding: spec.scenario.pays_onchain().then_some(Funding {
            amount_sat: funded_sat,
            position: 0,
            lockups: 1,
            txid: None,
            tx_fee_sat: None,
            hex: None,
            broadcast: false,
        }),
        lockup: None,
        dust: None,
        unconfirmed_refused: None,
        verified_sat: None,
        claimed_unconfirmed: None,
        end: None,
        node_paid: None,
        payment_error: None,
        node_received_msat: None,
        zero_conf_rejected: None,
        accepted_confirmed: None,
        cosigned: false,
        last_status: String::new(),
        problems: Vec::new(),
        error: None,
        closed: None,
        timeline: Vec::new(),
    };
    record.mark("created");
    store_new(&env.vault.lightning_swap_path(&record.id)?, &record)?;
    say(
        &record,
        &format!(
            "Created with key {key_index}: invoice {} sat, on chain {} sat agreed, {} predicted",
            record.invoice_sat,
            record.agreement.onchain_sat(),
            record.predicted_sat
        ),
    );
    let (agreed_sat, predicted_sat) = (record.agreement.onchain_sat(), record.predicted_sat);
    if agreed_sat != predicted_sat {
        record.problem(format!(
            "Boltz agreed {agreed_sat} sat, the pair's fees give {predicted_sat}"
        ));
        record.save(env)?;
    }
    if let Some(problem) = hint_problem(&record) {
        record.problem(problem);
        record.save(env)?;
    }
    let dust_sat = record
        .funding
        .as_ref()
        .map_or(0, |funding| funding.amount_sat);
    ensure!(
        record.scenario != Scenario::ReverseDustFirst || agreed_sat >= 2 * dust_sat,
        "Boltz agreed {agreed_sat} sat, less than twice the {dust_sat} sat to send first; nothing is paid"
    );
    Ok(Flow {
        blinding_key: direct_blinding_key(&record, lbtc)?,
        record,
        created: Some(handle),
    })
}

/// What is wrong with the amount the magic routing hint asks for.
fn hint_problem(record: &Record) -> Option<String> {
    if record.scenario != Scenario::ReverseMrh {
        return None;
    }
    let Agreement::Reverse { response, fees } = &record.agreement else {
        return None;
    };
    let hinted_sat = record.funding.as_ref()?.amount_sat;
    let due_sat = direct_sat(response.onchain_amount, fees);
    (hinted_sat != due_sat).then(|| {
        format!(
            "The magic routing hint asks for {hinted_sat} sat, the swap less the pair's claim fee gives {due_sat}"
        )
    })
}

/// Picks up every swap that has not ended. Nothing new is paid: a reverse
/// swap whose payment never left the node is not paid now, and a lockup
/// transaction already signed is only sent again.
pub async fn resume(
    env: &Env,
    node: &Node,
    btc: &BtcWallet,
    lbtc: &LbtcWallet,
    only: &[String],
) -> Result<()> {
    let (open, failed) = ready_to_drive(env, records(env)?, only, btc, lbtc).await;
    if open.is_empty() && failed == 0 {
        println!("No open Lightning swaps to drive.");
        return Ok(());
    }
    let flows = open
        .into_iter()
        .map(|record| {
            Ok(Flow {
                blinding_key: direct_blinding_key(&record, lbtc)?,
                record,
                created: None,
            })
        })
        .collect::<Result<_>>()?;
    drive_all(env, node, flows, failed)
}

fn records(env: &Env) -> Result<Vec<Record>> {
    Ok(load_all(env.vault.lightning_swap_files()?))
}

/// Drives every flow on a thread of its own: the Electrum clients block, and
/// one slow answer must not delay the zero-conf claim of another swap.
fn drive_all(env: &Env, node: &Node, flows: Vec<Flow>, failed_before: usize) -> Result<()> {
    let runtime = tokio::runtime::Handle::current();
    let driven = flows.len();
    let failed = failed_before
        + tokio::task::block_in_place(|| {
            std::thread::scope(|scope| {
                let threads: Vec<_> = flows
                    .into_iter()
                    .map(|flow| scope.spawn(|| runtime.block_on(drive(env, node, flow))))
                    .collect();
                threads
                    .into_iter()
                    .map(|thread| thread.join().unwrap_or(false))
                    .filter(|succeeded| !succeeded)
                    .count()
            })
        });
    println!("[{}] {driven} swap(s) driven, {failed} failed.", clock());
    ensure!(failed == 0, "{failed} swap(s) failed");
    Ok(())
}

async fn drive(env: &Env, node: &Node, flow: Flow) -> bool {
    let Flow {
        mut record,
        created,
        blinding_key,
    } = flow;
    record.error = None;
    let result = if record.scenario.is_reverse() {
        let created = match created {
            Some(Handle::Reverse(swap)) => Some(swap),
            _ => None,
        };
        if record.scenario == Scenario::ReverseMrh {
            drive_direct(env, node, &mut record, created, blinding_key).await
        } else {
            drive_reverse(env, node, &mut record, created).await
        }
    } else {
        let created = match created {
            Some(Handle::Submarine(swap)) => Some(swap),
            _ => None,
        };
        drive_submarine(env, node, &mut record, created).await
    };
    match result {
        Ok(()) if record.problems.is_empty() => say(&record, "Done"),
        Ok(()) => say(&record, &format!("FAILED: {}", record.problems.join("; "))),
        Err(error) => {
            say(&record, &format!("FAILED: {error:#}"));
            record.error = Some(format!("{error:#}"));
        }
    }
    record.keep(env);
    record.error.is_none() && record.problems.is_empty()
}

/// Notes when our own chain source first sees the lockup and when it is
/// confirmed, and whether it was confirmed when Boltz acted on it.
async fn follow_lockup(env: &Env, record: &mut Record) {
    let mut current = true;
    if record.follows_lockup() {
        let address = record.agreement.lockup_address().to_string();
        match lockup_state(env, record.chain, &address, record.lockup.as_ref()).await {
            Ok(Some((outpoint, confirmed))) => {
                let known = record.lockup.is_some();
                record.lockup = Some(outpoint);
                record.mark("lockup_seen");
                if confirmed {
                    record.mark("lockup_confirmed");
                    say(record, "Our own chain source has the lockup confirmed");
                }
                if confirmed || !known {
                    record.keep(env);
                }
            }
            Ok(None) => current = false,
            Err(_) => current = false,
        }
    }
    if !record.scenario.is_reverse()
        && record.accepted_confirmed.is_none()
        && LOCKUP_ACCEPTED.contains(&record.last_status.as_str())
    {
        let confirmed = record.marked("transaction.confirmed").is_some()
            || record.marked("lockup_confirmed").is_some();
        if confirmed || current {
            record.accepted_confirmed = Some(confirmed);
            let text = record.zero_conf_text();
            say(record, &text);
            record.keep(env);
        }
    }
}

/// The lockup at `address` on our own chain source, and whether it is in a
/// block. `known` is the lockup as seen before, which may be spent by now.
async fn lockup_state(
    env: &Env,
    chain: OnChain,
    address: &str,
    known: Option<&Outpoint>,
) -> Result<Option<(Outpoint, bool)>> {
    match chain {
        OnChain::Bitcoin => {
            let client = env
                .chain_client
                .bitcoin_client()
                .context("No bitcoin client")?;
            let address =
                bitcoin::Address::from_str(address)?.require_network(bitcoin::Network::Bitcoin)?;
            let outpoint = |utxos: Vec<(bitcoin::OutPoint, bitcoin::TxOut)>| {
                utxos.first().map(|(outpoint, _)| Outpoint {
                    txid: outpoint.txid.to_string(),
                    vout: outpoint.vout,
                })
            };
            let confirmed = client
                .get_confirmed_address_utxos(&address)
                .await
                .map_err(lib)?;
            if let Some(outpoint) = outpoint(confirmed) {
                return Ok(Some((outpoint, true)));
            }
            let all = client.get_address_utxos(&address).await.map_err(lib)?;
            if let Some(outpoint) = outpoint(all) {
                return Ok(Some((outpoint, false)));
            }
            // Only a confirmed spend takes an output off the list, and it
            // confirms the output with it.
            let Some(known) = known else {
                return Ok(None);
            };
            client
                .get_tx(bitcoin::Txid::from_str(&known.txid)?)
                .await
                .map_err(lib)?;
            Ok(Some((known.clone(), true)))
        }
        OnChain::Liquid => {
            let client = env
                .chain_client
                .liquid_client()
                .context("No Liquid client")?;
            let address = elements::Address::from_str(address)?;
            let outpoint = match known {
                Some(known) => {
                    elements::OutPoint::new(elements::Txid::from_str(&known.txid)?, known.vout)
                }
                None => {
                    let all = client.get_address_utxos(&address).await.map_err(lib)?;
                    let Some((outpoint, _)) = all.first() else {
                        return Ok(None);
                    };
                    *outpoint
                }
            };
            let status = client
                .get_lockup_status(&address, outpoint)
                .await
                .map_err(lib)?;
            Ok(Some((
                Outpoint {
                    txid: outpoint.txid.to_string(),
                    vout: outpoint.vout,
                },
                status != boltz_client::network::LockupStatus::Unconfirmed,
            )))
        }
    }
}

/// Waits for the confirmation of a lockup the swap did not have to wait for,
/// to have its time in the report. Running out of time is not a failure.
async fn await_confirmation(env: &Env, record: &mut Record) {
    let limit = match record.chain {
        OnChain::Bitcoin => BITCOIN_CONFIRMATION_WAIT,
        OnChain::Liquid => LIQUID_CONFIRMATION_WAIT,
    };
    let started = Instant::now();
    if record.follows_lockup() {
        say(
            record,
            "Settled; waiting for the lockup to confirm, to time it",
        );
    }
    while record.follows_lockup() && started.elapsed() < limit {
        follow_lockup(env, record).await;
        tokio::time::sleep(POLL).await;
    }
}

/// The handle rebuilt from the scripts of the stored response.
fn stored_reverse(env: &Env, record: &Record) -> Result<ReverseSwap> {
    let Agreement::Reverse { response, .. } = &record.agreement else {
        bail!("The record is not one of a reverse swap");
    };
    let (_, public_key) = env.keys(record.key_index)?;
    let script = SwapScript::reverse_from_swap_resp(record.chain.chain(), response, public_key)
        .map_err(lib)?;
    ReverseSwap::from_script(script, record.id.clone()).map_err(lib)
}

fn stored_submarine(env: &Env, record: &Record) -> Result<SubmarineSwap> {
    let Agreement::Submarine { response, .. } = &record.agreement else {
        bail!("The record is not one of a submarine swap");
    };
    let (_, public_key) = env.keys(record.key_index)?;
    let script = SwapScript::submarine_from_swap_resp(record.chain.chain(), response, public_key)
        .map_err(lib)?;
    SubmarineSwap::from_script(script, record.id.clone()).map_err(lib)
}

/// The handle rebuilt from nothing but the seed and Boltz's restore
/// endpoint, as after the loss of all local state.
async fn restored_reverse(env: &Env, record: &Record) -> Result<(ReverseSwap, u64)> {
    let entry = env.restore_entry(&record.id).await?;
    let details = entry.claim_details.as_ref();
    let index = restored_index(
        "claim",
        details.map(|details| details.key_index),
        record.key_index,
    )?;
    let (_, public_key) = env.keys(index)?;
    let swap =
        ReverseSwap::from_restore(&entry, public_key, chain_of_symbol(&entry.to)?).map_err(lib)?;
    ensure!(
        swap.restored_amount_sat() == Some(record.agreement.onchain_sat()),
        "Restore reports {:?} sat for Boltz's lockup, the swap agreed {}",
        swap.restored_amount_sat(),
        record.agreement.onchain_sat()
    );
    say(
        record,
        &format!(
            "Rebuilt from the restore endpoint: status {}, key index {index}",
            entry.status
        ),
    );
    Ok((swap, index))
}

async fn restored_submarine(env: &Env, record: &Record) -> Result<(SubmarineSwap, u64)> {
    let entry = env.restore_entry(&record.id).await?;
    let details = entry.refund_details.as_ref();
    let index = restored_index(
        "refund",
        details.map(|details| details.key_index),
        record.key_index,
    )?;
    let (_, public_key) = env.keys(index)?;
    let swap = SubmarineSwap::from_restore(&entry, public_key, chain_of_symbol(&entry.from)?)
        .map_err(lib)?;
    ensure!(
        swap.restored_amount_sat() == record.funded_sat(),
        "Restore reports {:?} sat locked, the wallet paid {:?}",
        swap.restored_amount_sat(),
        record.funded_sat()
    );
    say(
        record,
        &format!(
            "Rebuilt from the restore endpoint: status {}, key index {index}",
            entry.status
        ),
    );
    Ok((swap, index))
}

/// Verifies the wallet's direct payment to our own address. Nothing is
/// claimed, and the invoice is neither paid here nor may have been.
async fn drive_direct(
    env: &Env,
    node: &Node,
    record: &mut Record,
    created: Option<ReverseSwap>,
    blinding_key: Option<SecretKey>,
) -> Result<()> {
    let swap = match created {
        Some(swap) => swap,
        None => stored_reverse(env, record)?,
    };
    let due_sat = record
        .funded_sat()
        .context("The direct payment is not known to be out")?;
    let txid = record
        .lockup_txid()
        .context("The direct payment has no transaction")?
        .to_string();
    let verify = async |expected_sat: u64| {
        swap.verify_direct_payment(
            &env.chain_client,
            &txid,
            &record.destination,
            blinding_key,
            expected_sat,
            &TransactionOptions::default(),
        )
        .await
    };
    let seen = when_indexed(POLL, async || verify(due_sat).await).await?;
    let above = verify(seen.amount_sat().saturating_add(1)).await;
    record.mark("direct_verified");
    record.verified_sat = Some(seen.amount_sat());
    record.lockup = Some(Outpoint {
        txid: seen.txid().to_string(),
        vout: seen.vout(),
    });
    say(
        record,
        &format!(
            "The direct payment verified on our own chain source: {} sat in {}:{}, confirmed {}; the hint asked for {due_sat}",
            seen.amount_sat(),
            seen.txid(),
            seen.vout(),
            seen.confirmed()
        ),
    );
    if seen.amount_sat() != due_sat {
        record.problem(format!(
            "The direct payment holds {} sat, the hint asked for {due_sat}",
            seen.amount_sat()
        ));
    }
    if above.is_ok() {
        record.problem("The direct payment passed for a satoshi more than it holds".to_string());
    }
    record.keep(env);
    if let Ok(state) = env.swap_state(&record.id).await {
        record.mark(&state.status);
        record.last_status = state.status;
    }
    let paid = node
        .payment(&record.payment_hash)
        .await?
        .is_some_and(|payment| payment.status != PaymentStatus::Failed);
    if paid || BOLTZ_LOCKED.contains(&record.last_status.as_str()) {
        record.problem("The Lightning invoice was paid as well".to_string());
    } else {
        say(record, "The Lightning invoice was not paid");
    }
    record.closed = Some("paid directly".to_string());
    Ok(())
}

async fn drive_reverse(
    env: &Env,
    node: &Node,
    record: &mut Record,
    created: Option<ReverseSwap>,
) -> Result<()> {
    if !record.end_broadcast() {
        let pay_invoice = created.is_some();
        let swap = match created {
            Some(swap) => swap,
            None => stored_reverse(env, record)?,
        };
        let (agreed_sat, options) = (record.agreement.onchain_sat(), claim_options(record));
        let claimable = async || {
            swap.verify_server_lockup(&env.chain_client, agreed_sat, &options)
                .await
                .is_ok()
        };
        let dust_first = record.scenario == Scenario::ReverseDustFirst;
        if dust_first && pay_invoice {
            if let Err(error) = await_dust(env, record).await {
                record.closed = Some("not paid".to_string());
                return Err(error);
            }
        }
        let locked = await_boltz_lockup(env, node, record, pay_invoice, &claimable).await;
        if let Err(error) = locked {
            close_if_unpaid(node, record).await;
            return Err(error);
        }
        if dust_first {
            refuse_unconfirmed(env, record, &swap).await;
            wait_for(
                env,
                record,
                POLL,
                &BOLTZ_LOCKED[1..],
                &REVERSE_FAILED,
                LOCKUP_WAIT,
                &claimable,
            )
            .await?;
        }
        claim_reverse(env, record, swap).await?;
    }
    settle_reverse(env, node, record).await
}

/// An output at the lockup address as our own chain source lists it: not
/// spent by a confirmed transaction, and on Liquid unblinded with the swap's
/// blinding key.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AtAddress {
    outpoint: Outpoint,
    amount_sat: u64,
    confirmed: bool,
}

async fn outputs_at(env: &Env, record: &Record) -> Result<Vec<AtAddress>> {
    let address = record.agreement.lockup_address();
    let outpoint = |txid: String, vout: u32| Outpoint { txid, vout };
    match record.chain {
        OnChain::Bitcoin => {
            let client = env
                .chain_client
                .bitcoin_client()
                .context("No bitcoin client")?;
            let address =
                bitcoin::Address::from_str(address)?.require_network(bitcoin::Network::Bitcoin)?;
            let confirmed = client
                .get_confirmed_address_utxos(&address)
                .await
                .map_err(lib)?;
            let all = client.get_address_utxos(&address).await.map_err(lib)?;
            Ok(all
                .into_iter()
                .map(|(seen, output)| AtAddress {
                    confirmed: confirmed.iter().any(|(listed, _)| *listed == seen),
                    outpoint: outpoint(seen.txid.to_string(), seen.vout),
                    amount_sat: output.value.to_sat(),
                })
                .collect())
        }
        OnChain::Liquid => {
            let client = env
                .chain_client
                .liquid_client()
                .context("No Liquid client")?;
            let address = elements::Address::from_str(address)?;
            let Agreement::Reverse { response, .. } = &record.agreement else {
                bail!("Only a reverse swap has Boltz's blinding key");
            };
            let key = elements::secp256k1_zkp::SecretKey::from_str(
                response
                    .blinding_key
                    .as_deref()
                    .context("Boltz gave no blinding key")?,
            )?;
            let secp = elements::secp256k1_zkp::Secp256k1::new();
            let mut seen = Vec::new();
            for (listed, output) in client.get_address_utxos(&address).await.map_err(lib)? {
                let Ok(secrets) = output.unblind(&secp, key) else {
                    continue;
                };
                let status = client
                    .get_lockup_status(&address, listed)
                    .await
                    .map_err(lib)?;
                seen.push(AtAddress {
                    outpoint: outpoint(listed.txid.to_string(), listed.vout),
                    amount_sat: secrets.value,
                    confirmed: status == LockupStatus::Confirmed,
                });
            }
            Ok(seen)
        }
    }
}

/// The dust as our own chain source lists it, stored in the record the first
/// time it is seen. It has to hold exactly what the wallet paid.
async fn find_dust(env: &Env, record: &mut Record) -> Result<Option<AtAddress>> {
    let funding = record
        .funding
        .clone()
        .filter(|funding| funding.broadcast)
        .context("The dust is not known to be sent")?;
    let txid = funding.txid.context("The dust has no transaction")?;
    let outputs = outputs_at(env, record).await?;
    let Some(found) = outputs
        .into_iter()
        .find(|output| output.outpoint.txid == txid)
    else {
        return Ok(None);
    };
    ensure!(
        found.amount_sat == funding.amount_sat,
        "The dust holds {} sat, the wallet paid {}",
        found.amount_sat,
        funding.amount_sat
    );
    if record.dust.as_ref() != Some(&found.outpoint) {
        record.dust = Some(found.outpoint.clone());
        say(
            record,
            &format!(
                "The dust is {}:{}, {} sat; it stays at the lockup address",
                found.outpoint.txid, found.outpoint.vout, found.amount_sat
            ),
        );
        record.keep(env);
    }
    Ok(Some(found))
}

/// Waits until our own chain source has the dust confirmed, and checks that
/// the invoice can still be paid. Nothing is paid before.
async fn await_dust(env: &Env, record: &mut Record) -> Result<()> {
    let started = Instant::now();
    loop {
        match find_dust(env, record).await {
            Ok(Some(found)) if found.confirmed => break,
            Ok(_) => {}
            Err(error) => say(record, &format!("The dust is not seen yet: {error:#}")),
        }
        ensure!(
            started.elapsed() < record.chain.confirmation_wait(),
            "The dust did not confirm on our own chain source; the invoice is not paid"
        );
        tokio::time::sleep(DUST_POLL).await;
    }
    record.mark("dust_confirmed");
    record.keep(env);
    say(record, "Our own chain source has the dust confirmed");
    ensure!(
        bolt11_expires_at(&record.invoice)? > now() + INVOICE_MARGIN.as_secs(),
        "The invoice expires before it could be paid; it is not paid"
    );
    Ok(())
}

/// The outcome of verifying Boltz's unconfirmed lockup next to the confirmed
/// dust.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Refusal {
    Proven(String),
    NotProven(String),
    Wrong(String),
}

/// A lockup as a verification returned it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Verified {
    outpoint: Outpoint,
    amount_sat: u64,
    confirmed: bool,
}

impl From<&VerifiedLockup> for Verified {
    fn from(lockup: &VerifiedLockup) -> Self {
        Self {
            outpoint: Outpoint {
                txid: lockup.txid(),
                vout: lockup.vout(),
            },
            amount_sat: lockup.amount_sat(),
            confirmed: lockup.confirmed(),
        }
    }
}

/// Watches our own chain source from Boltz's lockup on. While that lockup is
/// unconfirmed and the dust confirmed, the default options have to refuse it
/// with the retryable `LockupNotConfirmed`, not an amount error, and the
/// zero-conf option of its chain has to take it and not the dust. Nothing is
/// claimed here.
async fn refuse_unconfirmed(env: &Env, record: &mut Record, swap: &ReverseSwap) {
    if record.unconfirmed_refused.is_some() {
        return;
    }
    let started = Instant::now();
    let refusal = loop {
        match unconfirmed_refusal(env, record, swap).await {
            Ok(Some(refusal)) => break refusal,
            Ok(None) => {}
            Err(error) => say(
                record,
                &format!("Our own chain source does not tell yet: {error:#}"),
            ),
        }
        if started.elapsed() > LISTED_WAIT {
            break Refusal::NotProven(
                "our own chain source never listed Boltz's lockup next to the confirmed dust"
                    .to_string(),
            );
        }
        tokio::time::sleep(POLL).await;
    };
    match refusal {
        Refusal::Proven(text) => {
            record.unconfirmed_refused = Some(true);
            say(record, &text);
        }
        Refusal::NotProven(text) => {
            record.unconfirmed_refused = Some(false);
            record.problem(format!("NOT PROVEN: {text}"));
        }
        Refusal::Wrong(text) => {
            record.unconfirmed_refused = Some(false);
            record.problem(text);
        }
    }
    record.keep(env);
}

/// One look at the lockup address. `None` while there is nothing to judge
/// yet, or the state changed during the verifications.
async fn unconfirmed_refusal(
    env: &Env,
    record: &mut Record,
    swap: &ReverseSwap,
) -> Result<Option<Refusal>> {
    let dust = find_dust(env, record)
        .await?
        .context("Our own chain source does not list the dust")?;
    let before = outputs_at(env, record).await?;
    let (Some(dust), Some(lockup)) = (
        before
            .iter()
            .find(|output| output.outpoint == dust.outpoint),
        boltz_output(&before, &dust.outpoint),
    ) else {
        return Ok(None);
    };
    if lockup.confirmed {
        return Ok(Some(Refusal::NotProven(format!(
            "Boltz's lockup {}:{} was confirmed when our own chain source first listed it",
            lockup.outpoint.txid, lockup.outpoint.vout
        ))));
    }
    if !dust.confirmed {
        return Ok(Some(Refusal::NotProven(
            "the dust is no longer confirmed on our own chain source".to_string(),
        )));
    }
    let agreed_sat = record.agreement.onchain_sat();
    let by_default = swap
        .verify_server_lockup(
            &env.chain_client,
            agreed_sat,
            &TransactionOptions::default(),
        )
        .await;
    let zero_conf = swap
        .verify_server_lockup(
            &env.chain_client,
            agreed_sat,
            &TransactionOptions::default().with_zero_conf(record.chain.zero_conf()),
        )
        .await;
    let after = outputs_at(env, record).await?;
    let unchanged = after.contains(&lockup) && after.contains(dust);
    Ok(judge_refusal(
        by_default.as_ref().map(Verified::from),
        zero_conf.as_ref().map(Verified::from),
        &lockup,
        agreed_sat,
        unchanged,
    ))
}

/// The largest output at the address that is not the dust.
fn boltz_output(outputs: &[AtAddress], dust: &Outpoint) -> Option<AtAddress> {
    outputs
        .iter()
        .filter(|output| output.outpoint != *dust)
        .max_by_key(|output| output.amount_sat)
        .cloned()
}

/// Judges the two verifications of Boltz's unconfirmed `lockup` next to the
/// confirmed dust. `unchanged` tells that both outputs were in the same state,
/// and unspent, after them as before.
fn judge_refusal(
    by_default: Result<Verified, &Error>,
    zero_conf: Result<Verified, &Error>,
    lockup: &AtAddress,
    agreed_sat: u64,
    unchanged: bool,
) -> Option<Refusal> {
    let passing = |result: &Result<Verified, &Error>| {
        matches!(
            result,
            Err(Error::Electrum(_) | Error::HTTP(_) | Error::IO(_) | Error::LockupNotVisible)
        )
    };
    if !unchanged || passing(&by_default) || passing(&zero_conf) {
        return None;
    }
    if lockup.amount_sat < agreed_sat {
        return Some(Refusal::Wrong(format!(
            "Boltz locked {} sat in {}:{}, it agreed {agreed_sat}",
            lockup.amount_sat, lockup.outpoint.txid, lockup.outpoint.vout
        )));
    }
    match by_default {
        Err(Error::LockupNotConfirmed) => {}
        Err(Error::Protocol(message)) => {
            return Some(Refusal::Wrong(format!(
                "Boltz's unconfirmed lockup next to the confirmed dust failed with an amount error instead of LockupNotConfirmed: {message}"
            )))
        }
        Err(error) => {
            return Some(Refusal::Wrong(format!(
                "Boltz's unconfirmed lockup next to the confirmed dust failed with {error:?} instead of LockupNotConfirmed"
            )))
        }
        Ok(seen) => {
            return Some(Refusal::Wrong(format!(
                "without the zero-conf option the verification passed {}:{} of {} sat, confirmed {}, while Boltz's lockup was unconfirmed",
                seen.outpoint.txid, seen.outpoint.vout, seen.amount_sat, seen.confirmed
            )))
        }
    }
    match zero_conf {
        Ok(seen) if seen.outpoint == lockup.outpoint && !seen.confirmed => {
            Some(Refusal::Proven(format!(
                "Without the zero-conf option Boltz's unconfirmed lockup {}:{} of {} sat was refused with LockupNotConfirmed next to the confirmed dust; under the zero-conf option it was taken, not the dust. Nothing claimed",
                lockup.outpoint.txid, lockup.outpoint.vout, lockup.amount_sat
            )))
        }
        Ok(seen) => Some(Refusal::Wrong(format!(
            "under the zero-conf option the verification took {}:{} of {} sat, confirmed {}, not Boltz's unconfirmed lockup {}:{}",
            seen.outpoint.txid,
            seen.outpoint.vout,
            seen.amount_sat,
            seen.confirmed,
            lockup.outpoint.txid,
            lockup.outpoint.vout
        ))),
        Err(error) => Some(Refusal::Wrong(format!(
            "under the zero-conf option Boltz's unconfirmed lockup failed with {error:?}"
        ))),
    }
}

/// The outputs a transaction spends.
fn spent_outpoints(tx: &BtcLikeTransaction) -> Vec<Outpoint> {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx
            .input
            .iter()
            .map(|input| Outpoint {
                txid: input.previous_output.txid.to_string(),
                vout: input.previous_output.vout,
            })
            .collect(),
        BtcLikeTransaction::Liquid(tx) => tx
            .input
            .iter()
            .map(|input| Outpoint {
                txid: input.previous_output.txid.to_string(),
                vout: input.previous_output.vout,
            })
            .collect(),
    }
}

/// Pays the invoice of a swap just created, and waits until Boltz has locked
/// what the scenario claims. `claimable` tells whether our own chain source
/// has that lockup. A resumed swap is never paid here: its payment is looked
/// up at the node instead.
async fn await_boltz_lockup(
    env: &Env,
    node: &Node,
    record: &mut Record,
    pay_invoice: bool,
    claimable: impl AsyncFn() -> bool,
) -> Result<()> {
    let wanted: &[&str] = if matches!(
        record.scenario,
        Scenario::ReverseZeroconf | Scenario::ReverseDustFirst
    ) {
        &BOLTZ_LOCKED
    } else {
        &BOLTZ_LOCKED[1..]
    };
    let mut limit = LOCKUP_WAIT;
    let mut payment = None;
    if pay_invoice {
        ensure!(
            record.scenario.pays_invoice(),
            "This scenario never pays the invoice"
        );
        record.mark("paying");
        record.save(env)?;
        let max_fee_msat = routing_fee_limit_msat(record.invoice_sat);
        say(
            record,
            &format!(
                "The node pays {} sat, routing fee at most {}",
                record.invoice_sat,
                sat_text(i128::from(max_fee_msat))
            ),
        );
        payment = Some(node.start_payment(&record.invoice, max_fee_msat, LOCKUP_WAIT));
    } else {
        match node.payment(&record.payment_hash).await {
            Ok(Some(found)) if found.status != PaymentStatus::Failed => {
                say(record, &format!("The payment is {:?}", found.status));
            }
            Ok(_) => {
                say(record, "The node has no payment in flight for this swap");
                limit = RESUME_GRACE;
            }
            Err(error) => say(record, &format!("The node does not answer: {error:#}")),
        }
    }
    loop {
        let waiting = wait_for(
            env,
            record,
            POLL,
            wanted,
            &REVERSE_FAILED,
            limit,
            &claimable,
        );
        let Some(task) = payment.as_mut() else {
            waiting.await?;
            return Ok(());
        };
        let ended = tokio::select! {
            reached = waiting => {
                reached?;
                return Ok(());
            }
            ended = task => ended,
        };
        payment = None;
        let Err(reason) = ended
            .context("The payment task stopped")
            .and_then(|paid| paid)
        else {
            say(
                record,
                "The payment completed before our claim was recorded",
            );
            continue;
        };
        say(record, &format!("The payment command ended: {reason:#}"));
        if in_flight(node, record).await {
            continue;
        }
        record.payment_error = Some(format!("{reason:#}"));
        record.keep(env);
        let state = env.swap_state(&record.id).await;
        if let Ok(state) = &state {
            record.mark(&state.status);
        }
        match state {
            Ok(state) if !BOLTZ_LOCKED.contains(&state.status.as_str()) => {
                record.last_status = state.status;
                bail!("The node could not pay the invoice: {reason:#}");
            }
            _ => limit = limit.min(RESUME_GRACE),
        }
    }
}

/// Whether the node has a payment of this swap under way or complete. A node
/// that does not answer may have one.
async fn in_flight(node: &Node, record: &Record) -> bool {
    match node.payment(&record.payment_hash).await {
        Ok(found) => found.is_some_and(|found| found.status != PaymentStatus::Failed),
        Err(_) => true,
    }
}

/// Closes a reverse swap once nothing of ours is at stake: Boltz has locked
/// nothing, and the node has no payment in flight and will not try again.
async fn close_if_unpaid(node: &Node, record: &mut Record) {
    if payment_is_over(record, now()) && !in_flight(node, record).await {
        record.closed = Some("not paid".to_string());
        say(record, "Nothing left the node; the swap is closed");
    }
}

/// Whether a payment the node does not show in flight can be taken for
/// final. The node may retry until its time is over, even after this process
/// stopped listening.
fn payment_is_over(record: &Record, at: u64) -> bool {
    !BOLTZ_LOCKED.contains(&record.last_status.as_str())
        && (record.payment_error.is_some()
            || record
                .marked("paying")
                .is_none_or(|paying| at.saturating_sub(paying) > LOCKUP_WAIT.as_secs()))
}

fn claim_options(record: &Record) -> TransactionOptions {
    let options =
        TransactionOptions::default().with_cooperative(record.scenario != Scenario::ReverseScript);
    if record.scenario == Scenario::ReverseZeroconf {
        options.with_zero_conf(record.chain.zero_conf())
    } else {
        options
    }
}

/// The restored swap, the key index the endpoint named, and Boltz's lockup
/// as the restored swap reads it, which has to hold what the swap agreed.
async fn restored_lockup(
    env: &Env,
    record: &Record,
    options: &TransactionOptions,
) -> Result<(ReverseSwap, u64, VerifiedLockup)> {
    let agreed_sat = record.agreement.onchain_sat();
    let (swap, key_index) = restored_reverse(env, record).await?;
    let lockup = when_indexed(POLL, async || {
        swap.server_lockup(&env.chain_client, options).await
    })
    .await?;
    ensure!(
        lockup.amount_sat() >= agreed_sat,
        "The restored swap finds {} sat locked, the swap agreed {agreed_sat}",
        lockup.amount_sat()
    );
    Ok((swap, key_index, lockup))
}

async fn claim_reverse(env: &Env, record: &mut Record, stored: ReverseSwap) -> Result<()> {
    let agreed_sat = record.agreement.onchain_sat();
    let zero_conf = record.scenario == Scenario::ReverseZeroconf;
    let options = claim_options(record);

    let mut restored = None;
    if record.scenario == Scenario::ReverseRestore {
        match restored_lockup(env, record, &options).await {
            Ok(found) => restored = Some(found),
            Err(error) => record.problem(format!(
                "Restore failed, claiming from our own record instead: {error:#}"
            )),
        }
    }
    let (swap, key_index, lockup) = match restored {
        Some(found) => found,
        None => {
            let lockup = when_indexed(POLL, async || {
                stored
                    .verify_server_lockup(&env.chain_client, agreed_sat, &options)
                    .await
            })
            .await?;
            (stored, record.key_index, lockup)
        }
    };
    record.mark("lockup_verified");
    record.verified_sat = Some(lockup.amount_sat());
    record.lockup = Some(Outpoint {
        txid: lockup.txid(),
        vout: lockup.vout(),
    });
    if zero_conf {
        check_zero_conf(env, record, &swap).await;
    } else {
        ensure!(lockup.confirmed(), "Lockup verified while unconfirmed");
        record.claimed_unconfirmed = Some(false);
    }
    record.keep(env);
    say(
        record,
        &format!(
            "Boltz's lockup verified on our own chain source: {} sat in {}:{}, confirmed {}; predicted {}, agreed {agreed_sat}",
            lockup.amount_sat(),
            lockup.txid(),
            lockup.vout(),
            lockup.confirmed(),
            record.predicted_sat
        ),
    );
    if lockup.amount_sat() != agreed_sat {
        record.problem(format!(
            "Boltz locked {} sat, it agreed {agreed_sat}",
            lockup.amount_sat()
        ));
    }
    ensure!(
        lockup.amount_sat() >= agreed_sat,
        "Not claiming, so the preimage stays with us: Boltz's verified lockup holds {} sat, less than the {agreed_sat} agreed",
        lockup.amount_sat()
    );
    ensure!(
        record.dust.is_none() || record.lockup != record.dust,
        "Not claiming, so the preimage stays with us: the dust was verified as Boltz's lockup"
    );

    let (keys, _) = env.keys(key_index)?;
    let preimage = Preimage::from_swap_key(&keys);
    let destination = record.destination.clone();
    let fee = env.fee(record.chain.chain());
    let claim = async |options: &TransactionOptions| {
        when_indexed(POLL, async || {
            swap.claim(
                &lockup,
                ClaimParams {
                    keys: &keys,
                    preimage: &preimage,
                    destination: &destination,
                    fee,
                    options,
                },
                &env.chain_client,
                &env.boltz,
            )
            .await
        })
        .await
    };
    // A cooperative claim shows Boltz the preimage first, and Boltz can
    // settle the invoice with it: from here on the coins have to be claimed,
    // with or without its signature.
    let script_only = record.scenario == Scenario::ReverseScript;
    let tx = match claim(&options).await {
        Err(error) if !script_only => {
            record.problem(format!(
                "The cooperative claim failed, claiming on the script path: {error:#}"
            ));
            claim(&options.clone().with_cooperative(false)).await?
        }
        result => result?,
    };
    if record.scenario == Scenario::ReverseDustFirst {
        check_claim_inputs(record, &spent_outpoints(&tx));
    }
    let wanted_path = if script_only { SCRIPT_PATH } else { KEY_PATH };
    finish(env, record, "claim", &tx, lockup.amount_sat(), wanted_path).await
}

/// Checks that the claim of a dust-first swap spends Boltz's verified lockup
/// and nothing else, the dust least of all.
fn check_claim_inputs(record: &mut Record, spent: &[Outpoint]) {
    let (Some(lockup), Some(dust)) = (record.lockup.clone(), record.dust.clone()) else {
        record.problem(
            "The lockup or the dust is not known; the claim's inputs are not checked".to_string(),
        );
        return;
    };
    if lockup == dust {
        record.problem(format!(
            "The dust {}:{} was verified as Boltz's lockup",
            dust.txid, dust.vout
        ));
    } else if spent != [lockup.clone()] {
        let spent: Vec<String> = spent
            .iter()
            .map(|outpoint| format!("{}:{}", outpoint.txid, outpoint.vout))
            .collect();
        record.problem(format!(
            "The claim spends {}, not Boltz's lockup {}:{} alone",
            spent.join(", "),
            lockup.txid,
            lockup.vout
        ));
    } else {
        say(
            record,
            "The claim spends Boltz's lockup alone; the dust stays at the address",
        );
    }
}

/// Tells whether the lockup about to be claimed is unconfirmed, by having it
/// refused without the zero-conf option, and checks that the option of the
/// other chain does not let it through.
async fn check_zero_conf(env: &Env, record: &mut Record, swap: &ReverseSwap) {
    let agreed_sat = record.agreement.onchain_sat();
    let by_default = swap
        .verify_server_lockup(
            &env.chain_client,
            agreed_sat,
            &TransactionOptions::default(),
        )
        .await;
    record.claimed_unconfirmed = seen_unconfirmed(&by_default);
    if record.claimed_unconfirmed != Some(true) {
        record.problem(
            "NOT PROVEN: Boltz's lockup was not seen unconfirmed right before the claim"
                .to_string(),
        );
        return;
    }
    let other = record.chain.other();
    let passed = swap
        .verify_server_lockup(
            &env.chain_client,
            agreed_sat,
            &TransactionOptions::default().with_zero_conf(other.zero_conf()),
        )
        .await
        .is_ok_and(|seen| !seen.confirmed());
    if passed {
        record.problem(format!(
            "The unconfirmed lockup passed under the zero-conf option of {}",
            other.name()
        ));
    }
}

async fn settle_reverse(env: &Env, node: &Node, record: &mut Record) -> Result<()> {
    wait_for(
        env,
        record,
        POLL,
        &["invoice.settled"],
        &REVERSE_FAILED,
        SETTLE_WAIT,
        async || false,
    )
    .await?;
    let started = Instant::now();
    let paid = loop {
        match node.payment(&record.payment_hash).await {
            Ok(Some(payment)) if payment.status == PaymentStatus::Complete => break payment,
            Ok(_) => {}
            Err(error) => say(record, &format!("The node does not answer: {error:#}")),
        }
        ensure!(
            started.elapsed() < NODE_WAIT,
            "Boltz settled, but the node does not show the payment complete"
        );
        tokio::time::sleep(POLL).await;
    };
    record.mark_at("payment_complete", paid.completed_at.unwrap_or_else(now));
    match (paid.amount_msat, paid.amount_sent_msat) {
        (Some(amount_msat), Some(sent_msat)) => {
            record.node_paid = Some(NodePaid {
                amount_msat,
                sent_msat,
            });
            say(
                record,
                &format!(
                    "The payment is complete: {}, routing fee {}",
                    sat_text(i128::from(amount_msat)),
                    sat_text(i128::from(sent_msat) - i128::from(amount_msat))
                ),
            );
        }
        _ => record.problem("The node does not tell what the payment cost".to_string()),
    }
    record.keep(env);
    if record.scenario == Scenario::ReverseZeroconf {
        await_confirmation(env, record).await;
    }
    record.closed = Some("claimed".to_string());
    Ok(())
}

async fn drive_submarine(
    env: &Env,
    node: &Node,
    record: &mut Record,
    created: Option<SubmarineSwap>,
) -> Result<()> {
    if record.end_broadcast() {
        record.closed = Some("refunded".to_string());
        return Ok(());
    }
    let swap = match created {
        Some(swap) => swap,
        None => stored_submarine(env, record)?,
    };
    let (chain, timeout) = (record.chain.chain(), record.agreement.timeout_height()?);
    let wanted = [&INVOICE_PAID[..], &REFUNDABLE[..]].concat();
    let reached = wait_for(env, record, POLL, &wanted, &[], LOCKUP_WAIT, async || {
        env.reached(chain, timeout).await
    })
    .await?;
    let paid = match &reached {
        Reached::Status(_) if reached.is_status(&INVOICE_PAID) => {
            match await_invoice(node, record, NODE_WAIT).await {
                Some(paid) => Some(paid),
                None => {
                    ensure!(
                        env.reached(chain, timeout).await,
                        "Boltz claims to have paid, but the node does not show the invoice paid. Not co-signing; the lockup can be refunded from height {timeout} on"
                    );
                    None
                }
            }
        }
        _ => await_invoice(node, record, Duration::ZERO).await,
    };
    if let Some(paid) = paid {
        return settle_submarine(env, record, swap, paid).await;
    }
    if !record.scenario.refunds() {
        let status = record.last_status.clone();
        record.problem(format!(
            "Boltz did not pay the invoice ({status}); refunding the lockup"
        ));
        record.keep(env);
    }
    refund_submarine(env, record, swap, timeout).await
}

/// The invoice of the swap once our node shows it paid.
async fn await_invoice(node: &Node, record: &Record, limit: Duration) -> Option<InvoiceState> {
    let started = Instant::now();
    loop {
        match node.invoice(&record.payment_hash).await {
            Ok(Some(invoice)) if invoice.status == "paid" => return Some(invoice),
            Ok(_) => {}
            Err(error) => say(record, &format!("The node does not answer: {error:#}")),
        }
        if started.elapsed() >= limit {
            return None;
        }
        tokio::time::sleep(POLL).await;
    }
}

async fn settle_submarine(
    env: &Env,
    record: &mut Record,
    swap: SubmarineSwap,
    paid: InvoiceState,
) -> Result<()> {
    record.node_received_msat = paid.amount_received_msat;
    record.mark_at("invoice_paid", paid.paid_at.unwrap_or_else(now));
    say(
        record,
        &format!(
            "The node shows the invoice paid: {}",
            paid.amount_received_msat
                .map_or("-".to_string(), |msat| sat_text(i128::from(msat)))
        ),
    );
    if record.scenario.refunds() {
        record.problem("Boltz paid the invoice for a lockup of the wrong amount".to_string());
    }
    record.keep(env);

    if !record.cosigned && record.last_status != "transaction.claimed" {
        let (keys, _) = env.keys(record.key_index)?;
        record.mark("cosigning");
        record.keep(env);
        let signed = when_indexed(POLL, async || {
            swap.cooperative_claim(&keys, &record.invoice, &env.boltz)
                .await
        })
        .await;
        match signed {
            Ok(_) => {
                record.cosigned = true;
                record.mark("cosigned");
                say(record, "Co-signed Boltz's claim");
            }
            Err(error) => record.problem(format!("Co-signing Boltz's claim failed: {error:#}")),
        }
        record.keep(env);
    } else if !record.cosigned && record.marked("cosigning").is_none() {
        record.problem("Boltz claimed before we could co-sign".to_string());
    }
    wait_for(
        env,
        record,
        POLL,
        &["transaction.claimed"],
        &[],
        SETTLE_WAIT,
        async || false,
    )
    .await?;
    await_confirmation(env, record).await;
    record.closed = Some("paid".to_string());
    Ok(())
}

async fn refund_submarine(
    env: &Env,
    record: &mut Record,
    stored: SubmarineSwap,
    timeout: u32,
) -> Result<()> {
    let (mut swap, mut key_index) = (stored, record.key_index);
    if record.scenario == Scenario::SubmarineRestoreRefund {
        match restored_submarine(env, record).await {
            Ok(restored) => (swap, key_index) = restored,
            Err(error) => record.problem(format!(
                "Restore failed, refunding from our own record instead: {error:#}"
            )),
        }
    }
    let chain = record.chain.chain();
    let (keys, _) = env.keys(key_index)?;
    let options = TransactionOptions::default();
    let tx = build_refund(env, record, chain, timeout, async || {
        swap.refund(
            RefundParams {
                keys: &keys,
                destination: &record.destination,
                fee: env.fee(chain),
                options: &options,
            },
            &env.chain_client,
            &env.boltz,
        )
        .await
    })
    .await?;
    let funded_sat = record.funded_sat().unwrap_or_default();
    finish(env, record, "refund", &tx, funded_sat, KEY_PATH).await?;
    record.closed = Some("refunded".to_string());
    Ok(())
}

/// An amount in millisatoshis, shown in satoshis.
fn sat_text(msat: i128) -> String {
    let sign = if msat < 0 { "-" } else { "" };
    let (sat, rest) = (msat.abs() / 1_000, msat.abs() % 1_000);
    if rest == 0 {
        format!("{sign}{sat} sat")
    } else {
        format!("{sign}{sat}.{rest:03} sat")
    }
}

fn verdict(exact: bool) -> &'static str {
    if exact {
        "EXACT"
    } else {
        "MISMATCH"
    }
}

/// The amounts of a swap, each with whether it is exactly what it has to be.
/// `received_sat` is what the wallet holds from our claim or refund.
fn accounts(record: &Record, received_sat: Option<u64>) -> Vec<String> {
    let (predicted, agreed) = (record.predicted_sat, record.agreement.onchain_sat());
    let mut lines = Vec::new();
    let payout = record.end.as_ref().map(|end| {
        let due = end.fee_sat.and_then(|fee| end.input_sat.checked_sub(fee));
        let fee = end.fee_sat.map_or("?".to_string(), |fee| fee.to_string());
        let spent = format!(
            "{} {} - {fee} fee ({} vB)",
            end.kind, end.input_sat, end.vsize
        );
        match received_sat {
            Some(received) => format!(
                "{}: {spent}, the wallet received {received}",
                verdict(due == Some(received))
            ),
            None => format!("{spent}, not seen by the wallet yet"),
        }
    });
    match &record.agreement {
        Agreement::Reverse { response, fees } if record.scenario == Scenario::ReverseMrh => {
            let funding = record.funding.as_ref();
            let hinted = funding.map_or(0, |funding| funding.amount_sat);
            let due = direct_sat(response.onchain_amount, fees);
            let verified = record.verified_sat;
            lines.push(format!(
                "{}: predicted {predicted}, agreed {agreed}, less the pair's claim fee {due}, the hint asked for {hinted}",
                verdict(predicted == agreed && hinted == due)
            ));
            lines.push(match verified {
                Some(sat) => format!(
                    "{}: {hinted} due, our address received {sat} directly",
                    verdict(sat == hinted)
                ),
                None => "no direct payment verified yet".to_string(),
            });
            if let Some(share) = funding.and_then(Funding::fee_share_sat) {
                lines.push(format!("total cost {share} sat, the transaction fee"));
            }
        }
        Agreement::Reverse { fees, .. } => {
            lines.push(match record.verified_sat {
                Some(locked) => format!(
                    "{}: predicted {predicted}, agreed {agreed}, Boltz locked {locked}",
                    verdict(predicted == agreed && agreed == locked)
                ),
                None => format!(
                    "{}: predicted {predicted}, agreed {agreed}, nothing locked",
                    verdict(predicted == agreed)
                ),
            });
            if let Some(payout) = payout {
                lines.push(format!(
                    "{payout} (the pair estimates {} for a claim)",
                    fees.miner_fees.claim
                ));
            }
            if let Some(paid) = record.node_paid {
                lines.push(format!(
                    "{}: invoice {}, node paid {} and {} routing fee",
                    verdict(paid.amount_msat == record.invoice_sat * 1_000),
                    record.invoice_sat,
                    sat_text(i128::from(paid.amount_msat)),
                    sat_text(i128::from(paid.sent_msat) - i128::from(paid.amount_msat))
                ));
                if let Some(received) = received_sat {
                    let lost_msat = i128::from(dust_loss_sat(record)) * 1_000;
                    let cost = i128::from(paid.sent_msat) - i128::from(received) * 1_000;
                    lines.push(format!("total cost {}", sat_text(cost + lost_msat)));
                }
            }
            if record.scenario == Scenario::ReverseDustFirst {
                lines.extend(dust_lines(record));
            }
        }
        Agreement::Submarine { .. } => {
            let paid = record.funded_sat();
            let meets_agreement = record.scenario.refunds() || paid.is_none_or(|sat| sat == agreed);
            lines.push(format!(
                "{}: invoice {}, predicted lockup {predicted}, agreed {agreed}, wallet paid {}{}",
                verdict(predicted == agreed && meets_agreement),
                record.invoice_sat,
                paid.map_or("nothing".to_string(), |sat| sat.to_string()),
                if record.scenario.refunds() {
                    " on purpose"
                } else {
                    ""
                }
            ));
            if let Some(received) = record.node_received_msat {
                lines.push(format!(
                    "{}: node received {} for the invoice of {}",
                    verdict(received == record.invoice_sat * 1_000),
                    sat_text(i128::from(received)),
                    record.invoice_sat
                ));
            }
            lines.extend(payout);
            let funding = record.funding.as_ref();
            let share = funding.and_then(Funding::fee_share_sat);
            if let (Some(funding), Some(share)) = (funding, share) {
                lines.push(format!(
                    "lockup transaction fee {} sat for {} lockup(s), {share} of it for this swap",
                    funding.tx_fee_sat.unwrap_or_default(),
                    funding.lockups
                ));
            }
            let returned_msat = match (record.node_received_msat, received_sat) {
                (None, None) => None,
                (lightning, onchain) => Some(lightning.unwrap_or(0) + onchain.unwrap_or(0) * 1_000),
            };
            if let (Some(paid), Some(share), Some(returned)) = (paid, share, returned_msat) {
                let cost = i128::from(paid + share) * 1_000 - i128::from(returned);
                lines.push(format!("total cost {}", sat_text(cost)));
            }
        }
    }
    lines
}

/// What a dust-first swap left at the lockup address: the dust and its share
/// of the transaction fee.
fn dust_loss_sat(record: &Record) -> u64 {
    match &record.funding {
        Some(funding) if record.scenario == Scenario::ReverseDustFirst && funding.broadcast => {
            funding.amount_sat + funding.fee_share_sat().unwrap_or(0)
        }
        _ => 0,
    }
}

fn dust_lines(record: &Record) -> Vec<String> {
    let sent = record.funding.as_ref().filter(|funding| funding.broadcast);
    let loss = match (sent, &record.dust) {
        (None, _) => "no dust sent".to_string(),
        (Some(funding), Some(dust)) => format!(
            "KNOWN LOSS {} sat: {} sat dust in {}:{} plus {} sat of fee; ours with the preimage until height {}, Boltz's after",
            dust_loss_sat(record),
            funding.amount_sat,
            dust.txid,
            dust.vout,
            funding.fee_share_sat().unwrap_or(0),
            record.agreement.timeout_height().unwrap_or_default()
        ),
        (Some(funding), None) => format!(
            "KNOWN LOSS {} sat: {} sat dust sent in {}, not located on chain yet",
            dust_loss_sat(record),
            funding.amount_sat,
            funding.txid.as_deref().unwrap_or("-")
        ),
    };
    let refusal = match record.unconfirmed_refused {
        Some(true) => "PROVEN: Boltz's unconfirmed lockup was refused with LockupNotConfirmed next to the confirmed dust, and taken under the zero-conf option",
        Some(false) => "NOT PROVEN or wrong: see the problems",
        None => "not checked yet",
    };
    vec![loss, refusal.to_string()]
}

/// How long each step took, counted from our payment.
fn timings(record: &Record) -> String {
    let start = record.start_event();
    let took = |events: &[&str]| {
        events
            .iter()
            .find_map(|event| record.seconds_between(start, event))
            .map_or("-".to_string(), |seconds| format!("{seconds}s"))
    };
    if record.scenario == Scenario::ReverseMrh {
        format!(
            "from our payment: verified confirmed {}",
            took(&["direct_verified"])
        )
    } else if record.scenario.is_reverse() {
        format!(
            "from our payment: lockup seen {} | confirmed {} | claim broadcast {} | Boltz settled {} | payment complete {}",
            took(&["transaction.mempool"]),
            took(&["transaction.confirmed", "lockup_confirmed"]),
            took(&["end_broadcast"]),
            took(&["invoice.settled"]),
            took(&["payment_complete"]),
        )
    } else {
        format!(
            "from our lockup: seen {} | confirmed {} | invoice paid {} | co-signed {} | Boltz claimed {} | refund broadcast {}",
            took(&["transaction.mempool", "lockup_seen"]),
            took(&["lockup_confirmed", "transaction.confirmed"]),
            took(&["invoice_paid"]),
            took(&["cosigned"]),
            took(&["transaction.claimed"]),
            took(&["end_broadcast"]),
        )
    }
}

fn open_text(record: &Record) -> &'static str {
    match next_step(record) {
        Step::Unfunded => "NOT FUNDED",
        Step::Rebroadcast => "LOCKUP SIGNED, NOT KNOWN TO BE SENT: resume",
        _ => "open",
    }
}

/// What every stored Lightning swap came to, and how long it took.
pub fn report(env: &Env, btc: &BtcWallet, lbtc: &LbtcWallet) -> Result<()> {
    let records = records(env)?;
    if records.is_empty() {
        println!("No Lightning swaps yet.");
    }
    for record in records {
        let received = match &record.end {
            Some(end) => received_in(record.chain.chain(), &end.txid, btc, lbtc)?,
            None => None,
        };
        println!(
            "{} {} | {} | Boltz: {}",
            record.id,
            record.label(),
            record.closed.as_deref().unwrap_or(open_text(&record)),
            record.last_status
        );
        for line in accounts(&record, received) {
            println!("  {line}");
        }
        println!("  {}", timings(&record));
        println!("  {}", record.zero_conf_text());
        if let Some(txid) = record.funding.as_ref().and_then(|paid| paid.txid.as_ref()) {
            let kind = match record.scenario {
                Scenario::ReverseMrh => "direct payment",
                Scenario::ReverseDustFirst => "dust",
                _ => "lockup",
            };
            println!("  {kind} {txid}");
        }
        if let Some(end) = &record.end {
            println!(
                "  {} {} {}{}",
                end.kind,
                end.path,
                end.txid,
                if end.broadcast {
                    ""
                } else {
                    " (not known to be broadcast)"
                }
            );
        }
        for problem in &record.problems {
            println!("  PROBLEM {problem}");
        }
        if let Some(error) = &record.error {
            println!("  ERROR {error}");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::shared::looks_for_lockup;
    use crate::shared::testing::{boltz_saying, env, BOLTZ_DOWN};
    use crate::vault::testing::TempDir;

    const KEY: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn pairs() -> (GetReversePairsResponse, GetSubmarinePairsResponse) {
        let reverse = |percentage: f64, lockup: u64, minimal: u64| {
            serde_json::json!({
                "hash": "", "rate": 1.0,
                "limits": {"minimal": minimal, "maximal": 25_000_000},
                "fees": {"percentage": percentage, "minerFees": {"claim": 20, "lockup": lockup}}
            })
        };
        let submarine = |percentage: f64, fee: u64, minimal: u64| {
            serde_json::json!({
                "hash": "", "rate": 1.0,
                "limits": {"minimal": minimal, "maximal": 25_000_000, "maximalZeroConf": 0},
                "fees": {"percentage": percentage, "minerFees": fee}
            })
        };
        (
            serde_json::from_value(serde_json::json!({
                "BTC": {"BTC": reverse(1.0, 154, 25_000), "L-BTC": reverse(0.25, 27, 500)}
            }))
            .unwrap(),
            serde_json::from_value(serde_json::json!({
                "BTC": {"BTC": submarine(0.2, 151, 25_000)},
                "L-BTC": {"BTC": submarine(0.25, 19, 500)}
            }))
            .unwrap(),
        )
    }

    fn planned_at(text: &str, least_spendable_sat: u64) -> Result<Planned> {
        let (reverse, submarine) = pairs();
        let spec = Spec::parse(text)?;
        Planned::new(
            spec,
            Pair::of(spec, &reverse, &submarine)?,
            least_spendable_sat,
        )
    }

    fn planned(text: &str) -> Planned {
        planned_at(text, 0).unwrap()
    }

    fn record(scenario: &str) -> Record {
        let reverse = scenario.starts_with("reverse");
        let tree = serde_json::json!({
            "claimLeaf": {"output": "51", "version": 192},
            "refundLeaf": {"output": "51", "version": 192}
        });
        let agreement = if reverse {
            serde_json::json!({"reverse": {
                "response": {
                    "id": "ln1", "invoice": "lnbc1", "swapTree": tree, "lockupAddress": "a",
                    "refundPublicKey": KEY, "timeoutBlockHeight": 900_000, "onchainAmount": 471
                },
                "fees": {"percentage": 0.25, "minerFees": {"claim": 20, "lockup": 27}}
            }})
        } else {
            serde_json::json!({"submarine": {
                "response": {
                    "acceptZeroConf": true, "address": "a", "bip21": "", "claimPublicKey": KEY,
                    "expectedAmount": 521, "id": "ln1", "swapTree": tree,
                    "timeoutBlockHeight": 900_000
                },
                "fees": {"percentage": 0.25, "minerFees": 19}
            }})
        };
        let funding = if reverse && !["reverse-mrh", "reverse-dust-first"].contains(&scenario) {
            serde_json::Value::Null
        } else {
            serde_json::json!({
                "amount_sat": 521, "position": 0, "lockups": 1, "txid": null,
                "tx_fee_sat": null, "hex": null, "broadcast": false
            })
        };
        serde_json::from_value(serde_json::json!({
            "id": "ln1", "scenario": scenario, "chain": "liquid", "key_index": 1,
            "invoice_sat": 500, "invoice": "lnbc1", "payment_hash": "00",
            "predicted_sat": if reverse { 471 } else { 521 },
            "agreement": agreement, "destination": "d", "funding": funding,
            "lockup": null, "verified_sat": null, "claimed_unconfirmed": null, "end": null,
            "node_paid": null, "payment_error": null, "node_received_msat": null,
            "zero_conf_rejected": null, "accepted_confirmed": null, "cosigned": false,
            "last_status": "", "problems": [], "error": null, "closed": null, "timeline": []
        }))
        .unwrap()
    }

    fn end(kind: &str, input_sat: u64, fee_sat: u64) -> End {
        End {
            kind: kind.to_string(),
            txid: "t".to_string(),
            path: KEY_PATH.to_string(),
            input_sat,
            fee_sat: Some(fee_sat),
            vsize: 100,
            at: 0,
            broadcast: true,
        }
    }

    /// A stand-in for `lightning-cli` that notes what it is asked and
    /// answers that there are no payments.
    fn fake_node(dir: &TempDir) -> (Node, std::path::PathBuf) {
        let (cli, log) = (dir.path().join("cli"), dir.path().join("asked"));
        std::fs::write(
            &cli,
            format!(
                "#!/bin/sh\necho \"$3\" >> '{}'\necho '{{\"pays\":[]}}'\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        (Node::at(cli.display().to_string()), log)
    }

    #[test]
    fn specs_are_read_strictly() {
        assert_eq!(
            Spec::parse("reverse-zeroconf:liquid:1000").unwrap(),
            Spec {
                scenario: Scenario::ReverseZeroconf,
                chain: OnChain::Liquid,
                amount_sat: Some(1_000)
            }
        );
        assert_eq!(Spec::parse("submarine:bitcoin").unwrap().amount_sat, None);
        for text in [
            "reverse",
            "reverse:btc",
            "claim:liquid",
            "reverse:liquid:",
            "reverse:liquid:-1",
            "reverse:liquid:1:2",
        ] {
            assert!(Spec::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn amounts_follow_the_fees_of_the_pair() {
        assert_eq!(planned("reverse:liquid").predicted_sat, 500 - 2 - 27);
        assert_eq!(planned("reverse:bitcoin").predicted_sat, 25_000 - 250 - 154);
        let submarine = planned("submarine:liquid");
        assert_eq!(submarine.predicted_sat, 500 + 2 + 19);
        assert_eq!(submarine.funded_sat(), 521);
        assert_eq!(planned("submarine-refund:bitcoin").funded_sat(), 12_600);
    }

    #[test]
    fn an_overpaid_lockup_is_more_than_twice_the_expected_amount() {
        assert_eq!(planned("submarine-overpaid:liquid").funded_sat(), 3_521);
        assert_eq!(planned("submarine-overpaid:bitcoin").funded_sat(), 50_403);
        for expected_sat in [1, 521, 2_999, 3_000, 25_201, 10_000_000] {
            assert!(overpaid_sat(expected_sat) > 2 * expected_sat);
            assert!(overpaid_sat(expected_sat) >= expected_sat + 3_000);
        }
        let scenario = Scenario::parse("submarine-overpaid").unwrap();
        assert!(scenario.refunds());
        assert_eq!(planned("submarine-overpaid:liquid").inbound_msat(), 0);
    }

    #[test]
    fn a_bolt12_invoice_is_paid_like_any_other() {
        let swap = planned("submarine-bolt12:liquid");
        assert_eq!((swap.funded_sat(), swap.inbound_msat()), (521, 500_000));
        assert_eq!(swap.outbound_msat(), 0);
        assert!(!swap.spec.scenario.refunds());
    }

    #[test]
    fn a_direct_payment_takes_the_wallet_and_not_the_node() {
        let swap = planned("reverse-mrh:liquid");
        assert_eq!((swap.funded_sat(), swap.outbound_msat()), (451, 0));
        assert!(Spec::parse("reverse-mrh:bitcoin").is_err());
        assert!(planned_at("reverse-mrh:liquid", 452).is_err());
        let short = Capacity {
            liquid_sat: 451 + LIQUID_LOCKUP_FEE_RESERVE_SAT - 1,
            ..Capacity::default()
        };
        assert_eq!(short.shortages(&[swap]).len(), 1);
    }

    fn direct_record() -> Record {
        let mut record = record("reverse-mrh");
        let funding = record.funding.as_mut().unwrap();
        funding.amount_sat = 451;
        funding.tx_fee_sat = Some(26);
        record
    }

    #[test]
    fn a_direct_payment_is_accounted_for_exactly() {
        let mut record = direct_record();
        assert_eq!(hint_problem(&record), None);
        record.verified_sat = Some(451);
        let lines = accounts(&record, None);
        assert!(lines[..2].iter().all(|line| line.starts_with("EXACT")));
        assert_eq!(lines[2], "total cost 26 sat, the transaction fee");
        record.verified_sat = Some(452);
        assert!(accounts(&record, None)[1].starts_with("MISMATCH"));
        record.funding.as_mut().unwrap().amount_sat = 450;
        assert!(hint_problem(&record).is_some());
        assert!(accounts(&record, None)[0].starts_with("MISMATCH"));
    }

    #[test]
    fn a_direct_payment_goes_to_our_address_and_is_resumed_from_its_record_only() {
        let mut direct = direct_record();
        assert_eq!(direct.lockup_output(), ("d".to_string(), 451));
        assert_eq!(next_step(&direct), Step::Unfunded);
        assert!(!looks_for_lockup(&direct));
        assert!(looks_for_lockup(&record("submarine")));
        assert_eq!(record("submarine").lockup_output().0, "a");
        let tx = SignedTx {
            txid: "bb".to_string(),
            fee_sat: 26,
            hex: "00".to_string(),
        };
        direct.set_lockup_tx(Some(&tx), 0, 1);
        assert_eq!(next_step(&direct), Step::Rebroadcast);
        direct.set_lockup_sent();
        assert_eq!(next_step(&direct), Step::Drive);
    }

    #[tokio::test]
    async fn the_invoice_of_a_direct_payment_is_never_paid() {
        let dir = TempDir::new();
        let env = env(&dir, &boltz_saying(r#"{"status":"swap.expired"}"#));
        let (node, log) = fake_node(&dir);
        let waited =
            await_boltz_lockup(&env, &node, &mut direct_record(), true, async || false).await;
        assert!(waited.unwrap_err().to_string().contains("never pays"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!log.exists());
    }

    #[test]
    fn amounts_out_of_range_are_refused() {
        assert!(planned_at("reverse:liquid:499", 0).is_err());
        assert!(planned_at("reverse:liquid:25000001", 0).is_err());
        assert!(planned_at("submarine-refund:liquid", 260).is_ok());
        assert!(planned_at("submarine-refund:liquid", 261).is_err());
        assert!(planned_at("reverse:liquid", 472).is_err());
    }

    #[test]
    fn routing_fee_limit_is_half_a_percent_or_fifty_sat() {
        assert_eq!(routing_fee_limit_msat(500), 50_000);
        assert_eq!(routing_fee_limit_msat(10_000), 50_000);
        assert_eq!(routing_fee_limit_msat(25_000), 125_000);
    }

    #[test]
    fn plans_are_refused_for_what_is_missing() {
        let reverse = [planned("reverse:bitcoin"), planned("reverse:liquid")];
        let exact = Capacity {
            spendable_msat: 25_125_000 + 550_000,
            ..Capacity::default()
        };
        assert!(exact.shortages(&reverse).is_empty());
        let short = Capacity {
            spendable_msat: exact.spendable_msat - 1,
            ..exact
        };
        assert_eq!(short.shortages(&reverse).len(), 1);

        let submarine = [planned("submarine:liquid")];
        let wallet = Capacity {
            receivable_msat: 500_000,
            liquid_sat: 521 + LIQUID_LOCKUP_FEE_RESERVE_SAT,
            ..Capacity::default()
        };
        assert!(wallet.shortages(&submarine).is_empty());
        assert_eq!(Capacity::default().shortages(&submarine).len(), 2);
        assert_eq!(
            Capacity::default()
                .shortages(&[planned("submarine-refund:liquid")])
                .len(),
            1
        );
    }

    #[test]
    fn millisatoshis_are_shown_in_satoshis() {
        assert_eq!(sat_text(1_000), "1 sat");
        assert_eq!(sat_text(1_005), "1.005 sat");
        assert_eq!(sat_text(-20), "-0.020 sat");
    }

    #[test]
    fn a_reverse_swap_is_accounted_for_exactly() {
        let mut record = record("reverse");
        record.verified_sat = Some(471);
        record.end = Some(end("claim", 471, 20));
        record.node_paid = Some(NodePaid {
            amount_msat: 500_000,
            sent_msat: 501_005,
        });
        let lines = accounts(&record, Some(451));
        assert!(lines[..3].iter().all(|line| line.starts_with("EXACT")));
        assert_eq!(lines[3], "total cost 50.005 sat");
        assert!(accounts(&record, Some(450))[1].starts_with("MISMATCH"));
        record.verified_sat = Some(470);
        assert!(accounts(&record, None)[0].starts_with("MISMATCH"));
    }

    #[test]
    fn a_submarine_swap_is_accounted_for_exactly() {
        let mut record = record("submarine");
        let funding = record.funding.as_mut().unwrap();
        funding.broadcast = true;
        funding.tx_fee_sat = Some(41);
        funding.lockups = 2;
        record.node_received_msat = Some(500_000);
        let lines = accounts(&record, None);
        assert!(lines[..2].iter().all(|line| line.starts_with("EXACT")));
        assert_eq!(lines.last().unwrap(), "total cost 42 sat");
        record.funding.as_mut().unwrap().amount_sat = 520;
        assert!(accounts(&record, None)[0].starts_with("MISMATCH"));
    }

    #[test]
    fn a_refund_costs_both_transaction_fees() {
        let mut record = record("submarine-refund");
        let funding = record.funding.as_mut().unwrap();
        funding.amount_sat = 260;
        funding.broadcast = true;
        funding.tx_fee_sat = Some(26);
        record.end = Some(end("refund", 260, 20));
        let lines = accounts(&record, Some(240));
        assert!(lines[..2].iter().all(|line| line.starts_with("EXACT")));
        assert_eq!(lines.last().unwrap(), "total cost 46 sat");
    }

    #[test]
    fn the_report_tells_how_boltz_took_the_lockup() {
        let mut record = record("submarine");
        record.accepted_confirmed = Some(false);
        assert!(record.zero_conf_text().contains("our unconfirmed lockup"));
        record.accepted_confirmed = Some(true);
        assert!(record.zero_conf_text().contains("had confirmed"));
        record.zero_conf_rejected = Some(true);
        assert!(record.zero_conf_text().contains("rejected"));
    }

    #[test]
    fn a_signed_lockup_is_resumed_until_it_is_known_to_be_out() {
        let dir = TempDir::new();
        let env = env(&dir, BOLTZ_DOWN);
        let mut record = record("submarine");
        assert_eq!(next_step(&record), Step::Unfunded);
        let tx = SignedTx {
            txid: "bb".to_string(),
            fee_sat: 30,
            hex: "00".to_string(),
        };
        record.set_lockup_tx(Some(&tx), 1, 2);
        record.save(&env).unwrap();

        let mut stored = records(&env).unwrap().remove(0);
        assert_eq!(next_step(&stored), Step::Rebroadcast);
        assert_eq!(stored.funded_sat(), None);
        stored.set_lockup_sent();
        assert_eq!(next_step(&stored), Step::Drive);
        assert_eq!(stored.funded_sat(), Some(521));
    }

    #[test]
    fn a_payment_is_over_only_when_the_node_will_not_retry() {
        let mut record = record("reverse");
        assert!(payment_is_over(&record, 10));
        record.mark_at("paying", 100);
        assert!(!payment_is_over(&record, 200));
        assert!(payment_is_over(&record, 101 + LOCKUP_WAIT.as_secs()));
        record.payment_error = Some("no route".to_string());
        assert!(payment_is_over(&record, 200));
        record.last_status = "transaction.mempool".to_string();
        assert!(!payment_is_over(&record, 200));
    }

    #[tokio::test]
    async fn a_resumed_reverse_swap_is_looked_up_and_not_paid() {
        let dir = TempDir::new();
        let env = env(&dir, &boltz_saying(r#"{"status":"swap.expired"}"#));
        let (node, log) = fake_node(&dir);
        let mut record = record("reverse");
        let waited = await_boltz_lockup(&env, &node, &mut record, false, async || false).await;
        assert!(waited.is_err());
        let asked = std::fs::read_to_string(log).unwrap();
        assert!(
            asked.contains("listpays") && !asked.contains("xpay"),
            "{asked}"
        );
    }

    #[tokio::test]
    async fn nothing_is_paid_unless_the_record_was_stored() {
        let dir = TempDir::new();
        let env = env(&dir, &boltz_saying(r#"{"status":"swap.expired"}"#));
        let (node, log) = fake_node(&dir);
        let mut record = record("reverse");
        record.id = "../x".to_string();
        let waited = await_boltz_lockup(&env, &node, &mut record, true, async || false).await;
        assert!(waited.unwrap_err().to_string().contains("swap id"));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!log.exists());
    }

    #[tokio::test]
    async fn a_lockup_on_our_own_chain_source_is_claimed_whatever_boltz_says() {
        let dir = TempDir::new();
        let env = env(&dir, &boltz_saying(r#"{"status":"swap.expired"}"#));
        let (node, _) = fake_node(&dir);
        let waited =
            await_boltz_lockup(&env, &node, &mut record("reverse"), false, async || true).await;
        assert!(waited.is_ok());
    }

    fn outpoint(txid: &str, vout: u32) -> Outpoint {
        Outpoint {
            txid: txid.to_string(),
            vout,
        }
    }

    fn at(txid: &str, amount_sat: u64, confirmed: bool) -> AtAddress {
        AtAddress {
            outpoint: outpoint(txid, 0),
            amount_sat,
            confirmed,
        }
    }

    fn verified(txid: &str, amount_sat: u64, confirmed: bool) -> Verified {
        Verified {
            outpoint: outpoint(txid, 0),
            amount_sat,
            confirmed,
        }
    }

    #[test]
    fn the_new_scenarios_are_read() {
        assert_eq!(
            Spec::parse("reverse-dust-first:bitcoin").unwrap().scenario,
            Scenario::ReverseDustFirst
        );
        assert_eq!(
            Spec::parse("submarine-expired:liquid:1000").unwrap(),
            Spec {
                scenario: Scenario::SubmarineExpired,
                chain: OnChain::Liquid,
                amount_sat: Some(1_000)
            }
        );
    }

    #[test]
    fn a_dust_first_swap_pays_the_dust_and_the_invoice() {
        let swap = planned("reverse-dust-first:liquid");
        assert_eq!(swap.amount_sat, 4 * LIQUID_DUST_SAT);
        assert_eq!(swap.predicted_sat, 1_200 - 3 - 27);
        assert_eq!(swap.funded_sat(), LIQUID_DUST_SAT);
        assert_eq!(swap.outbound_msat(), 1_200_000 + 50_000);
        assert_eq!(swap.inbound_msat(), 0);
        assert_eq!(
            planned("reverse-dust-first:bitcoin").funded_sat(),
            BITCOIN_DUST_SAT
        );
        assert_eq!(planned("reverse-dust-first:bitcoin").amount_sat, 25_000);
        assert!(planned_at("reverse-dust-first:liquid:500", 0).is_err());
        assert!(planned_at("reverse-dust-first:liquid:700", 0).is_ok());
        let short = Capacity {
            spendable_msat: swap.outbound_msat(),
            liquid_sat: LIQUID_DUST_SAT + LIQUID_LOCKUP_FEE_RESERVE_SAT - 1,
            ..Capacity::default()
        };
        assert_eq!(short.shortages(&[swap]).len(), 1);
        let record = record("reverse-dust-first");
        assert!(record.pays_lockup() && record.lockup_address_is_unique());
        assert_eq!(record.lockup_output().0, "a");
        assert_eq!(next_step(&record), Step::Unfunded);
    }

    #[test]
    fn an_expired_invoice_is_planned_without_cost() {
        let swap = planned_at("submarine-expired:liquid", 1_000_000).unwrap();
        assert_eq!(
            (swap.funded_sat(), swap.inbound_msat(), swap.outbound_msat()),
            (0, 0, 0)
        );
        assert!(Capacity::default().shortages(&[swap]).is_empty());
        assert!(!Scenario::SubmarineExpired.pays_onchain());
    }

    #[test]
    fn only_the_librarys_own_expiry_error_passes() {
        let refused = |error| expired_refusal_problem(&Err(error));
        assert_eq!(
            refused(Error::Protocol(EXPIRED_INVOICE_ERROR.to_string())),
            None
        );
        assert!(refused(Error::Protocol("Invoice network mismatch".to_string())).is_some());
        let boltz = refused(Error::HTTPStatusNotSuccess(
            boltz_client::reqwest::StatusCode::BAD_REQUEST,
            serde_json::json!({"error": "invoice expired"}),
        ));
        assert!(boltz.unwrap().contains("Boltz was asked"));
        assert!(expired_refusal_problem(&Ok("x1".to_string()))
            .unwrap()
            .contains("x1"));
    }

    #[test]
    fn a_swap_boltz_has_for_the_invoice_or_the_key_is_found() {
        let details = |key_index: u32| {
            serde_json::json!({
                "tree": {
                    "claimLeaf": {"output": "51", "version": 192},
                    "refundLeaf": {"output": "51", "version": 192}
                },
                "keyIndex": key_index, "lockupAddress": "a", "serverPublicKey": KEY,
                "timeoutBlockHeight": 1
            })
        };
        let entry = |id: &str, invoice: &str, key_index: u32| {
            serde_json::json!({
                "id": id, "type": "submarine", "status": "swap.created", "createdAt": 1,
                "from": "L-BTC", "to": "BTC", "invoice": invoice,
                "refundDetails": details(key_index)
            })
        };
        let entries: Vec<SwapRestoreResponse> = serde_json::from_value(serde_json::json!([
            entry("a1", "lnbc1", 4),
            entry("a2", "lnbc2", 5)
        ]))
        .unwrap();
        assert!(seen_by_boltz(&entries, "lnbc9", 6).is_empty());
        assert_eq!(
            seen_by_boltz(&entries, "lnbc2", 6),
            ["Boltz has swap a2 with the expired invoice"]
        );
        assert_eq!(
            seen_by_boltz(&entries, "lnbc9", 4),
            ["Boltz has swap a1 with key index 4"]
        );
        let gap = u64::from(RESTORE_GAP);
        assert!(restore_covers(&entries, 6));
        assert!(restore_covers(&entries, 5 + gap - 1));
        assert!(!restore_covers(&entries, 5 + gap));
        assert!(!restore_covers(&[], 0));
    }

    #[test]
    fn boltz_lockup_is_the_largest_output_that_is_not_the_dust() {
        let outputs = [
            at("dust", 300, true),
            at("boltz", 1_170, false),
            at("x", 5, false),
        ];
        assert_eq!(
            boltz_output(&outputs, &outpoint("dust", 0)),
            Some(at("boltz", 1_170, false))
        );
        assert_eq!(boltz_output(&outputs[..1], &outpoint("dust", 0)), None);
    }

    #[test]
    fn only_lockup_not_confirmed_next_to_the_dust_proves_the_fix() {
        let lockup = at("boltz", 1_170, false);
        let taken = || Ok(verified("boltz", 1_170, false));
        let judge = |by_default, zero_conf, unchanged| {
            judge_refusal(by_default, zero_conf, &lockup, 1_170, unchanged)
        };
        assert!(matches!(
            judge(Err(&Error::LockupNotConfirmed), taken(), true),
            Some(Refusal::Proven(_))
        ));
        let amount = Error::Protocol("Lockup amount is below the expected amount".to_string());
        assert!(matches!(
            judge(Err(&amount), taken(), true),
            Some(Refusal::Wrong(text)) if text.contains("amount error")
        ));
        assert!(matches!(
            judge(Ok(verified("dust", 300, true)), taken(), true),
            Some(Refusal::Wrong(_))
        ));
        assert!(matches!(
            judge(
                Err(&Error::LockupNotConfirmed),
                Ok(verified("dust", 300, true)),
                true
            ),
            Some(Refusal::Wrong(_))
        ));
        assert_eq!(judge(Err(&Error::LockupNotConfirmed), taken(), false), None);
        let down = Error::HTTP("down".to_string());
        assert_eq!(judge(Err(&down), taken(), true), None);
        assert_eq!(
            judge(
                Err(&Error::LockupNotConfirmed),
                Err(&Error::LockupNotVisible),
                true
            ),
            None
        );
        assert!(matches!(
            judge_refusal(
                Err(&Error::LockupNotConfirmed),
                taken(),
                &lockup,
                1_171,
                true
            ),
            Some(Refusal::Wrong(_))
        ));
    }

    #[test]
    fn the_claim_of_a_dust_first_swap_spends_boltz_lockup_alone() {
        let mut record = record("reverse-dust-first");
        check_claim_inputs(&mut record, &[outpoint("boltz", 0)]);
        assert_eq!(record.problems.len(), 1);
        record.problems.clear();
        record.lockup = Some(outpoint("boltz", 0));
        record.dust = Some(outpoint("dust", 1));
        check_claim_inputs(&mut record, &[outpoint("boltz", 0)]);
        assert!(record.problems.is_empty());
        for spent in [
            vec![outpoint("boltz", 0), outpoint("dust", 1)],
            vec![outpoint("dust", 1)],
            vec![],
        ] {
            check_claim_inputs(&mut record, &spent);
            assert_eq!(record.problems.len(), 1, "{spent:?}");
            record.problems.clear();
        }
        record.lockup = record.dust.clone();
        check_claim_inputs(&mut record, &[outpoint("dust", 1)]);
        assert!(record.problems[0].contains("verified as Boltz's lockup"));
    }

    #[test]
    fn the_dust_is_a_known_loss_in_the_cost() {
        let mut record = record("reverse-dust-first");
        let funding = record.funding.as_mut().unwrap();
        funding.amount_sat = 300;
        funding.tx_fee_sat = Some(26);
        funding.txid = Some("dd".to_string());
        assert_eq!(dust_loss_sat(&record), 0);
        record.funding.as_mut().unwrap().broadcast = true;
        assert_eq!(dust_loss_sat(&record), 326);
        record.dust = Some(outpoint("dd", 1));
        record.unconfirmed_refused = Some(true);
        record.verified_sat = Some(471);
        record.end = Some(end("claim", 471, 20));
        record.node_paid = Some(NodePaid {
            amount_msat: 500_000,
            sent_msat: 501_005,
        });
        let lines = accounts(&record, Some(451));
        assert!(lines[..3].iter().all(|line| line.starts_with("EXACT")));
        assert_eq!(lines[3], "total cost 376.005 sat");
        assert!(lines[4].starts_with("KNOWN LOSS 326 sat: 300 sat dust in dd:1"));
        assert!(lines[5].starts_with("PROVEN"));
    }
}
