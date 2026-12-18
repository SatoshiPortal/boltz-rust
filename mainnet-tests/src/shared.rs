//! What the chain and the Lightning flows have in common: the clients, the
//! stored records, and the steps that keep funds reachable.
//!
//! Two rules hold throughout. A transaction or payment is stored before it
//! leaves this process, so a crash never loses sight of it. And Boltz's
//! status only ever speeds a swap up: what our own chain source says is
//! claimable or refundable is claimed or refunded whatever Boltz reports.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, ensure, Context, Result};
use boltz_client::boltz::{BoltzApiClientV2, GetSwapResponse, SwapRestoreResponse};
use boltz_client::error::Error;
use boltz_client::fees::Fee;
use boltz_client::network::{BitcoinChain, Chain, LiquidChain};
use boltz_client::swaps::{BtcLikeTransaction, ChainClient};
use boltz_client::util::secrets::SwapMasterKey;
use boltz_client::{Bolt11Invoice, Keypair, PublicKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::btc::BtcWallet;
use crate::lbtc::LbtcWallet;
use crate::vault::{checked_floor, Vault};

pub(crate) const BITCOIN: Chain = Chain::Bitcoin(BitcoinChain::Bitcoin);
pub(crate) const LIQUID: Chain = Chain::Liquid(LiquidChain::Liquid);

const LIQUID_FEE_RATE: f64 = 0.1;
const BITCOIN_DUST_SAT: u64 = 330;
const LIQUID_DUST_SAT: u64 = 100;
/// More than any claim or refund of one lockup takes, in virtual bytes.
const BITCOIN_SPEND_VSIZE: f64 = 180.0;
const LIQUID_SPEND_VSIZE: f64 = 400.0;

pub(crate) const LOCKUP_WAIT: Duration = Duration::from_secs(6 * 60 * 60);
pub(crate) const SETTLE_WAIT: Duration = Duration::from_secs(60 * 60);
const INDEX_WAIT: Duration = Duration::from_secs(10 * 60);
/// The block of keys Boltz's restore scan reads at a time.
pub(crate) const RESTORE_GAP: u32 = 100;
const BROADCAST_WAIT: Duration = Duration::from_secs(3 * 60);
const BROADCAST_RETRY: Duration = Duration::from_secs(5);
/// How often our own chain source is asked whether a swap can go on while
/// Boltz's status says nothing of it.
const PROBE_EVERY: Duration = Duration::from_secs(60);
const REFUND_RETRY: Duration = Duration::from_secs(10);

/// Statuses that let a refund start. Boltz co-signs one for a swap it gave
/// up, and an expired swap is one.
pub(crate) const REFUNDABLE: [&str; 5] = [
    "transaction.lockupFailed",
    "swap.expired",
    "invoice.failedToPay",
    "transaction.failed",
    "transaction.refunded",
];

pub(crate) const KEY_PATH: &str = "key-path";
pub(crate) const SCRIPT_PATH: &str = "script-path";

/// A transaction of the test wallet, signed and not sent.
#[derive(Clone, Debug)]
pub struct SignedTx {
    pub txid: String,
    pub fee_sat: u64,
    pub hex: String,
}

/// Our claim or refund. Stored before it is broadcast.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub(crate) struct End {
    pub kind: String,
    pub txid: String,
    pub path: String,
    pub input_sat: u64,
    pub fee_sat: Option<u64>,
    pub vsize: u64,
    pub at: u64,
    pub broadcast: bool,
}

/// A stored swap.
pub(crate) trait Tracked {
    fn id(&self) -> &str;
    fn label(&self) -> String;
    fn save(&self, env: &Env) -> Result<()>;
    fn timeline(&self) -> &[(String, u64)];
    fn timeline_mut(&mut self) -> &mut Vec<(String, u64)>;
    fn problems_mut(&mut self) -> &mut Vec<String>;
    fn error_mut(&mut self) -> &mut Option<String>;
    fn last_status(&self) -> &str;
    fn last_status_mut(&mut self) -> &mut String;
    fn end(&self) -> Option<&End>;
    fn end_mut(&mut self) -> &mut Option<End>;

    /// Takes over the rest of what Boltz reports with a status.
    fn observe(&mut self, _state: &GetSwapResponse) {}

    /// Looks at our own chain source after each status.
    async fn follow(&mut self, _env: &Env) {}

    fn mark_at(&mut self, event: &str, at: u64) {
        if self.marked(event).is_none() {
            self.timeline_mut().push((event.to_string(), at));
        }
    }

    fn mark(&mut self, event: &str) {
        self.mark_at(event, now());
    }

    fn marked(&self, event: &str) -> Option<u64> {
        self.timeline()
            .iter()
            .find(|(seen, _)| seen == event)
            .map(|(_, at)| *at)
    }

    fn seconds_between(&self, from: &str, to: &str) -> Option<u64> {
        Some(self.marked(to)?.saturating_sub(self.marked(from)?))
    }

    /// Notes what did not go as the scenario demands. It fails the scenario
    /// in the end and never stops the swap.
    fn problem(&mut self, problem: String)
    where
        Self: Sized,
    {
        say(self, &format!("PROBLEM: {problem}"));
        if !self.problems_mut().contains(&problem) {
            self.problems_mut().push(problem);
        }
    }

    fn end_broadcast(&self) -> bool {
        self.end().is_some_and(|end| end.broadcast)
    }

    /// Stores the record where a failure to do so must not stop the swap.
    fn keep(&self, env: &Env)
    where
        Self: Sized,
    {
        if let Err(error) = self.save(env) {
            say(self, &format!("Could not store the record: {error:#}"));
        }
    }
}

/// A stored swap the test wallet may have to pay a lockup for.
pub(crate) trait Fundable: Tracked {
    fn pays_lockup(&self) -> bool;
    fn lockup_chain(&self) -> Chain;
    fn lockup_output(&self) -> (String, u64);
    /// Whether a payment to the address of [`Self::lockup_output`] can only
    /// be the one for this swap.
    fn lockup_address_is_unique(&self) -> bool {
        true
    }
    fn ended(&self) -> bool;
    fn lockup_txid(&self) -> Option<&str>;
    /// The signed lockup transaction, while it is not known to be out.
    fn unsent_lockup_tx(&self) -> Option<&str>;
    /// Stores the signed transaction, which pays `lockups` swaps, this one
    /// at `position`. `None` takes it back.
    fn set_lockup_tx(&mut self, tx: Option<&SignedTx>, position: u64, lockups: u64);
    fn set_lockup_sent(&mut self);
    /// A lockup the wallet turns out to have paid.
    fn set_lockup_found(&mut self, txid: String, fee_sat: u64);
    /// Chain our claim or refund pays on.
    fn payout_chain(&self) -> Chain;
    /// Completes the record from its stored end, once that is broadcast.
    fn end_found(&mut self);
}

/// What `resume` has to do with a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    Ended,
    /// Created at Boltz, and no lockup transaction was ever signed for it.
    Unfunded,
    /// The lockup transaction is signed and may not have gone out.
    Rebroadcast,
    Drive,
}

pub(crate) fn next_step(record: &impl Fundable) -> Step {
    if record.ended() {
        Step::Ended
    } else if !record.pays_lockup() {
        Step::Drive
    } else if record.unsent_lockup_tx().is_some() {
        Step::Rebroadcast
    } else if record.lockup_txid().is_none() {
        Step::Unfunded
    } else {
        Step::Drive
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
    pub(crate) fn keys(&self, index: u64) -> Result<(Keypair, PublicKey)> {
        let keys = self.master.derive_swapkey(index).map_err(lib)?;
        Ok((keys, PublicKey::new(keys.public_key())))
    }

    pub(crate) fn fee(&self, chain: Chain) -> Fee {
        Fee::Relative(self.fee_rate(chain))
    }

    fn fee_rate(&self, chain: Chain) -> f64 {
        match chain {
            Chain::Bitcoin(_) => self.btc_fee_rate,
            Chain::Liquid(_) => LIQUID_FEE_RATE,
        }
    }

    pub(crate) async fn tip(&self, chain: Chain) -> Result<u32> {
        match chain {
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
        }
        .map_err(lib)
    }

    /// Whether our own chain source has `height` on `chain`.
    pub(crate) async fn reached(&self, chain: Chain, height: u32) -> bool {
        self.tip(chain).await.is_ok_and(|tip| tip >= height)
    }

    pub(crate) async fn swap_state(&self, swap_id: &str) -> Result<GetSwapResponse> {
        self.boltz.get_swap(swap_id).await.map_err(lib)
    }

    /// First swap key index no swap of this seed has used, as Boltz tells.
    pub(crate) async fn key_floor(&self) -> Result<u64> {
        let highest = self
            .boltz
            .post_swap_restore_index(
                &self.master.get_master_xpub().to_string(),
                Some("m".to_string()),
                None,
            )
            .await
            .map_err(lib)?
            .index;
        checked_floor(highest)
    }

    async fn knows_tx(&self, tx: &BtcLikeTransaction) -> bool {
        match tx {
            BtcLikeTransaction::Bitcoin(tx) => match self.chain_client.bitcoin_client() {
                Some(client) => client.get_tx(tx.compute_txid()).await.is_ok(),
                None => false,
            },
            BtcLikeTransaction::Liquid(tx) => match self.chain_client.liquid_client() {
                Some(client) => client.get_tx(tx.txid()).await.is_ok(),
                None => false,
            },
        }
    }

    /// Broadcasts `tx`, again after an error until [`BROADCAST_WAIT`] is
    /// over. A transaction the network already has counts as broadcast.
    pub(crate) async fn broadcast(&self, tx: &BtcLikeTransaction) -> Result<String> {
        let started = Instant::now();
        loop {
            let error = match self.chain_client.broadcast_tx(tx).await {
                Ok(txid) => return Ok(txid),
                Err(error) => error,
            };
            if already_broadcast(&error.message()) || self.knows_tx(tx).await {
                return Ok(txid_of(tx));
            }
            if !transient(&error) || started.elapsed() > BROADCAST_WAIT {
                return Err(lib(error));
            }
            tokio::time::sleep(BROADCAST_RETRY).await;
        }
    }

    /// Every swap Boltz's restore endpoint returns for the seed.
    /// Every swap Boltz restores for this seed. Boltz scans the keys in blocks
    /// of [`RESTORE_GAP`] and stops at the first block without a swap.
    pub(crate) async fn restore_entries(&self) -> Result<Vec<SwapRestoreResponse>> {
        let xpub = self.master.get_master_xpub().to_string();
        when_indexed(BROADCAST_RETRY, async || {
            self.boltz
                .post_swap_restore(&xpub, Some("m".to_string()), Some(RESTORE_GAP))
                .await
        })
        .await
    }

    pub(crate) async fn restore_entry(&self, swap_id: &str) -> Result<SwapRestoreResponse> {
        self.restore_entries()
            .await?
            .into_iter()
            .find(|entry| entry.id == swap_id)
            .context("Boltz's restore endpoint does not return this swap")
    }

    /// The least a lockup on `chain` has to hold for a claim or refund of it
    /// to pay out more than dust.
    pub(crate) fn least_spendable_sat(&self, chain: Chain) -> u64 {
        least_spendable_sat(chain, self.fee_rate(chain))
    }
}

pub(crate) fn least_spendable_sat(chain: Chain, fee_rate: f64) -> u64 {
    let (vsize, dust_sat) = match chain {
        Chain::Bitcoin(_) => (BITCOIN_SPEND_VSIZE, BITCOIN_DUST_SAT),
        Chain::Liquid(_) => (LIQUID_SPEND_VSIZE, LIQUID_DUST_SAT),
    };
    (vsize * fee_rate).ceil() as u64 + dust_sat
}

/// Writes `bytes` to a new file next to `path` and flushes it to disk.
pub(crate) fn staged(path: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let staging = path.with_extension(format!("tmp{}", std::process::id()));
    if staging.exists() {
        fs::remove_file(&staging)?;
    }
    let mut file = private_file(&staging)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(staging)
}

fn private_file(path: &Path) -> Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    Ok(fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}

/// Puts `bytes` at `path` in one step. Fails if something is there already.
pub(crate) fn create_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let staging = staged(path, bytes)?;
    let linked = fs::hard_link(&staging, path);
    fs::remove_file(&staging)?;
    linked.with_context(|| format!("{} exists already or cannot be created", path.display()))?;
    sync_dir(path)
}

/// Replaces `path` in one step, so a crash leaves the old content or the new.
pub(crate) fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::rename(staged(path, bytes)?, path)?;
    sync_dir(path)
}

fn sync_dir(path: &Path) -> Result<()> {
    let dir = path.parent().context("A file has a directory")?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

/// Stores a record for the first time. A swap id that is taken is refused,
/// so no answer of Boltz can replace the record of an open swap.
pub(crate) fn store_new(path: &Path, record: &impl Serialize) -> Result<()> {
    create_file(path, &serde_json::to_vec_pretty(record)?)
}

pub(crate) fn store(path: &Path, record: &impl Serialize) -> Result<()> {
    replace_file(path, &serde_json::to_vec_pretty(record)?)
}

/// Every record that can be read. One that cannot is named and left out, so
/// that it does not keep the others from being resumed.
pub(crate) fn load_all<T: DeserializeOwned>(files: Vec<PathBuf>) -> Vec<T> {
    files
        .into_iter()
        .filter_map(|path| {
            let record = fs::read(&path)
                .map_err(anyhow::Error::from)
                .and_then(|bytes| Ok(serde_json::from_slice(&bytes)?));
            match record {
                Ok(record) => Some(record),
                Err(error) => {
                    println!("UNREADABLE RECORD {}: {error}", path.display());
                    None
                }
            }
        })
        .collect()
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or_default()
}

pub(crate) fn clock() -> String {
    let seconds = now() % 86_400;
    format!(
        "{:02}:{:02}:{:02}Z",
        seconds / 3_600,
        seconds % 3_600 / 60,
        seconds % 60
    )
}

pub(crate) fn say(record: &impl Tracked, message: &str) {
    println!(
        "[{}] {} {} | {message}",
        clock(),
        record.id(),
        record.label()
    );
}

pub(crate) fn lib(error: Error) -> anyhow::Error {
    anyhow!("{}", error.message())
}

pub(crate) fn decode_bolt11(invoice: &str) -> Result<Bolt11Invoice> {
    Bolt11Invoice::from_str(invoice)
        .map_err(|error| anyhow!("The invoice does not decode: {error}"))
}

/// Errors that pass on their own: the chain source lags behind what Boltz
/// announced, or a server did not answer.
fn transient(error: &Error) -> bool {
    match error {
        Error::LockupNotConfirmed
        | Error::LockupNotVisible
        | Error::Electrum(_)
        | Error::HTTP(_)
        | Error::IO(_) => true,
        Error::HTTPStatusNotSuccess(status, _) => {
            status.is_server_error() || status.as_u16() == 429
        }
        _ => false,
    }
}

/// Whether Boltz answered and refused, and would do so again.
pub(crate) fn refused(error: &Error) -> bool {
    matches!(error, Error::HTTPStatusNotSuccess(status, _) if status.is_client_error())
        && !transient(error)
}

pub(crate) fn mentions(message: &str, phrases: &[&str]) -> bool {
    let message = message.to_lowercase();
    phrases.iter().any(|phrase| message.contains(phrase))
}

fn already_broadcast(message: &str) -> bool {
    mentions(
        message,
        &[
            "already in block chain",
            "already in utxo set",
            "already in mempool",
            "txn-already-known",
            "txn-already-in-mempool",
        ],
    )
}

/// Whether a transaction was refused because others spend its inputs.
fn inputs_spent(message: &str) -> bool {
    mentions(
        message,
        &[
            "missingorspent",
            "missing-inputs",
            "missing inputs",
            "txn-mempool-conflict",
            "rejecting replacement",
        ],
    )
}

/// Repeats `call` every `poll` while it fails with a [`transient`] error,
/// for at most [`INDEX_WAIT`].
pub(crate) async fn when_indexed<T>(
    poll: Duration,
    mut call: impl AsyncFnMut() -> Result<T, Error>,
) -> Result<T> {
    let started = Instant::now();
    loop {
        match call().await {
            Err(error) if transient(&error) && started.elapsed() < INDEX_WAIT => {
                tokio::time::sleep(poll).await;
            }
            result => return result.map_err(lib),
        }
    }
}

pub(crate) fn txid_of(tx: &BtcLikeTransaction) -> String {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.compute_txid().to_string(),
        BtcLikeTransaction::Liquid(tx) => tx.txid().to_string(),
    }
}

/// Fee of a transaction spending `input_sat`.
fn fee_of(tx: &BtcLikeTransaction, input_sat: u64) -> Option<u64> {
    let mut total: u64 = 0;
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => {
            for output in &tx.output {
                total = total.checked_add(output.value.to_sat())?;
            }
            input_sat.checked_sub(total)
        }
        BtcLikeTransaction::Liquid(tx) => {
            for output in tx.output.iter().filter(|output| output.is_fee()) {
                total = total.checked_add(output.value.explicit()?)?;
            }
            Some(total)
        }
    }
}

fn vsize_of(tx: &BtcLikeTransaction) -> u64 {
    match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.vsize() as u64,
        BtcLikeTransaction::Liquid(tx) => tx.discount_vsize() as u64,
    }
}

fn path_of(tx: &BtcLikeTransaction) -> &'static str {
    let witness = match tx {
        BtcLikeTransaction::Bitcoin(tx) => tx.input.first().map(|input| input.witness.len()),
        BtcLikeTransaction::Liquid(tx) => tx
            .input
            .first()
            .map(|input| input.witness.script_witness.len()),
    };
    match witness {
        Some(1) => KEY_PATH,
        _ => SCRIPT_PATH,
    }
}

pub(crate) fn chain_of_symbol(symbol: &str) -> Result<Chain> {
    match symbol {
        "BTC" => Ok(BITCOIN),
        "L-BTC" => Ok(LIQUID),
        other => bail!("Unexpected currency {other}"),
    }
}

pub(crate) fn received_in(
    chain: Chain,
    txid: &str,
    btc: &BtcWallet,
    lbtc: &LbtcWallet,
) -> Result<Option<u64>> {
    match chain {
        Chain::Bitcoin(_) => btc.received_in(txid),
        Chain::Liquid(_) => lbtc.received_in(txid),
    }
}

/// Why a wait is over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Reached {
    Status(String),
    /// Our own chain source lets the swap go on, whatever Boltz says.
    OnChain,
}

impl Reached {
    pub(crate) fn is_status(&self, wanted: &[&str]) -> bool {
        matches!(self, Self::Status(status) if wanted.contains(&status.as_str()))
    }
}

/// Polls Boltz until the swap reports one of `wanted`. `probe` asks our own
/// chain source whether the swap can go on: it is called when Boltz does not
/// answer, reports one of `fatal` or runs out of time, and every minute
/// otherwise, and ends the wait when it agrees.
pub(crate) async fn wait_for<R: Tracked>(
    env: &Env,
    record: &mut R,
    poll: Duration,
    wanted: &[&str],
    fatal: &[&str],
    limit: Duration,
    probe: impl AsyncFn() -> bool,
) -> Result<Reached> {
    let started = Instant::now();
    let mut probed: Option<Instant> = None;
    loop {
        let mut failed = None;
        match env.swap_state(record.id()).await {
            Ok(state) => {
                record.observe(&state);
                record.mark(&state.status);
                if *record.last_status_mut() != state.status {
                    *record.last_status_mut() = state.status.clone();
                    say(record, &format!("Boltz status: {}", state.status));
                    record.keep(env);
                }
                record.follow(env).await;
                if wanted.contains(&state.status.as_str()) {
                    return Ok(Reached::Status(state.status));
                }
                if fatal.contains(&state.status.as_str()) {
                    failed = Some(format!(
                        "Boltz reports {} while waiting for {wanted:?}",
                        state.status
                    ));
                }
            }
            Err(error) => {
                say(record, &format!("Status request failed: {error:#}"));
                record.follow(env).await;
            }
        }
        if failed.is_none() && started.elapsed() > limit {
            let last = record.last_status_mut().clone();
            failed = Some(format!(
                "Gave up waiting for {wanted:?}; last status {last}"
            ));
        }
        if failed.is_some() || probed.is_none_or(|at| at.elapsed() >= PROBE_EVERY) {
            if probe().await {
                say(record, "Our own chain source lets the swap go on");
                return Ok(Reached::OnChain);
            }
            probed = Some(Instant::now());
        }
        if let Some(failed) = failed {
            bail!(failed);
        }
        tokio::time::sleep(poll).await;
    }
}

/// Waits until a refund of the user's lockup can be tried: Boltz gave the
/// swap up, or `timeout` has passed on our own chain source.
pub(crate) async fn await_refundable<R: Tracked>(
    env: &Env,
    record: &mut R,
    poll: Duration,
    chain: Chain,
    timeout: u32,
    limit: Duration,
) -> Result<Reached> {
    wait_for(env, record, poll, &REFUNDABLE, &[], limit, async || {
        env.reached(chain, timeout).await
    })
    .await
}

/// Waits for the lockup timeout on our own chain source alone.
pub(crate) async fn await_timeout<R: Tracked>(
    env: &Env,
    record: &R,
    chain: Chain,
    timeout: u32,
    poll: Duration,
) {
    loop {
        match env.tip(chain).await {
            Ok(tip) if tip >= timeout => return,
            Ok(tip) => say(
                record,
                &format!("Waiting for the timeout: {chain} tip {tip}, timeout {timeout}"),
            ),
            Err(error) => say(record, &format!("Tip request failed: {error:#}")),
        }
        tokio::time::sleep(poll).await;
    }
}

/// Repeats `refund` until it gives a transaction the network accepts now. On
/// the script path that is one built for a timeout that has passed.
pub(crate) async fn build_refund<R: Tracked>(
    env: &Env,
    record: &R,
    chain: Chain,
    timeout: u32,
    refund: impl AsyncFn() -> Result<BtcLikeTransaction, Error>,
) -> Result<BtcLikeTransaction> {
    let started = Instant::now();
    loop {
        match refund().await {
            Ok(tx) => {
                if path_of(&tx) == SCRIPT_PATH && !env.reached(chain, timeout).await {
                    await_timeout(env, record, chain, timeout, PROBE_EVERY).await;
                }
                return Ok(tx);
            }
            Err(error) if started.elapsed() < INDEX_WAIT => {
                say(
                    record,
                    &format!("Refund not possible yet: {}", error.message()),
                );
                tokio::time::sleep(REFUND_RETRY).await;
            }
            Err(error) => {
                return Err(lib(error)).with_context(|| {
                    format!(
                    "No refund yet. From {chain} height {timeout} on, resume refunds without Boltz"
                )
                })
            }
        }
    }
}

/// Stores our claim or refund, broadcasts it, and only then judges it.
pub(crate) async fn finish<R: Tracked>(
    env: &Env,
    record: &mut R,
    kind: &str,
    tx: &BtcLikeTransaction,
    input_sat: u64,
    wanted_path: &str,
) -> Result<()> {
    let path = path_of(tx);
    let (fee_sat, vsize) = (fee_of(tx, input_sat), vsize_of(tx));
    *record.end_mut() = Some(End {
        kind: kind.to_string(),
        txid: txid_of(tx),
        path: path.to_string(),
        input_sat,
        fee_sat,
        vsize,
        at: now(),
        broadcast: false,
    });
    record.keep(env);
    let txid = env.broadcast(tx).await?;
    record.mark("end_broadcast");
    if let Some(end) = record.end_mut() {
        end.broadcast = true;
    }
    say(
        record,
        &format!(
            "The {kind} is broadcast on the {path}: {txid}, fee {} sat for {vsize} vB",
            fee_sat.map_or("unknown".to_string(), |fee| fee.to_string())
        ),
    );
    if path != wanted_path {
        record.problem(format!(
            "The {kind} took the {path}, this scenario takes the {wanted_path}"
        ));
    }
    if fee_sat.is_none() {
        record.problem(format!("The {kind} pays out more than its input"));
    }
    record.keep(env);
    Ok(())
}

/// Stores `tx` in every record it pays. If one cannot be stored, it is taken
/// back from all and must not be sent.
fn store_lockup_tx<R: Fundable>(env: &Env, records: &mut [&mut R], tx: &SignedTx) -> Result<()> {
    let lockups = records.len() as u64;
    let mut stored = Ok(());
    for (position, record) in records.iter_mut().enumerate() {
        record.set_lockup_tx(Some(tx), position as u64, lockups);
        stored = record.save(env);
        if stored.is_err() {
            break;
        }
    }
    if stored.is_err() {
        for record in records {
            record.set_lockup_tx(None, 0, 1);
            record.keep(env);
        }
    }
    stored
}

/// Sends the signed `tx` that pays the lockups of `records`, once every one
/// of them has it stored.
pub(crate) async fn send_lockups<R: Fundable>(
    env: &Env,
    chain: Chain,
    records: &mut [&mut R],
    tx: &SignedTx,
) -> Result<()> {
    let parsed = BtcLikeTransaction::from_hex(chain, &tx.hex).map_err(lib)?;
    ensure!(
        txid_of(&parsed) == tx.txid,
        "The signed transaction does not read back as itself"
    );
    store_lockup_tx(env, records, tx)?;
    env.broadcast(&parsed).await?;
    Ok(())
}

/// Pays the lockups of `records`, all on `chain`, in one transaction: signs
/// it, stores it in every record, and then sends it. `drain` spends the
/// whole wallet. A failure is noted in the records and leaves the swaps on
/// the other chain alone.
pub(crate) async fn fund<R: Fundable>(
    env: &Env,
    chain: Chain,
    mut records: Vec<&mut R>,
    drain: bool,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
) {
    if records.is_empty() {
        return;
    }
    let outputs: Vec<_> = records
        .iter()
        .map(|record| record.lockup_output())
        .collect();
    let paid = async {
        let tx = sign_lockups(env, chain, &outputs, drain, btc, lbtc)?;
        send_lockups(env, chain, &mut records, &tx).await?;
        Ok::<_, anyhow::Error>(tx)
    }
    .await;
    match paid {
        Ok(tx) => {
            println!(
                "[{}] Paid {} lockup(s) on {chain} in {}, fee {} sat",
                clock(),
                records.len(),
                tx.txid,
                tx.fee_sat
            );
            for record in records {
                record.set_lockup_sent();
                record.mark("funded");
                record.keep(env);
            }
            let applied = match chain {
                Chain::Bitcoin(_) => btc.apply(&tx),
                Chain::Liquid(_) => lbtc.apply(&tx),
            };
            if let Err(error) = applied {
                println!("The wallet did not take in its own payment, which is out: {error:#}");
            }
        }
        Err(error) => {
            for record in records {
                let failed = format!("Paying the lockup failed: {error:#}");
                say(record, &failed);
                *record.error_mut() = Some(failed);
                record.keep(env);
            }
        }
    }
}

fn sign_lockups(
    env: &Env,
    chain: Chain,
    outputs: &[(String, u64)],
    drain: bool,
    btc: &mut BtcWallet,
    lbtc: &mut LbtcWallet,
) -> Result<SignedTx> {
    if !drain {
        return match chain {
            Chain::Bitcoin(_) => btc.sign(outputs, env.btc_fee_rate),
            Chain::Liquid(_) => lbtc.sign(outputs),
        };
    }
    let [(address, amount_sat)] = outputs else {
        bail!("Draining the wallet pays exactly one lockup");
    };
    match chain {
        Chain::Bitcoin(_) => btc.sign_drain(address, env.btc_fee_rate, *amount_sat),
        Chain::Liquid(_) => lbtc.sign_drain(address, *amount_sat),
    }
}

/// Goes through the stored records and returns those to drive on, with the
/// number of those that could not be brought that far. Nothing new is paid:
/// a lockup transaction already signed is sent again as it is, and never
/// replaced by another.
pub(crate) async fn ready_to_drive<R: Fundable>(
    env: &Env,
    records: Vec<R>,
    only: &[String],
    btc: &BtcWallet,
    lbtc: &LbtcWallet,
) -> (Vec<R>, usize) {
    let (mut ready, mut failed) = (Vec::new(), 0);
    for mut record in records {
        if !only.is_empty() && !only.iter().any(|id| id == record.id()) {
            continue;
        }
        if next_step(&record) == Step::Ended {
            continue;
        }
        if let Err(error) = recover_from_wallet(&mut record, btc, lbtc) {
            say(&record, &format!("Could not ask the wallet: {error:#}"));
        }
        match next_step(&record) {
            Step::Ended => record.keep(env),
            Step::Unfunded => say(
                &record,
                "NOT FUNDED: created at Boltz, and the wallet never signed a lockup for it. Nothing to do",
            ),
            Step::Rebroadcast => match rebroadcast_lockup(env, &mut record).await {
                Ok(()) => ready.push(record),
                Err(error) => {
                    failed += 1;
                    let failure = format!("{error:#}");
                    say(&record, &format!("FAILED: {failure}"));
                    *record.error_mut() = Some(failure);
                    record.keep(env);
                }
            },
            Step::Drive => {
                record.keep(env);
                ready.push(record);
            }
        }
    }
    (ready, failed)
}

pub(crate) async fn rebroadcast_lockup<R: Fundable>(env: &Env, record: &mut R) -> Result<()> {
    let hex = record
        .unsent_lockup_tx()
        .context("No lockup transaction to send")?;
    let tx = BtcLikeTransaction::from_hex(record.lockup_chain(), hex).map_err(lib)?;
    say(
        record,
        &format!("Sending the stored lockup transaction {}", txid_of(&tx)),
    );
    if let Err(error) = env.broadcast(&tx).await {
        let text = format!("{error:#}");
        ensure!(
            !inputs_spent(&text),
            "THE LOCKUP {} CAN NO LONGER BE SENT: another transaction spends its inputs. It is not paid again. ({text})",
            txid_of(&tx)
        );
        bail!("The lockup transaction did not go out; resume again: {text}");
    }
    record.set_lockup_sent();
    record.mark("funded");
    record.save(env)
}

/// Completes a record with what the freshly scanned wallet knows: a process
/// can stop between a broadcast and the record of it.
fn recover_from_wallet<R: Fundable>(
    record: &mut R,
    btc: &BtcWallet,
    lbtc: &LbtcWallet,
) -> Result<()> {
    let chain = record.payout_chain();
    let pending = record
        .end()
        .filter(|end| !end.broadcast)
        .map(|end| (end.txid.clone(), end.at));
    if let Some((txid, at)) = pending {
        if received_in(chain, &txid, btc, lbtc)?.is_some() {
            if let Some(end) = record.end_mut() {
                end.broadcast = true;
            }
            record.mark_at("end_broadcast", at);
        }
    }
    if record.end_broadcast() {
        record.end_found();
    }
    if looks_for_lockup(record) {
        let (address, _) = record.lockup_output();
        let found = match record.lockup_chain() {
            Chain::Bitcoin(_) => btc.payment_to(&address)?,
            Chain::Liquid(_) => lbtc.payment_to(&address)?,
        };
        if let Some((txid, fee_sat)) = found {
            record.set_lockup_found(txid, fee_sat);
        }
    }
    Ok(())
}

pub(crate) fn looks_for_lockup(record: &impl Fundable) -> bool {
    record.pays_lockup() && record.lockup_txid().is_none() && record.lockup_address_is_unique()
}

/// Splits a transaction fee over the lockups it pays, so that the shares add
/// up to the fee.
pub(crate) fn fee_share_sat(fee_sat: u64, lockups: u64, position: u64) -> u64 {
    let lockups = lockups.max(1);
    fee_sat / lockups + u64::from(position < fee_sat % lockups)
}

#[cfg(test)]
pub(crate) mod testing {
    use std::future::Future;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::pin::Pin;

    use boltz_client::bitcoin;
    use boltz_client::network::{BitcoinClient, Network};

    use super::*;
    use crate::vault::testing::TempDir;

    const TEST_MNEMONIC: &str =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    /// An [`Env`] on a throwaway directory and without chain clients.
    pub(crate) fn env(dir: &TempDir, boltz_url: &str) -> Env {
        Env {
            vault: Vault::at(dir.path().to_path_buf()).unwrap(),
            boltz: BoltzApiClientV2::new(boltz_url.to_string(), Some(Duration::from_secs(5))),
            chain_client: ChainClient::new(),
            master: SwapMasterKey::new(TEST_MNEMONIC, None, Network::Mainnet).unwrap(),
            btc_fee_rate: 2.0,
        }
    }

    /// A server that answers every request with `body`.
    pub(crate) fn boltz_saying(body: &'static str) -> String {
        boltz_answering("200 OK", body)
    }

    pub(crate) fn boltz_answering(status: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let _ = stream.read(&mut [0; 4096]);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        url
    }

    type Answer<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

    /// A bitcoin chain source that hands every broadcast to `answer` and
    /// knows no transaction.
    pub(crate) struct FakeBitcoin<F> {
        pub(crate) tip: u32,
        pub(crate) answer: F,
    }

    impl<F> BitcoinClient for FakeBitcoin<F>
    where
        F: Fn(&bitcoin::Transaction) -> Result<bitcoin::Txid, Error> + Send + Sync,
    {
        fn get_address_balance<'a, 'b, 'c>(
            &'a self,
            _address: &'b bitcoin::Address,
        ) -> Answer<'c, (u64, i64)>
        where
            'a: 'c,
            'b: 'c,
            Self: 'c,
        {
            Box::pin(async { Ok((0, 0)) })
        }

        fn get_address_utxos<'a, 'b, 'c>(
            &'a self,
            _address: &'b bitcoin::Address,
        ) -> Answer<'c, Vec<(bitcoin::OutPoint, bitcoin::TxOut)>>
        where
            'a: 'c,
            'b: 'c,
            Self: 'c,
        {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn get_tip_height<'a, 'c>(&'a self) -> Answer<'c, u32>
        where
            'a: 'c,
            Self: 'c,
        {
            Box::pin(async { Ok(self.tip) })
        }

        fn get_tx<'a, 'c>(&'a self, _txid: bitcoin::Txid) -> Answer<'c, bitcoin::Transaction>
        where
            'a: 'c,
            Self: 'c,
        {
            Box::pin(async { Err(Error::Generic("unknown".to_string())) })
        }

        fn broadcast_tx<'a, 'b, 'c>(
            &'a self,
            tx: &'b bitcoin::Transaction,
        ) -> Answer<'c, bitcoin::Txid>
        where
            'a: 'c,
            'b: 'c,
            Self: 'c,
        {
            Box::pin(async move { (self.answer)(tx) })
        }

        fn network(&self) -> BitcoinChain {
            BitcoinChain::Bitcoin
        }
    }

    /// A transaction with one input and `witness` elements in its witness.
    pub(crate) fn spend(witness: usize) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![bitcoin::TxIn {
                witness: bitcoin::Witness::from_slice(&vec![vec![1u8]; witness]),
                ..Default::default()
            }],
            output: vec![bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(1_000),
                script_pubkey: bitcoin::ScriptBuf::new(),
            }],
        }
    }

    /// An address nothing listens on.
    pub(crate) const BOLTZ_DOWN: &str = "http://127.0.0.1:1";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_shares_add_up_to_the_fee() {
        for (fee, lockups) in [(100, 3), (101, 3), (2, 5), (0, 2), (7, 1)] {
            let total: u64 = (0..lockups)
                .map(|position| fee_share_sat(fee, lockups, position))
                .sum();
            assert_eq!(total, fee);
        }
    }

    #[test]
    fn a_fee_is_never_negative() {
        let tx = BtcLikeTransaction::Bitcoin(testing::spend(3));
        assert_eq!(fee_of(&tx, 1_200), Some(200));
        assert_eq!(fee_of(&tx, 999), None);
        assert_eq!(path_of(&tx), SCRIPT_PATH);
    }

    #[test]
    fn broadcast_answers_are_told_apart() {
        assert!(already_broadcast("Transaction already in block chain"));
        assert!(already_broadcast("txn-already-in-mempool"));
        assert!(!already_broadcast("bad-txns-inputs-missingorspent"));
        assert!(inputs_spent("bad-txns-inputs-missingorspent"));
        assert!(inputs_spent("txn-mempool-conflict"));
        assert!(!inputs_spent("min relay fee not met"));
    }

    #[test]
    fn only_an_answer_that_stands_is_a_refusal() {
        let status = |code: u16| {
            Error::HTTPStatusNotSuccess(
                boltz_client::reqwest::StatusCode::from_u16(code).unwrap(),
                serde_json::Value::Null,
            )
        };
        assert!(refused(&status(400)) && refused(&status(404)));
        assert!(!refused(&status(429)) && !refused(&status(500)) && !refused(&status(302)));
        assert!(!refused(&Error::HTTP(String::new())));
    }

    #[test]
    fn least_spendable_grows_with_the_fee_rate() {
        assert_eq!(least_spendable_sat(BITCOIN, 2.0), 690);
        assert_eq!(least_spendable_sat(LIQUID, 0.1), 140);
    }
}
