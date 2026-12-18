//! Supervised swap flows against Boltz on mainnet, with real funds.
//!
//! Run by hand only. The seed lives in the directory named by
//! `BOLTZ_MAINNET_WALLET_DIR`, outside any git repository, and is never
//! printed.

mod btc;
mod lbtc;
mod lightning;
mod lnurl;
mod node;
mod scenarios;
mod shared;
mod vault;
mod websocket;

use std::time::Duration;

use anyhow::{anyhow, bail, ensure, Context, Result};
use boltz_client::boltz::{BoltzApiClientV2, BOLTZ_MAINNET_URL_V2};
use boltz_client::network::electrum::{ElectrumBitcoinClient, ElectrumLiquidClient};
use boltz_client::network::{BitcoinChain, LiquidChain};
use boltz_client::swaps::{BtcLikeTransaction, ChainClient};

use crate::btc::BtcWallet;
use crate::lbtc::LbtcWallet;
use crate::node::Node;
use crate::scenarios::Spec;
use crate::shared::{Env, SignedTx};
use crate::vault::Vault;

const BITCOIN_ELECTRUM: &str = "ssl://wes.bullbitcoin.com:50002";
const LIQUID_ELECTRUM: &str = "blockstream.info:995";
const BOLTZ_TIMEOUT: Duration = Duration::from_secs(30);

/// The most a fee rate nobody typed in can be, in sat/vB.
const HIGHEST_ESTIMATED_RATE: f64 = 50.0;
const HIGHEST_RATE: f64 = 1_000.0;
/// Used when neither Boltz nor the Electrum server estimates one.
const FALLBACK_RATE: f64 = 10.0;

const USAGE: &str = "\
Commands:
  init                         create the seed if missing, show balances and addresses
  balance                      show balances and fresh addresses
  run <spec>... [--execute]    plan chain swaps; with --execute create, pay and drive them
  resume [id]...               drive paid swaps that have no outcome yet (all, or the ids given)
  bump <sat/vB> [--execute]    spend the bitcoin wallet to itself at this rate (child pays for parent)
  send <address> <sat>         pay bitcoin out of the wallet; needs --btc-fee-rate and --execute
  report                       what every swap came to and what the wallet received
  ln run <spec>... [--execute] plan Lightning swaps; with --execute create, pay and drive them
  ln resume [id]...            drive Lightning swaps that have not ended (all, or the ids given)
  ln report                    what every Lightning swap came to, to the satoshi, and how long it took
  lnurl <address>...           check Lightning addresses or LNURL-pay codes against LUD-06; pays nothing

A spec is scenario:direction[:amount], amount being the agreed lockup in sat.
  scenarios:  claim, claim-zeroconf, claim-script, refund, refund-overpaid, refund-script,
              restore-claim, restore-refund, quote, quote-underpaid, restore-quote,
              refund-quoted-late, amountless, send-max (takes no amount)
  directions: btc-lbtc, lbtc-btc
A Lightning spec is scenario:chain[:amount], amount being the one of the invoice in sat.
  scenarios:  reverse, reverse-zeroconf, reverse-script, reverse-restore,
              reverse-mrh (liquid only), reverse-dust-first, submarine, submarine-bolt12,
              submarine-refund, submarine-overpaid, submarine-restore-refund,
              submarine-expired
  chains:     liquid, bitcoin
Options: --btc-fee-rate <sat/vB>, 1 to 1000 (default: an estimate, at most 50)
         --ws-check (run, ln run): watch the swaps on Boltz's websocket too";

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let execute = take_flag(&mut args, "--execute");
    let ws_check = take_flag(&mut args, "--ws-check");
    let btc_fee_rate = take_value(&mut args, "--btc-fee-rate")?
        .map(|rate| parse_fee_rate(&rate))
        .transpose()?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let Some(command) = args.first().copied() else {
        bail!(USAGE);
    };
    if let ["lnurl", ref addresses @ ..] = args[..] {
        ensure!(!addresses.is_empty(), USAGE);
        return lnurl::check(addresses).await;
    }
    let vault = Vault::open()?;

    if command == "init" {
        if vault.has_seed() {
            println!("A seed already exists; keeping it.");
        } else {
            vault.create_seed()?;
            println!("Created a new seed in the wallet directory.");
        }
    }

    let mnemonic = vault.mnemonic()?;
    let mut bitcoin = BtcWallet::load(&mnemonic, BITCOIN_ELECTRUM)?;
    let mut liquid = LbtcWallet::load(&mnemonic, LIQUID_ELECTRUM)?;
    let boltz = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), Some(BOLTZ_TIMEOUT));
    let needs_rate = matches!(
        args[..],
        ["run" | "resume", ..] | ["ln", "run" | "resume", ..]
    );
    let btc_fee_rate = match btc_fee_rate {
        Some(rate) => rate,
        None if needs_rate => estimated_rate(&boltz, &bitcoin).await,
        None => FALLBACK_RATE,
    };
    if needs_rate {
        println!("Bitcoin fee rate: {btc_fee_rate} sat/vB");
    }
    let env = Env {
        master: scenarios::mainnet_master_key(&mnemonic)?,
        vault,
        boltz,
        chain_client: ChainClient::new()
            .with_bitcoin(
                ElectrumBitcoinClient::default(BitcoinChain::Bitcoin, None)
                    .map_err(|error| anyhow!(error.message()))?,
            )
            .with_liquid(
                ElectrumLiquidClient::default(LiquidChain::Liquid, None)
                    .map_err(|error| anyhow!(error.message()))?,
            ),
        btc_fee_rate,
    };

    match args[..] {
        ["init"] | ["balance"] => balance(&mut bitcoin, &mut liquid),
        ["run", ref specs @ ..] if !specs.is_empty() => {
            let specs = specs
                .iter()
                .map(|spec| Spec::parse(spec))
                .collect::<Result<Vec<_>>>()?;
            scenarios::run(&env, &mut bitcoin, &mut liquid, &specs, execute, ws_check).await
        }
        ["resume", ref ids @ ..] => scenarios::resume(&env, &bitcoin, &liquid, &owned(ids)).await,
        ["report"] => {
            scenarios::report(&env, &bitcoin, &liquid)?;
            balance(&mut bitcoin, &mut liquid)
        }
        ["ln", "run", ref specs @ ..] if !specs.is_empty() => {
            let specs = specs
                .iter()
                .map(|spec| lightning::Spec::parse(spec))
                .collect::<Result<Vec<_>>>()?;
            let node = Node::from_env();
            lightning::run(
                &env,
                &node,
                &mut bitcoin,
                &mut liquid,
                &specs,
                execute,
                ws_check,
            )
            .await
        }
        ["ln", "resume", ref ids @ ..] => {
            lightning::resume(&env, &Node::from_env(), &bitcoin, &liquid, &owned(ids)).await
        }
        ["ln", "report"] => {
            lightning::report(&env, &bitcoin, &liquid)?;
            balance(&mut bitcoin, &mut liquid)
        }
        ["bump", rate] => {
            let rate = parse_fee_rate(rate)?;
            let address = bitcoin.new_address();
            let (amount_sat, _) = bitcoin.drain_amount_to(&address, rate)?;
            let tx = bitcoin.sign_drain(&address, rate, amount_sat)?;
            println!("Spend the whole bitcoin wallet to itself at {rate} sat/vB, to pull its unconfirmed parents:");
            println!("  output: {amount_sat} sat to {address}, our own");
            send_planned(&env, &tx, amount_sat, execute).await
        }
        ["send", address, amount] => {
            ensure!(
                std::env::args().any(|arg| arg == "--btc-fee-rate"),
                "send needs --btc-fee-rate"
            );
            let amount_sat: u64 = amount.parse()?;
            let available_sat = bitcoin.spendable_sat();
            let tx = bitcoin.sign(&[(address.to_string(), amount_sat)], btc_fee_rate)?;
            let left_sat = amount_sat
                .checked_add(tx.fee_sat)
                .and_then(|spent| available_sat.checked_sub(spent))
                .context("The payment is more than the wallet holds")?;
            println!("Pay bitcoin out of the wallet at {btc_fee_rate} sat/vB:");
            println!("  output: {amount_sat} sat to {address}");
            send_planned(&env, &tx, left_sat, execute).await
        }
        _ => bail!(USAGE),
    }
}

/// Prints the rest of the plan of a plain wallet transaction, and sends it
/// with `execute` only.
async fn send_planned(env: &Env, tx: &SignedTx, left_sat: u64, execute: bool) -> Result<()> {
    println!("  fee: {} sat", tx.fee_sat);
    println!("  left in the bitcoin wallet: {left_sat} sat");
    if !execute {
        println!("Nothing was sent. Add --execute to send it.");
        return Ok(());
    }
    println!("Sending {}", tx.txid);
    let parsed =
        BtcLikeTransaction::from_hex_bitcoin(&tx.hex).map_err(|error| anyhow!(error.message()))?;
    let txid = env.broadcast(&parsed).await?;
    println!("Sent in {txid}");
    Ok(())
}

fn owned(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| arg.to_string()).collect()
}

fn parse_fee_rate(text: &str) -> Result<f64> {
    let rate: f64 = text.parse()?;
    ensure!(
        (1.0..=HIGHEST_RATE).contains(&rate),
        "The bitcoin fee rate has to be between 1 and {HIGHEST_RATE} sat/vB"
    );
    Ok(rate)
}

/// A fee rate without Boltz when Boltz does not answer, and never an error:
/// a claim or refund cannot wait for an estimate.
async fn estimated_rate(boltz: &BoltzApiClientV2, bitcoin: &BtcWallet) -> f64 {
    let from_boltz = boltz.get_fee_estimation().await.ok().map(|fees| fees.btc);
    let estimate = from_boltz.or_else(|| {
        println!("Boltz gives no fee estimate; asking the Electrum server");
        bitcoin.estimated_fee_rate()
    });
    let rate = usable_rate(estimate);
    if estimate != Some(rate) {
        println!("Fee estimate {estimate:?} is not used as it is; --btc-fee-rate sets another");
    }
    rate
}

fn usable_rate(estimate: Option<f64>) -> f64 {
    estimate
        .filter(|rate| rate.is_finite())
        .map_or(FALLBACK_RATE, |rate| {
            rate.clamp(1.0, HIGHEST_ESTIMATED_RATE)
        })
}

fn take_flag(args: &mut Vec<String>, flag: &str) -> bool {
    let before = args.len();
    args.retain(|arg| arg != flag);
    args.len() != before
}

fn take_value(args: &mut Vec<String>, option: &str) -> Result<Option<String>> {
    let Some(position) = args.iter().position(|arg| arg == option) else {
        return Ok(None);
    };
    if position + 1 >= args.len() {
        bail!("{option} needs a value");
    }
    args.remove(position);
    Ok(Some(args.remove(position)))
}

fn balance(bitcoin: &mut BtcWallet, liquid: &mut LbtcWallet) -> Result<()> {
    println!(
        "Bitcoin: {} sat confirmed, {} sat pending",
        bitcoin.confirmed_sat(),
        bitcoin.pending_sat()
    );
    println!("Liquid:  {} sat", liquid.balance_sat()?);
    println!("Bitcoin address: {}", bitcoin.new_address());
    println!("Liquid address:  {}", liquid.new_address()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_rate_can_be_above_the_cap_of_an_estimate() {
        assert_eq!(parse_fee_rate("120").unwrap(), 120.0);
        for text in ["0.5", "1001", "NaN", "x"] {
            assert!(parse_fee_rate(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_rate_is_found_whatever_the_estimate() {
        assert_eq!(usable_rate(Some(3.0)), 3.0);
        assert_eq!(usable_rate(Some(900.0)), 50.0);
        assert_eq!(usable_rate(Some(0.0)), 1.0);
        assert_eq!(usable_rate(Some(f64::NAN)), FALLBACK_RATE);
        assert_eq!(usable_rate(None), FALLBACK_RATE);
    }
}
