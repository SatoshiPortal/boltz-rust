//! Supervised swap flows against Boltz on mainnet, with real funds.
//!
//! Run by hand only. The seed lives in the directory named by
//! `BOLTZ_MAINNET_WALLET_DIR`, outside any git repository, and is never
//! printed.

mod btc;
mod lbtc;
mod scenarios;
mod vault;

use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use boltz_client::boltz::{BoltzApiClientV2, BOLTZ_MAINNET_URL_V2};
use boltz_client::network::electrum::{ElectrumBitcoinClient, ElectrumLiquidClient};
use boltz_client::network::{BitcoinChain, LiquidChain};
use boltz_client::swaps::ChainClient;

use crate::btc::BtcWallet;
use crate::lbtc::LbtcWallet;
use crate::scenarios::{Env, Spec};
use crate::vault::Vault;

const BITCOIN_ELECTRUM: &str = "ssl://wes.bullbitcoin.com:50002";
const LIQUID_ELECTRUM: &str = "blockstream.info:995";
const BOLTZ_TIMEOUT: Duration = Duration::from_secs(30);

const USAGE: &str = "\
Commands:
  init                         create the seed if missing, show balances and addresses
  balance                      show balances and fresh addresses
  run <spec>... [--execute]    plan chain swaps; with --execute create, pay and drive them
  resume [id]...               drive paid swaps that have no outcome yet (all, or the ids given)
  bump <sat/vB>                spend the bitcoin wallet to itself at this rate (child pays for parent)
  report                       what every swap came to and what the wallet received

A spec is scenario:direction[:amount], amount being the agreed lockup in sat.
  scenarios:  claim, claim-zeroconf, claim-script, refund, refund-script, restore-claim,
              restore-refund, quote, amountless, send-max
  directions: btc-lbtc, lbtc-btc
Options: --btc-fee-rate <sat/vB> (default: Boltz's estimate)";

#[tokio::main]
async fn main() -> Result<()> {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let execute = take_flag(&mut args, "--execute");
    let btc_fee_rate = take_value(&mut args, "--btc-fee-rate")?
        .map(|rate| scenarios::parse_fee_rate(&rate))
        .transpose()?;
    let vault = Vault::open()?;
    let Some(command) = args.first().cloned() else {
        bail!(USAGE);
    };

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

    if command == "bump" {
        let rate = scenarios::parse_fee_rate(args.get(1).map_or("", String::as_str))?;
        let address = bitcoin.new_address();
        let (amount_sat, fee_sat) = bitcoin.drain_amount_to(&address, rate)?;
        let sent = bitcoin.drain(&address, rate, amount_sat)?;
        println!(
            "Spent the wallet's bitcoin to itself in {}, fee {fee_sat} sat, to pull its unconfirmed parents",
            sent.txid
        );
        return Ok(());
    }

    if command == "init" || command == "balance" {
        return balance(&mut bitcoin, &mut liquid);
    }

    let boltz = BoltzApiClientV2::new(BOLTZ_MAINNET_URL_V2.to_string(), Some(BOLTZ_TIMEOUT));
    let btc_fee_rate = match btc_fee_rate {
        Some(rate) => rate,
        None => {
            let estimate = boltz
                .get_fee_estimation()
                .await
                .map_err(|error| anyhow!(error.message()))?
                .btc;
            scenarios::parse_fee_rate(&estimate.to_string())?
        }
    };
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

    match command.as_str() {
        "run" => {
            let specs = args[1..]
                .iter()
                .map(|spec| Spec::parse(spec))
                .collect::<Result<Vec<_>>>()?;
            if specs.is_empty() {
                bail!(USAGE);
            }
            println!("Bitcoin fee rate: {btc_fee_rate} sat/vB");
            scenarios::run(&env, &mut bitcoin, &mut liquid, &specs, execute).await
        }
        "resume" => scenarios::resume(&env, &args[1..]).await,
        "report" => {
            scenarios::report(&env, &bitcoin, &liquid)?;
            balance(&mut bitcoin, &mut liquid)
        }
        _ => bail!(USAGE),
    }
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
