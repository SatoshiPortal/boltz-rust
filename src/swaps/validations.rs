//! Every safety rule of a swap, in one place.
//!
//! The functions here are the only implementation of each rule; the swap
//! handles, the script wrappers, the transaction builders and the response
//! types call them. In the order a swap meets them:
//!
//! Creation, on the request before it is sent
//! - `validate_submarine_request`: the invoice is for the network of the
//!   lockup chain and not expired.
//! - `validate_requested_preimage`: the preimage is the requested one.
//! - `chain_request_keys`: a chain swap request carries both public keys.
//!
//! Creation, on the response to a create request
//! - `check_limits_within`: the amount is within the limits of the pair.
//! - `validate_timelock`: the timelock in the script is the announced timeout.
//! - `validate_taproot_claim_key`: the claim leaf pays the claim key.
//! - `validate_hashlock`: the script is locked to the swap's payment hash.
//! - `validate_invoice_payment_hash`: the invoice is locked to our preimage.
//! - `validate_invoice_network`: the invoice is for the network of the chain
//!   the coins are locked on.
//! - [`validate_bolt12_invoice`]: a BOLT12 invoice Boltz fetched is the
//!   answer of the offer's owner, for the amount and network asked for.
//! - `authenticated_bolt12_hint`: a magic routing hint for a BOLT12 invoice is
//!   signed by the key of the invoice.
//! - `validate_invoice_expiry`, `validate_invoice_description`: an invoice
//!   Boltz made can still be paid and says what was requested; an invoice a
//!   submarine swap pays can still be paid when the swap is created.
//! - `validate_reverse_invoice_present`: a reverse swap requested without an
//!   invoice is answered with one.
//! - `validate_lockup_address`: the lockup address is the script's address.
//! - `validate_submarine_amount`, `validate_reverse_amounts`,
//!   `validate_chain_amounts`: amounts match the request and the approved
//!   fees (`percentage_fee`, `allowed_fee`, `amount_plus_fee`,
//!   `amount_minus_fee`, `invoice_amount_msat`).
//! - `validate_bip21`: the payment URI pays the validated address and amount.
//! - `validate_chain_quote`: a quote for a chain swap leaves Boltz no more
//!   than the approved fees of what the user locked.
//! - `validate_submarine_response`, `validate_reverse_response`,
//!   `validate_chain_response`: all of the above, per swap type.
//! - [`validate_claim_timeout`], [`validate_refund_timeout`],
//!   `submarine_timeout_height`: timeouts are sane against the chain tip.
//! - [`validate_magic_routing_hint`]: the magic routing hint carries our key.
//! - [`verify_mrh_signature`], `validate_single_bip21_parameter`,
//!   `validate_mrh_payment`, `validate_mrh_asset`: for a payer, the hint's
//!   address is signed by the receiver, and its BIP21 asks for an amount up
//!   to the invoice's, in L-BTC, at an address of the network.
//! - `require_direct_amount`, `validate_expected_direct_amount`,
//!   `validate_direct_address`, `no_direct_output`, `validate_direct_amount`,
//!   `validate_direct_confirmation`: for a receiver, a direct payment pays
//!   the requested address enough L-BTC and is confirmed.
//! - `validate_script_swap_type`, `validate_chain_script_sides`,
//!   `validate_shared_hashlock`, `validate_restore_type`,
//!   `validate_restore_side_key`, `validate_restore_has_side`: a rebuilt swap
//!   is made of the scripts of its own type, and of at least one side.
//!
//! Lockup, on the output Boltz funded
//! - `validate_expected_amount_positive`, `require_expected_lockup_amount`:
//!   there is an amount to compare with.
//! - `validate_restored_origin`: only a restored swap goes without one.
//! - `validate_chain_lockup_txid`, `validate_boltz_lockup_txid`: a lockup
//!   transaction taken from Boltz for a refund is the one the chain holds.
//! - `pays_script`, `validate_liquid_lockup_script`: the output pays the
//!   swap's script.
//! - [`ZeroConfGuard`], `validate_lockup_status`,
//!   `missing_bitcoin_lockup`, `validate_no_confirming_lockup`: the output
//!   is confirmed and unspent unless its chain is opted into zero-conf.
//! - `validate_unconfirmed_lockup`, `unlisted_lockup`: under zero-conf the
//!   output is listed by the chain client and nothing spends it, the
//!   mempool counted.
//! - `validate_lbtc_asset`: on Liquid the output is L-BTC.
//! - `LockupAmount`, `validate_exact_lockup_amount`,
//!   `validate_exact_lockup_amount_liquid`: the output holds the amount.
//!
//! Signing, on a claim or refund
//! - `validate_bitcoin_address_network`: outputs pay the chain's network.
//! - `validate_lockup_swap_id`, `validate_lockup_belongs_to_swap`: the
//!   lockup is the one of this swap.
//! - `require_chain_swap_side`: the side the operation needs exists.
//! - `validate_claim_confirmation`: a zero-conf lockup needs the option
//!   again.
//! - `validate_lockup_still_confirmed` (Bitcoin), `validate_lockup_status`
//!   (Liquid): a lockup verified confirmed is still confirmed and unspent
//!   when the claim is signed, whatever the zero-conf option says.
//!   `validate_unconfirmed_lockup`: a lockup verified under zero-conf is
//!   still listed and unspent.
//! - `require_refund_keys_for_cooperative_claim`: a cooperative chain claim
//!   has the keys to sign Boltz's claim.
//! - `validate_preimage_hashlock`: the preimage opens the hashlock.
//! - [`verify_submarine_preimage`], `validate_swap_invoice`,
//!   `validate_presented_preimage_hashlock`: Boltz proved it paid the invoice
//!   of this swap, with the preimage that opens this swap's script.
//! - `validate_cooperative_counterparty`: the co-signer is the script's key.
//! - `validate_boltz_partial_signature_bitcoin`,
//!   `validate_boltz_partial_signature_liquid`: Boltz's partial signature
//!   is valid.
//! - [`TimeoutGuard`]: nothing is signed together with Boltz within the
//!   timeout margin (1 to 255 blocks), and no claim at or after the timeout
//!   unless opted in.
//! - `validate_late_claim`: a claim at or after the timeout needs a lockup
//!   nothing spends, the mempool counted.

use std::num::NonZeroU8;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::constants::ChainHash;
use bitcoin::hashes::{hash160, sha256, Hash};
use bitcoin::hex::FromHex;
use bitcoin::key::Secp256k1;
use bitcoin::secp256k1::{schnorr::Signature, Message};
use bitcoin::{Amount, PublicKey};
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};

use super::bitcoin::BtcSwapScript;
use super::boltz::{
    ChainFees, ChainSwapDetails, CreateChainRequest, CreateChainResponse, CreateReverseRequest,
    CreateReverseResponse, CreateSubmarineResponse, MagicRoutingHint, ReverseFees, Side,
    SubmarineFees, SwapRestoreType, SwapType,
};
use super::fees::percentage_fee;
use super::liquid::LBtcSwapScript;
use super::magic_routing::{find_magic_routing_hints, parse_bip21, Bip21Components};
use crate::error::Error;
use crate::network::{Chain, LiquidChain, LockupStatus, Network};
use crate::util::bolt12::{parse_bolt12_invoice, parse_bolt12_offer};
use crate::util::invoice::{unix_time, LightningInvoice};
use crate::util::secrets::Preimage;

/// Checks that the timelock found in the refund leaf of a swap script is the
/// timeout Boltz announced in its response. Without it Boltz could announce
/// one timeout, which the timeout bounds are checked on, and lock the script
/// to another.
pub(crate) fn validate_timelock(
    script_timelock: u32,
    timeout_block_height: u64,
) -> Result<(), Error> {
    if u64::from(script_timelock) != timeout_block_height {
        return Err(Error::Protocol(format!(
            "Timelock mismatch: {script_timelock},{timeout_block_height}"
        )));
    }
    Ok(())
}

/// Checks that a swap script is locked to the expected payment hash. Without
/// it Boltz could lock the script to a hash whose preimage only it knows:
/// the user's lockup would be claimable by Boltz without paying, and Boltz's
/// lockup not claimable by the user.
pub(crate) fn validate_hashlock(
    actual: &hash160::Hash,
    expected: &hash160::Hash,
) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::Protocol(format!(
            "Hash160 mismatch: {actual},{expected}"
        )));
    }
    Ok(())
}

/// Checks that the invoice Boltz returned for a reverse swap is locked to our
/// preimage. Without it the payer would pay an invoice whose settlement does
/// not depend on our claim.
pub(crate) fn validate_invoice_payment_hash(
    invoice: &str,
    preimage: &Preimage,
) -> Result<(), Error> {
    let invoice = Bolt11Invoice::from_str(invoice)?;
    if invoice.payment_hash().to_string() != preimage.sha256.to_string() {
        return Err(Error::Protocol(format!(
            "Preimage hash mismatch : {},{}",
            invoice.payment_hash(),
            preimage.sha256
        )));
    }
    Ok(())
}

/// Checks that an invoice is for the network of `chain`, the chain the coins
/// of the swap are locked on. Without it Boltz could pay a testnet invoice
/// with worthless coins and take the real ones locked for it, and a payer
/// could be handed an invoice that is not for the network of the swap.
pub(crate) fn validate_invoice_network(invoice: &str, chain: Chain) -> Result<(), Error> {
    let network = bitcoin::Network::from(Network::from(chain));
    if !LightningInvoice::from_str(invoice)?.is_for(network) {
        return Err(Error::Protocol(format!(
            "Invoice is not for the network of the swap: {network}"
        )));
    }
    Ok(())
}

/// Checks that an invoice, BOLT11 or BOLT12, is not expired at `now`, the
/// time since the Unix epoch. Without it a payer would be handed an invoice
/// that cannot be paid, and a submarine swap would lock coins for an invoice
/// Boltz cannot pay, until the refund timeout.
pub(crate) fn validate_invoice_expiry(invoice: &str, now: Duration) -> Result<(), Error> {
    let expired = match LightningInvoice::from_str(invoice)? {
        LightningInvoice::Bolt11(invoice) => invoice.would_expire(now),
        LightningInvoice::Bolt12(invoice) => invoice.is_expired_no_std(now),
    };
    if expired {
        return Err(Error::Protocol("Invoice is expired".to_string()));
    }
    Ok(())
}

/// Checks that an invoice Boltz made carries the description hash of
/// `request`, or else its description, when it asks for one. Without it
/// Boltz could show the payer another purpose, and an LNURL payer would
/// refuse the invoice. What Boltz writes when neither is asked for is its
/// own choice.
pub(crate) fn validate_invoice_description(
    invoice: &str,
    request: &CreateReverseRequest,
) -> Result<(), Error> {
    let invoice = Bolt11Invoice::from_str(invoice)?;
    let matches = match (&request.description_hash, &request.description) {
        (Some(requested), _) => {
            let requested = sha256::Hash::from_str(requested)
                .map_err(|e| Error::Protocol(format!("Invalid description hash: {e}")))?;
            matches!(
                invoice.description(),
                Bolt11InvoiceDescriptionRef::Hash(hash)
                    if hash.0.to_byte_array() == requested.to_byte_array()
            )
        }
        (None, Some(requested)) => matches!(
            invoice.description(),
            Bolt11InvoiceDescriptionRef::Direct(description)
                if description.as_inner().0 == *requested
        ),
        (None, None) => true,
    };
    if !matches {
        return Err(Error::Protocol(
            "Invoice does not carry the requested description".to_string(),
        ));
    }
    Ok(())
}

/// Checks, for a payer, that `invoice` answers `offer` with exactly
/// `amount_sat`: it repeats the offer unchanged, is signed by the key of the
/// offer (or, when the offer names none, by the last hop of one of its message
/// paths), is for `network`, and neither has expired at `now`, the time since
/// the Unix epoch. Without it Boltz, which fetches the invoice, could return
/// one of its own, and every later check of the swap would be made against an
/// invoice that pays Boltz.
pub fn validate_bolt12_invoice(
    invoice: &str,
    offer: &str,
    amount_sat: u64,
    network: Network,
    now: Duration,
) -> Result<(), Error> {
    let offer = parse_bolt12_offer(offer)?;
    let invoice = parse_bolt12_invoice(invoice)?;
    let chain = ChainHash::using_genesis_block(bitcoin::Network::from(network));

    if invoice.offer_id() != Some(offer.id()) {
        return Err(Error::Protocol(
            "BOLT12 invoice is not for the offer".to_string(),
        ));
    }
    let signer = invoice.signing_pubkey();
    let signed_by_the_offer = match offer.issuer_signing_pubkey() {
        Some(issuer) => signer == issuer,
        None => offer
            .paths()
            .iter()
            .filter_map(|path| path.blinded_hops().last())
            .any(|hop| signer == hop.blinded_node_id),
    };
    if !signed_by_the_offer {
        return Err(Error::Protocol(
            "BOLT12 invoice is not signed by the offer's key".to_string(),
        ));
    }
    if !offer.supports_chain(chain) || invoice.chain() != chain {
        return Err(Error::Protocol(format!(
            "BOLT12 invoice is not for the network of the swap: {network:?}"
        )));
    }
    if amount_sat == 0 || amount_sat.checked_mul(1000) != Some(invoice.amount_msats()) {
        return Err(Error::Protocol(format!(
            "BOLT12 invoice amount mismatch: {} msat, requested {amount_sat} sat",
            invoice.amount_msats()
        )));
    }
    if offer.is_expired_no_std(now) || invoice.is_expired_no_std(now) {
        return Err(Error::Protocol(
            "BOLT12 offer or invoice is expired".to_string(),
        ));
    }
    Ok(())
}

/// The magic routing hint of a validated BOLT12 invoice, if the payer can
/// trust it: its address is signed by the key that signed the invoice, and it
/// asks for L-BTC, no more than the invoice does. Unlike a BOLT11 invoice, a
/// BOLT12 invoice names no key for the hint, so one signed by any other key
/// cannot be told from one Boltz made up, and is dropped: the payer pays the
/// invoice instead.
pub(crate) fn authenticated_bolt12_hint(
    invoice: &str,
    hint: Option<MagicRoutingHint>,
    network: Network,
) -> Result<Option<MagicRoutingHint>, Error> {
    let signer = parse_bolt12_invoice(invoice)?.signing_pubkey().to_string();
    Ok(hint.filter(|hint| {
        verify_mrh_signature(&hint.bip21, &signer, &hint.signature)
            .and_then(|(_, address, amount, assetid)| {
                let chain = Chain::Liquid(network.into());
                validate_mrh_payment(chain, &address, amount, assetid.as_deref(), invoice)?;
                validate_bip21(&hint.bip21, chain, &address, amount.to_sat())
            })
            .is_ok()
    }))
}

/// Checks that the lockup address Boltz returned is the address of the swap
/// script built from our key, Boltz's key, the hashlock and the timelock.
/// Without it the user would pay, or wait for coins at, an address that the
/// validated script does not control.
pub(crate) fn validate_lockup_address(script_address: &str, address: &str) -> Result<(), Error> {
    if script_address != address {
        return Err(Error::Protocol("Script/LockupAddress Mismatch".to_string()));
    }
    Ok(())
}

/// Checks an amount against the limits of a pair. Without it a swap is
/// requested that Boltz refuses, or that is too small to pay for its own
/// claim.
pub(crate) fn check_limits_within(
    maximal: u64,
    minimal: u64,
    output_amount: u64,
) -> Result<(), Error> {
    if output_amount < minimal {
        return Err(Error::Protocol(format!(
            "Output amount is below minimum {minimal}"
        )));
    }
    if output_amount > maximal {
        return Err(Error::Protocol(format!(
            "Output amount is above maximum {maximal}"
        )));
    }
    Ok(())
}

/// Satoshis by which Boltz's percentage fee may exceed the one this library
/// calculates. [`percentage_fee`] is Boltz's own calculation, so the two are
/// expected to agree to the satoshi; the allowance only keeps a change of
/// rounding on Boltz's side from failing every swap.
const PERCENTAGE_FEE_SLACK_SAT: i128 = 1;

/// The most Boltz may keep of an amount: the percentage fee, with the one
/// satoshi of allowance, plus the miner fee of the pair the user approved.
/// A non-finite or out-of-range percentage and an overflow are refused:
/// without that, a fee of NaN or infinity from the pair data would make
/// every amount bound pass.
pub(crate) fn allowed_fee(
    percentage: f64,
    amount_sat: u64,
    miner_fee_sat: u64,
) -> Result<i128, Error> {
    percentage_fee(percentage, amount_sat)?
        .checked_add(PERCENTAGE_FEE_SLACK_SAT)
        .and_then(|fee| fee.checked_add(i128::from(miner_fee_sat)))
        .ok_or(Error::Protocol("Fee overflow".to_string()))
}

/// An amount plus a fee, refused when it leaves the range of an amount.
/// Without the check an overflow would wrap the upper bound of what the user
/// is asked to lock.
pub(crate) fn amount_plus_fee(amount_sat: u64, fee_sat: i128) -> Result<u64, Error> {
    i128::from(amount_sat)
        .checked_add(fee_sat)
        .and_then(|amount| u64::try_from(amount).ok())
        .ok_or(Error::Protocol(format!(
            "Amount {amount_sat} plus fee {fee_sat} is out of range"
        )))
}

/// An amount minus a fee, refused when it leaves the range of an amount.
/// Without the check an underflow would wrap the lower bound of what Boltz
/// has to lock.
pub(crate) fn amount_minus_fee(amount_sat: u64, fee_sat: i128) -> Result<u64, Error> {
    i128::from(amount_sat)
        .checked_sub(fee_sat)
        .and_then(|amount| u64::try_from(amount).ok())
        .ok_or(Error::Protocol(format!(
            "Amount {amount_sat} minus fee {fee_sat} is out of range"
        )))
}

/// The amount an invoice asks for; an invoice without one is refused.
/// Without it the amount bounds would have nothing to be compared with.
pub(crate) fn invoice_amount_msat(invoice: &str) -> Result<u64, Error> {
    match LightningInvoice::from_str(invoice)? {
        LightningInvoice::Bolt11(invoice) => invoice
            .amount_milli_satoshis()
            .ok_or(Error::Protocol("Invoice carries no amount".to_string())),
        LightningInvoice::Bolt12(invoice) => Ok(invoice.amount_msats()),
    }
}

/// Checks the amount a submarine swap asks the user to lock: at most the
/// invoice amount plus the fees of the pair the user approved. Without it
/// Boltz could ask for any amount and keep the difference.
pub(crate) fn validate_submarine_amount(
    expected_amount: u64,
    invoice: &str,
    fees: &SubmarineFees,
) -> Result<(), Error> {
    let invoice_sat = invoice_amount_msat(invoice)?.div_ceil(1000);
    let max_expected = amount_plus_fee(
        invoice_sat,
        allowed_fee(fees.percentage, invoice_sat, fees.miner_fees)?,
    )?;
    if expected_amount > max_expected {
        return Err(Error::Protocol(format!(
            "Expected amount exceeds invoice amount plus fees: {expected_amount} > {max_expected}"
        )));
    }
    Ok(())
}

/// Checks the amounts of a reverse swap: the invoice asks for exactly the
/// requested amount, and Boltz locks at least that amount minus the fees of
/// the pair the user approved. Without it Boltz could have the payer pay more
/// than agreed, or lock less than it was paid for.
pub(crate) fn validate_reverse_amounts(
    response: &CreateReverseResponse,
    request: &CreateReverseRequest,
    fees: &ReverseFees,
) -> Result<(), Error> {
    let requested_msat = match (request.invoice_amount, &request.invoice) {
        (Some(amount_sat), _) => amount_sat
            .checked_mul(1000)
            .ok_or(Error::Protocol("Invoice amount overflow".to_string()))?,
        (None, Some(invoice)) => invoice_amount_msat(invoice)?,
        (None, None) => {
            return Err(Error::Protocol(
                "Reverse swap request carries no amount".to_string(),
            ))
        }
    };
    if let Some(invoice) = &response.invoice {
        let invoice_msat = invoice_amount_msat(invoice)?;
        if invoice_msat != requested_msat {
            return Err(Error::Protocol(format!(
                "Invoice amount mismatch: {invoice_msat} msat != {requested_msat} msat"
            )));
        }
    }

    let requested_sat = requested_msat / 1000;
    let min_onchain = amount_minus_fee(
        requested_sat,
        allowed_fee(fees.percentage, requested_sat, fees.miner_fees.lockup)?,
    )?;
    if response.onchain_amount < min_onchain {
        return Err(Error::Protocol(format!(
            "Onchain amount is below invoice amount minus fees: {} < {min_onchain}",
            response.onchain_amount
        )));
    }
    Ok(())
}

/// Checks the amounts of a chain swap: a requested amount comes back
/// unchanged, Boltz locks at least the user's lockup minus the fees of the
/// pair the user approved, and amounts are zero only when none was requested.
/// Without it Boltz could ask the user to lock more, or lock less itself,
/// than was agreed.
pub(crate) fn validate_chain_amounts(
    response: &CreateChainResponse,
    request: &CreateChainRequest,
    fees: &ChainFees,
) -> Result<(), Error> {
    let user_lock = response.lockup_details.amount;
    let server_lock = response.claim_details.amount;
    let (requested_user_lock, requested_server_lock) =
        (request.user_lock_amount, request.server_lock_amount);

    if requested_user_lock.is_none() && requested_server_lock.is_none() {
        if user_lock != 0 || server_lock != 0 {
            return Err(Error::Protocol(format!(
                "Amounts set for a chain swap requested without amounts: {user_lock},{server_lock}"
            )));
        }
        return Ok(());
    }

    if user_lock == 0 || server_lock == 0 {
        return Err(Error::Protocol(format!(
            "Zero amount for a chain swap requested with amounts: {user_lock},{server_lock}"
        )));
    }
    if requested_user_lock.is_some_and(|requested| requested != user_lock) {
        return Err(Error::Protocol(format!(
            "User lock amount mismatch: {user_lock} != {requested_user_lock:?}"
        )));
    }
    if requested_server_lock.is_some_and(|requested| requested != server_lock) {
        return Err(Error::Protocol(format!(
            "Server lock amount mismatch: {server_lock} != {requested_server_lock:?}"
        )));
    }
    if requested_user_lock.is_none() || requested_server_lock.is_none() {
        let min_server_lock = amount_minus_fee(
            user_lock,
            allowed_fee(fees.percentage, user_lock, fees.miner_fees.server)?,
        )?;
        if server_lock < min_server_lock {
            return Err(Error::Protocol(format!(
                "Server lock amount is below user lock amount minus fees: {server_lock} < {min_server_lock}"
            )));
        }
    }
    Ok(())
}

/// Checks that the BIP21 URI of a lockup pays `address` with `amount_sat` and
/// asks for nothing else: the scheme is one of `chain`, the amount is there
/// (unless the swap has none yet), on Liquid so is the L-BTC asset, and no
/// parameter is present beyond those Boltz sends. Without it Boltz could put
/// another address or amount in the URI than in the response, or add a
/// parameter such as `lightning=` or `pj=` that has a wallet pay Boltz
/// outside the swap. Keys are compared as they are: another spelling of a
/// known key, or a percent-encoded one, is an unknown parameter.
pub(crate) fn validate_bip21(
    uri: &str,
    chain: Chain,
    address: &str,
    amount_sat: u64,
) -> Result<(), Error> {
    let mismatch = |what: &str| Error::Protocol(format!("BIP21 {what} mismatch: {uri}"));

    let (scheme, rest) = uri.split_once(':').ok_or_else(|| mismatch("format"))?;
    let schemes: &[&str] = match chain {
        Chain::Bitcoin(_) => &["bitcoin"],
        Chain::Liquid(LiquidChain::Liquid) => &["liquidnetwork"],
        Chain::Liquid(LiquidChain::LiquidTestnet) => &["liquidtestnet", "liquidnetwork"],
        Chain::Liquid(LiquidChain::LiquidRegtest) => &["liquidregtest", "liquidnetwork"],
    };
    if !schemes.contains(&scheme) {
        return Err(mismatch("scheme"));
    }

    let (uri_address, query) = rest.split_once('?').unwrap_or((rest, ""));
    if uri_address != address {
        return Err(mismatch("address"));
    }

    let (mut amount, mut asset, mut label, mut message) = (None, None, None, None);
    for param in query.split('&').filter(|param| !param.is_empty()) {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        let slot = match key {
            "amount" => &mut amount,
            "assetid" => &mut asset,
            "label" => &mut label,
            "message" => &mut message,
            _ => return Err(mismatch("parameter")),
        };
        if slot.replace(value).is_some() {
            return Err(mismatch("parameter"));
        }
    }

    let amount = match amount {
        Some(amount) => bitcoin::Amount::from_str_in(amount, bitcoin::Denomination::Bitcoin)
            .map_err(|_| mismatch("amount"))?
            .to_sat(),
        None => 0,
    };
    if amount != amount_sat {
        return Err(mismatch("amount"));
    }
    let asset_matches = match (chain, asset) {
        (Chain::Bitcoin(_), None) => true,
        (Chain::Liquid(liquid_chain), Some(asset)) => {
            asset.eq_ignore_ascii_case(&liquid_chain.bitcoin().to_string())
        }
        _ => false,
    };
    if !asset_matches {
        return Err(mismatch("asset"));
    }
    Ok(())
}

/// Runs every creation check of a submarine swap response: amount to lock
/// against the invoice and `fees`, BIP21 with the scheme of the lockup chain,
/// script built with our refund key, hashlock against the invoice, and
/// lockup address. Without it the user could lock coins that Boltz claims
/// without paying the invoice, or lock more than agreed.
pub(crate) fn validate_submarine_response(
    response: &CreateSubmarineResponse,
    invoice: &str,
    our_pubkey: &PublicKey,
    chain: Chain,
    fees: &SubmarineFees,
) -> Result<(), Error> {
    let preimage = Preimage::from_invoice_str(invoice)?;
    validate_invoice_network(invoice, chain)?;
    validate_submarine_amount(response.expected_amount, invoice, fees)?;
    validate_bip21(
        &response.bip21,
        chain,
        &response.address,
        response.expected_amount,
    )?;

    match chain {
        Chain::Bitcoin(bitcoin_chain) => {
            let script = BtcSwapScript::submarine_from_swap_resp(response, *our_pubkey)?;
            validate_hashlock(&script.hashlock, &preimage.hash160)?;
            script.validate_address(bitcoin_chain, response.address.clone())
        }
        Chain::Liquid(liquid_chain) => {
            let script = LBtcSwapScript::submarine_from_swap_resp(response, *our_pubkey)?;
            validate_hashlock(&script.hashlock, &preimage.hash160)?;
            script.validate_address(liquid_chain, response.address.clone())
        }
    }
}

/// Checks that a reverse swap response carries an invoice when the request
/// carried none. Without it every check of the invoice would be skipped, and
/// the caller handed a swap with nothing to pay.
pub(crate) fn validate_reverse_invoice_present(
    response: &CreateReverseResponse,
    request: &CreateReverseRequest,
) -> Result<(), Error> {
    if response.invoice.is_none() && request.invoice.is_none() {
        return Err(Error::Protocol(
            "Reverse swap response carries no invoice".to_string(),
        ));
    }
    Ok(())
}

/// Checks a submarine swap request before it is sent to Boltz: the invoice is
/// for the network of `chain`, the chain the user locks on, and is not
/// expired at `now`. Without it Boltz would learn of an invoice the swap
/// refuses anyway.
pub(crate) fn validate_submarine_request(
    invoice: &str,
    chain: Chain,
    now: Duration,
) -> Result<(), Error> {
    validate_invoice_network(invoice, chain)?;
    validate_invoice_expiry(invoice, now)
}

/// Runs every creation check of a reverse swap response: amounts against the
/// request and `fees`, invoice against our preimage, script built with our
/// claim key, hashlock against our preimage, and lockup address. Without it
/// the payer could pay an invoice for a lockup that we cannot claim, or that
/// holds less than agreed.
pub(crate) fn validate_reverse_response(
    response: &CreateReverseResponse,
    preimage: &Preimage,
    our_pubkey: &PublicKey,
    chain: Chain,
    request: &CreateReverseRequest,
    fees: &ReverseFees,
) -> Result<(), Error> {
    validate_reverse_invoice_present(response, request)?;
    validate_reverse_amounts(response, request, fees)?;
    if let Some(invoice) = &response.invoice {
        validate_invoice_payment_hash(invoice, preimage)?;
        validate_invoice_network(invoice, chain)?;
        validate_invoice_expiry(invoice, unix_time())?;
        validate_invoice_description(invoice, request)?;
    }

    match chain {
        Chain::Bitcoin(bitcoin_chain) => {
            let script = BtcSwapScript::reverse_from_swap_resp(response, *our_pubkey)?;
            validate_hashlock(&script.hashlock, &preimage.hash160)?;
            script.validate_address(bitcoin_chain, response.lockup_address.clone())
        }
        Chain::Liquid(liquid_chain) => {
            let script = LBtcSwapScript::reverse_from_swap_resp(response, *our_pubkey)?;
            validate_hashlock(&script.hashlock, &preimage.hash160)?;
            script.validate_address(liquid_chain, response.lockup_address.clone())
        }
    }
}

/// Runs every creation check of a chain swap response on both sides: amounts
/// against the request and `fees`, then for the user's lockup and for Boltz's
/// lockup the script built with our key, the hashlock against the requested
/// preimage hash and the lockup address; the BIP21 is checked on the user's
/// lockup only, the side the user pays. Without it the user could lock coins
/// Boltz claims for free, or be left with a lockup it cannot claim.
pub(crate) fn validate_chain_response(
    response: &CreateChainResponse,
    claim_pubkey: &PublicKey,
    refund_pubkey: &PublicKey,
    from_chain: Chain,
    to_chain: Chain,
    request: &CreateChainRequest,
    fees: &ChainFees,
) -> Result<(), Error> {
    validate_chain_amounts(response, request, fees)?;
    let expected_hashlock = Preimage::hash160_from_sha256(&request.preimage_hash)?;
    validate_chain_side(
        Side::Lockup,
        from_chain,
        &response.lockup_details,
        refund_pubkey,
        &expected_hashlock,
    )?;
    validate_chain_side(
        Side::Claim,
        to_chain,
        &response.claim_details,
        claim_pubkey,
        &expected_hashlock,
    )
}

/// Checks one side of a chain swap response; see
/// [`validate_chain_response`]. The BIP21 is checked on the user's lockup
/// side only: its scheme, address, amount, asset and repeated parameters.
fn validate_chain_side(
    side: Side,
    chain: Chain,
    details: &ChainSwapDetails,
    our_pubkey: &PublicKey,
    expected_hashlock: &hash160::Hash,
) -> Result<(), Error> {
    if let (Side::Lockup, Some(bip21)) = (&side, &details.bip21) {
        validate_bip21(bip21, chain, &details.lockup_address, details.amount)?;
    }
    match chain {
        Chain::Bitcoin(bitcoin_chain) => {
            let script = BtcSwapScript::chain_from_swap_resp(side, details.clone(), *our_pubkey)?;
            validate_hashlock(&script.hashlock, expected_hashlock)?;
            script.validate_address(bitcoin_chain, details.lockup_address.clone())
        }
        Chain::Liquid(liquid_chain) => {
            let script = LBtcSwapScript::chain_from_swap_resp(side, details.clone(), *our_pubkey)?;
            validate_hashlock(&script.hashlock, expected_hashlock)?;
            script.validate_address(liquid_chain, details.lockup_address.clone())
        }
    }
}

/// Least time left on a lockup Boltz funds: six hours.
const MIN_CLAIM_WINDOW_MINUTES: u32 = 6 * 60;
/// Most time a user's lockup may wait for its refund: fourteen days.
const MAX_REFUND_WAIT_MINUTES: u32 = 14 * 24 * 60;

fn block_minutes(chain: Chain) -> u32 {
    match chain {
        Chain::Bitcoin(_) => 10,
        Chain::Liquid(_) => 1,
    }
}

/// Checks the timeout of a lockup Boltz funds and the user claims: it has to
/// leave at least six hours from the tip. Without it Boltz could set a timeout
/// so close that its refund becomes valid before the user's claim confirms,
/// after the preimage is already revealed.
pub fn validate_claim_timeout(chain: Chain, timeout: u32, tip: u32) -> Result<(), Error> {
    let min_blocks = MIN_CLAIM_WINDOW_MINUTES / block_minutes(chain);
    if timeout < tip.saturating_add(min_blocks) {
        return Err(Error::Protocol(format!(
            "Timeout too close: {timeout} at tip {tip} leaves less than {min_blocks} blocks to claim"
        )));
    }
    Ok(())
}

/// Checks the timeout of a lockup the user funds and refunds after it: it has
/// to lie ahead of the tip and at most fourteen days away. Without it Boltz
/// could lock the user's coins for an arbitrary time, or hand out a lockup it
/// can no longer be made to honour.
pub fn validate_refund_timeout(chain: Chain, timeout: u32, tip: u32) -> Result<(), Error> {
    let max_blocks = MAX_REFUND_WAIT_MINUTES / block_minutes(chain);
    if timeout <= tip {
        return Err(Error::Protocol(format!(
            "Timeout already passed: {timeout} at tip {tip}"
        )));
    }
    if timeout > tip.saturating_add(max_blocks) {
        return Err(Error::Protocol(format!(
            "Timeout too far: {timeout} at tip {tip} is more than {max_blocks} blocks away"
        )));
    }
    Ok(())
}

/// Converts the timeout of a submarine swap response to a block height,
/// refusing one that is out of range. Without it an oversized timeout would
/// be truncated before the bounds are checked on it.
pub(crate) fn submarine_timeout_height(timeout_block_height: u64) -> Result<u32, Error> {
    u32::try_from(timeout_block_height)
        .map_err(|_| Error::Protocol(format!("Timeout out of range: {timeout_block_height}")))
}

/// Ensures the invoice carries the magic routing hint with `claim_pubkey`, the
/// key the receiver signed its address with. Without it Boltz could put its
/// own key in the hint, and a payer would pay an address Boltz signed.
pub fn validate_magic_routing_hint(invoice: &str, claim_pubkey: &PublicKey) -> Result<(), Error> {
    let hints = find_magic_routing_hints(invoice)?;
    if hints.is_empty() {
        return Err(Error::Protocol(
            "Invoice is missing the magic routing hint".to_string(),
        ));
    }
    for hint in hints {
        if hint.src_node_id != claim_pubkey.inner {
            return Err(Error::Protocol(format!(
                "Magic routing hint key mismatch: {},{}",
                hint.src_node_id, claim_pubkey.inner
            )));
        }
    }
    Ok(())
}

/// Ensures an invoice of a swap requested without an address signature
/// carries no magic routing hint. Without it Boltz could add a hint with its
/// own key, and a payer following it would pay an address Boltz signed
/// instead of the invoice.
pub fn validate_no_magic_routing_hint(invoice: &str) -> Result<(), Error> {
    if !find_magic_routing_hints(invoice)?.is_empty() {
        return Err(Error::Protocol(
            "Invoice carries a magic routing hint that was not requested".to_string(),
        ));
    }
    Ok(())
}

/// Checks, for a payer, that the address of a magic routing hint BIP21 is
/// signed by the receiver's key from the invoice. Without it Boltz could
/// serve a BIP21 with its own address and be paid directly.
pub fn verify_mrh_signature(
    bip21: &str,
    pubkey: &str,
    signature: &str,
) -> Result<Bip21Components, Error> {
    let (network, address, amount, assetid) = parse_bip21(bip21)?;
    let address_hash = sha256::Hash::hash(address.as_bytes());
    let msg = Message::from_digest_slice(address_hash.as_byte_array())?;

    let receiver_sig = Signature::from_slice(&Vec::from_hex(signature)?)?;

    let receiver_pubkey = PublicKey::from_str(pubkey)?.inner;

    let secp = Secp256k1::new();
    secp.verify_schnorr(&receiver_sig, &msg, &receiver_pubkey.x_only_public_key().0)?;

    Ok((network, address, amount, assetid))
}

/// Checks that a payment received directly through a magic routing hint
/// holds at least the amount the hint promised. Without it a payer could
/// settle the swap by paying less.
pub(crate) fn validate_direct_amount(amount: Amount, mrh_amount: Amount) -> Result<(), Error> {
    if amount < mrh_amount {
        return Err(Error::Protocol(format!(
            "Amount received via direct transaction is less than expected: {amount} < {mrh_amount}",
        )));
    }
    Ok(())
}

/// Checks a quote Boltz offers for a chain swap, before it is accepted:
/// against `locked_sat`, the amount the client's own chain client sees in
/// the user's lockup, Boltz has to lock at least what the fees of the pair
/// the user approved leave, less the one satoshi of allowance, and never
/// zero. Without it Boltz could quote any amount for the coins the user
/// already locked, and accepting would commit the user to it.
pub(crate) fn validate_chain_quote(
    quote_sat: u64,
    locked_sat: u64,
    fees: &ChainFees,
) -> Result<(), Error> {
    if quote_sat == 0 {
        return Err(Error::Protocol("Quote is zero".to_string()));
    }
    let min_quote = amount_minus_fee(
        fees.server_lock_amount(locked_sat)?,
        PERCENTAGE_FEE_SLACK_SAT,
    )?;
    if quote_sat < min_quote {
        return Err(Error::Protocol(format!(
            "Quote is below the locked amount minus fees: {quote_sat} < {min_quote}"
        )));
    }
    Ok(())
}

/// Refuses a BIP21 parameter that appears twice. Without it two parsers
/// could read different amounts or assets from the same URI, and the one
/// that was checked need not be the one that is paid.
pub(crate) fn validate_single_bip21_parameter(
    already_set: bool,
    key: &str,
    uri: &str,
) -> Result<(), Error> {
    if already_set {
        return Err(Error::Protocol(format!(
            "BIP21 parameter {key} is given twice: {uri}"
        )));
    }
    Ok(())
}

/// Checks, for a payer, that the BIP21 of a magic routing hint on Liquid
/// names the L-BTC of `network`, on every Liquid network. Without it the
/// payer could be asked to send another asset than the one the swap is for.
pub(crate) fn validate_mrh_asset(network: Chain, assetid: Option<&str>) -> Result<(), Error> {
    let Chain::Liquid(liquid_chain) = network else {
        return Ok(());
    };
    let expected = liquid_chain.bitcoin().to_string();
    if !assetid.is_some_and(|assetid| assetid.eq_ignore_ascii_case(&expected)) {
        return Err(Error::Protocol(
            "Asset Id missmatch in Magic Routing Hint".to_string(),
        ));
    }
    Ok(())
}

/// Checks, for a payer, what the BIP21 of a magic routing hint asks for,
/// after its address was verified as signed by the receiver: the amount is
/// present, above zero and not above the invoice amount, the asset is the
/// L-BTC of `network` on Liquid, and the address is an address of `network`.
/// Without it Boltz, which serves the BIP21, could have the payer send more
/// than the invoice asks for, another asset, or coins of another network.
/// A lower bound cannot be checked: the amount is what the receiver gets in
/// place of the swap's payout, and only the receiver knows its fees.
pub(crate) fn validate_mrh_payment(
    network: Chain,
    address: &str,
    amount: Amount,
    assetid: Option<&str>,
    invoice: &str,
) -> Result<(), Error> {
    if amount == Amount::ZERO {
        return Err(Error::Protocol(
            "BIP21 of the magic routing hint carries no amount".to_string(),
        ));
    }
    let invoice_msat = invoice_amount_msat(invoice)?;
    if u128::from(amount.to_sat()) * 1000 > u128::from(invoice_msat) {
        return Err(Error::Protocol(format!(
            "BIP21 amount of the magic routing hint exceeds the invoice amount: {} sat > {invoice_msat} msat",
            amount.to_sat()
        )));
    }
    validate_mrh_asset(network, assetid)?;
    match network {
        Chain::Bitcoin(bitcoin_chain) => {
            validate_bitcoin_address_network(
                bitcoin::Address::from_str(address)?,
                bitcoin_chain.into(),
            )?;
        }
        Chain::Liquid(liquid_chain) => {
            elements::Address::parse_with_params(address, liquid_chain.into())?;
        }
    }
    Ok(())
}

/// The amount a direct payment is compared with in
/// `SwapScript::check_direct_transaction`; a script without one is refused.
/// Without it a script rebuilt from storage would pass every transaction as
/// a payment.
pub(crate) fn require_direct_amount(mrh_amount: Option<Amount>) -> Result<Amount, Error> {
    mrh_amount.ok_or(Error::Protocol(
        "No expected amount to check the direct payment against".to_string(),
    ))
}

/// Refuses an expected direct payment amount of zero. Without it every
/// output at the address would pass as the payment.
pub(crate) fn validate_expected_direct_amount(expected_amount_sat: u64) -> Result<(), Error> {
    if expected_amount_sat == 0 {
        return Err(Error::Protocol(
            "Expected direct payment amount has to be above zero".to_string(),
        ));
    }
    Ok(())
}

/// Checks that the address a direct payment is looked for at is the address
/// the swap was requested with. Without it a payment to any other address,
/// one the payer never saw, could be taken for the payment of this swap.
pub(crate) fn validate_direct_address(
    requested: Option<&str>,
    claim_address: &str,
) -> Result<(), Error> {
    if requested.is_some_and(|requested| requested != claim_address) {
        return Err(Error::Protocol(
            "Address is not the address this swap was requested with".to_string(),
        ));
    }
    Ok(())
}

/// The error for a transaction without an output to the receiver's address.
/// Without the check a transaction paying someone else would settle the
/// swap.
pub(crate) fn no_direct_output() -> Error {
    Error::Generic("No UTXO found for this script".to_string())
}

/// Whether a direct payment counts as received, from the state of its
/// output: in a block, spent or not, it does and is confirmed; out of a
/// block it does only under the Liquid zero-conf option. Without it a payer
/// could show an unconfirmed payment, have the swap marked settled and
/// replace the payment.
pub(crate) fn validate_direct_confirmation(
    status: LockupStatus,
    zero_conf: bool,
) -> Result<bool, Error> {
    match status {
        LockupStatus::Confirmed | LockupStatus::Spent => Ok(true),
        LockupStatus::Unconfirmed if zero_conf => Ok(false),
        LockupStatus::Unconfirmed => Err(Error::LockupNotConfirmed),
    }
}

/// Checks that the key in the claim leaf of a swap script is the claim key
/// the script was built with. Without it the script could pay a key other
/// than the one whose signature the claim path is expected to need.
pub(crate) fn validate_taproot_claim_key<K: PartialEq + std::fmt::Display>(
    lockup_xonly_pubkey: &K,
    claim_xonly_pubkey: &K,
    claim_key: &str,
) -> Result<(), Error> {
    if lockup_xonly_pubkey != claim_xonly_pubkey {
        return Err(Error::Protocol(format!(
            "Taproot construction Failed. Lockup Pubkey: {lockup_xonly_pubkey}, Claim Pubkey {claim_key}"
        )));
    }
    Ok(())
}

/// Checks that a Bitcoin output address is of the chain client's network.
/// Without it a claim or refund could pay an address of another network,
/// where the coins are not the user's.
pub(crate) fn validate_bitcoin_address_network(
    address: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
    network: bitcoin::Network,
) -> Result<bitcoin::Address, Error> {
    if !address.is_valid_for_network(network) {
        return Err(Error::Address("Address validation failed".to_string()));
    }
    Ok(address.assume_checked())
}

/// Checks that the preimage given for a reverse swap is the one whose hash
/// the request carries. Without it the response would be validated against
/// another hash than the one Boltz was asked to lock to.
pub(crate) fn validate_requested_preimage(
    requested: Option<sha256::Hash>,
    preimage: &Preimage,
) -> Result<(), Error> {
    if requested.is_some_and(|hash| hash != preimage.sha256) {
        return Err(Error::Protocol(
            "Preimage is not the one the swap was requested with".to_string(),
        ));
    }
    Ok(())
}

/// The claim and refund public keys of a chain swap request. Without both the
/// swap could not be claimed or not be refunded.
pub(crate) fn chain_request_keys(
    request: &CreateChainRequest,
) -> Result<(PublicKey, PublicKey), Error> {
    let claim_public_key = request.claim_public_key.ok_or(Error::Protocol(
        "Chain swap request carries no claim public key".to_string(),
    ))?;
    let refund_public_key = request.refund_public_key.ok_or(Error::Protocol(
        "Chain swap request carries no refund public key".to_string(),
    ))?;
    Ok((claim_public_key, refund_public_key))
}

/// Checks that a script handed to a swap handle is of that handle's swap
/// type. Without it a reverse script could be refunded or a submarine script
/// claimed, with the keys in the wrong roles.
pub(crate) fn validate_script_swap_type(actual: SwapType, expected: SwapType) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::Protocol(format!(
            "Swap script is of a {actual:?} swap, not of a {expected:?} swap"
        )));
    }
    Ok(())
}

/// Checks that the two scripts of a chain swap are the lockup side and the
/// claim side, in that order. Without it the user's lockup would be treated
/// as Boltz's, and claimed or verified in its place.
pub(crate) fn validate_chain_script_sides(
    lockup_side: Option<Side>,
    claim_side: Option<Side>,
) -> Result<(), Error> {
    if lockup_side != Some(Side::Lockup) || claim_side != Some(Side::Claim) {
        return Err(Error::Protocol(
            "Chain swap needs the script of the lockup side and the script of the claim side"
                .to_string(),
        ));
    }
    Ok(())
}

/// Checks that both scripts of a chain swap are locked to the same hash.
/// Without it the preimage revealed by the claim would not be the one that
/// settles the user's lockup: two unrelated swaps would be run as one.
pub(crate) fn validate_shared_hashlock(
    lockup: &hash160::Hash,
    claim: &hash160::Hash,
) -> Result<(), Error> {
    if lockup != claim {
        return Err(Error::Protocol(
            "Chain swap scripts do not share a hashlock".to_string(),
        ));
    }
    Ok(())
}

/// Checks that an entry of Boltz's restore endpoint is of the swap type the
/// handle is built for. Without it a swap would be rebuilt with the keys in
/// the roles of another swap type.
pub(crate) fn validate_restore_type(
    swap_id: &str,
    swap_type: &SwapRestoreType,
    matches: bool,
) -> Result<(), Error> {
    if !matches {
        return Err(Error::Protocol(format!(
            "Restored swap {swap_id} is a {swap_type:?} swap"
        )));
    }
    Ok(())
}

/// Refuses to build a side of a restored chain swap whose details Boltz
/// returned but whose public key the caller did not give. Without it that
/// side would silently be missing, and with the refund side the cooperative
/// exchange of a later claim.
pub(crate) fn validate_restore_side_key(
    details_present: bool,
    key_present: bool,
    side: &str,
) -> Result<(), Error> {
    if details_present && !key_present {
        return Err(Error::Protocol(format!(
            "Restored chain swap has {side} details: the {side} public key is needed"
        )));
    }
    Ok(())
}

/// Refuses a restored chain swap of which neither side could be built.
/// Without it a handle would exist that can neither claim nor refund.
pub(crate) fn validate_restore_has_side(has_side: bool) -> Result<(), Error> {
    if !has_side {
        return Err(Error::Protocol(
            "Restored chain swap has neither a claim side nor a refund side".to_string(),
        ));
    }
    Ok(())
}

/// The side of a chain swap an operation needs; a chain swap restored from
/// one key can lack either. Without it an operation would run on the script
/// of the other side.
pub(crate) fn require_chain_swap_side<T>(side: Option<T>, name: &str) -> Result<T, Error> {
    side.ok_or_else(|| Error::Protocol(format!("This restored chain swap has no {name} side")))
}

/// Refuses an expected lockup amount of zero. Without it every lockup would
/// pass the at-least rule and the amount check would be vacuous, as when the
/// zero of an amountless chain swap response is passed on.
pub(crate) fn validate_expected_amount_positive(expected_amount_sat: u64) -> Result<(), Error> {
    if expected_amount_sat == 0 {
        return Err(Error::Protocol(
            "Expected lockup amount has to be above zero".to_string(),
        ));
    }
    Ok(())
}

/// Refuses a claim through `SwapScript::construct_claim` with a script that
/// has no expected lockup amount. Without it such a claim would reveal the
/// preimage for a lockup of any amount.
pub(crate) fn require_expected_lockup_amount(expected: Option<Amount>) -> Result<Amount, Error> {
    let expected = expected.ok_or(Error::Protocol(
        "Expected lockup amount is not set for this claim".to_string(),
    ))?;
    validate_expected_amount_positive(expected.to_sat())?;
    Ok(expected)
}

/// Refuses to read a lockup without an expected amount unless the swap was
/// restored through Boltz. Without it the amount check could be skipped on
/// any swap by calling `server_lockup`.
pub(crate) fn validate_restored_origin(restored: bool) -> Result<(), Error> {
    if !restored {
        return Err(Error::Protocol(
            "server_lockup is only for a swap restored through Boltz: use verify_server_lockup with the expected amount"
                .to_string(),
        ));
    }
    Ok(())
}

/// Checks that the transaction the chain client returned for a lockup id is
/// that transaction. Without it a refund would be built from an output the
/// chain never held under that id.
pub(crate) fn validate_chain_lockup_txid<T: PartialEq + std::fmt::Display>(
    returned: &T,
    requested: &T,
) -> Result<(), Error> {
    if returned != requested {
        return Err(Error::Protocol(format!(
            "Chain client returned a different transaction for lockup {requested}"
        )));
    }
    Ok(())
}

/// Checks that the lockup transaction Boltz served hashes to the id Boltz
/// gave for it. Without it Boltz's id and Boltz's transaction could point a
/// refund at two different transactions.
pub(crate) fn validate_boltz_lockup_txid<T: PartialEq + std::fmt::Display>(
    actual: &T,
    expected: &T,
) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::Protocol(format!(
            "Lockup transaction ID mismatch: {actual},{expected}"
        )));
    }
    Ok(())
}

/// Whether an output pays the swap's script. Without it an output a chain
/// client reports for another script would be verified and claimed as the
/// lockup.
pub(crate) fn pays_script<S: PartialEq + ?Sized>(
    script_pubkey: &S,
    swap_script_pubkey: &S,
) -> bool {
    script_pubkey == swap_script_pubkey
}

/// Checks that the Liquid output the chain client returned pays the swap's
/// script; see [`pays_script`].
pub(crate) fn validate_liquid_lockup_script<S: PartialEq + ?Sized>(
    script_pubkey: &S,
    swap_script_pubkey: &S,
) -> Result<(), Error> {
    if !pays_script(script_pubkey, swap_script_pubkey) {
        return Err(Error::Protocol(
            "No Liquid UTXO detected for this script".to_string(),
        ));
    }
    Ok(())
}

/// The chain a lockup is on, for the per-chain zero-conf option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LockupChain {
    Bitcoin,
    Liquid,
}

/// The chains on which a lockup may be claimed before it confirms. Both are
/// off by default: a claim reveals the preimage, and Boltz can double-spend
/// an unconfirmed lockup afterwards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ZeroConfGuard {
    /// Allow claims of an unconfirmed Bitcoin lockup.
    pub bitcoin: bool,
    /// Allow claims of an unconfirmed Liquid lockup.
    pub liquid: bool,
}

impl ZeroConfGuard {
    /// Whether a lockup on `chain` may be claimed unconfirmed: only when
    /// that chain is opted in. Opting one chain in never allows the other.
    pub(crate) fn allows(&self, chain: LockupChain) -> bool {
        match chain {
            LockupChain::Bitcoin => self.bitcoin,
            LockupChain::Liquid => self.liquid,
        }
    }
}

/// Maps the state of a Liquid lockup to the claim rule: only a confirmed,
/// unspent output passes. Without it a claim would reveal the preimage for
/// a lockup Boltz can still double-spend, or has already spent.
pub(crate) fn validate_lockup_status(status: LockupStatus) -> Result<(), Error> {
    match status {
        LockupStatus::Confirmed => Ok(()),
        LockupStatus::Unconfirmed => Err(Error::LockupNotConfirmed),
        LockupStatus::Spent => Err(Error::LockupSpent),
    }
}

/// The error for a Bitcoin lockup that is not among the outputs a claim may
/// take: not yet confirmed by default, not visible at all under zero-conf.
/// Both are for the caller to retry. Without the first, a claim would go on
/// with an unconfirmed lockup.
pub(crate) fn missing_bitcoin_lockup(zero_conf: bool) -> Error {
    match zero_conf {
        true => Error::LockupNotVisible,
        false => Error::LockupNotConfirmed,
    }
}

/// Checks that an unblinded Liquid output is the L-BTC of `network`. Without
/// it Boltz could lock a worthless asset of the right amount and be paid in
/// bitcoin for it.
pub(crate) fn validate_lbtc_asset(
    asset: elements::AssetId,
    network: LiquidChain,
) -> Result<(), Error> {
    if asset != network.bitcoin() {
        return Err(Error::Protocol(format!("Asset is not bitcoin: {asset}")));
    }
    Ok(())
}

/// How the amount of a lockup is checked, and which output is taken when the
/// script holds several. Without an amount rule a claim reveals the preimage,
/// and so settles the Lightning payment, for a lockup that holds less than
/// was agreed.
#[derive(Clone, Copy, Debug)]
pub(crate) enum LockupAmount {
    /// The largest output has to hold at least this.
    AtLeast(Amount),
    /// The amount Boltz's restore entry states for a restored swap. A
    /// confirmed output that holds at least this is taken, whatever else is
    /// at the address. While no confirmed output holds it the rule is
    /// [`Self::Trusted`]: the amount picks an output and refuses none.
    Stated(Amount),
    /// The largest output, whatever it holds: a swap restored through Boltz
    /// whose restore entry states no amount. Without zero-conf the largest
    /// output has to be confirmed.
    Trusted,
}

impl LockupAmount {
    /// Whether a confirmed output of `amount` is taken over a larger
    /// unconfirmed one when both may be claimed. A swap without an expected
    /// amount cannot tell a lockup from a small output sent to its address,
    /// and takes the largest.
    pub(crate) fn prefers_confirmed(&self, amount: Amount) -> bool {
        matches!(*self, Self::AtLeast(expected) | Self::Stated(expected) if amount >= expected)
    }

    /// Whether an output larger than `confirmed`, the largest confirmed one,
    /// would be taken over it if it were confirmed.
    pub(crate) fn wants_larger(&self, confirmed: Amount) -> bool {
        match *self {
            Self::AtLeast(expected) | Self::Stated(expected) => confirmed < expected,
            Self::Trusted => true,
        }
    }

    /// Whether an unconfirmed output of `amount` may be the lockup still
    /// confirming while `confirmed` is the largest confirmed output. For a
    /// restored swap any larger output may be: it trusts Boltz for the
    /// amount, not a small output anyone can send to its address and have
    /// confirmed first.
    pub(crate) fn may_be_confirming(&self, confirmed: Amount, amount: Amount) -> bool {
        self.wants_larger(confirmed)
            && match *self {
                Self::AtLeast(expected) => amount >= expected,
                Self::Stated(_) | Self::Trusted => amount > confirmed,
            }
    }

    /// Whether an output of `amount` can be the lockup under this rule.
    /// `None` is a Liquid output that does not unblind to L-BTC, which never
    /// is.
    pub(crate) fn accepts(&self, amount: Option<Amount>) -> bool {
        match (*self, amount) {
            (_, None) => false,
            (Self::AtLeast(expected) | Self::Stated(expected), Some(amount)) => amount >= expected,
            (Self::Trusted, Some(_)) => true,
        }
    }

    /// Whether an unconfirmed output of `amount` would be taken as the lockup
    /// once it confirms and nothing else is at the address. A restored swap
    /// trusts Boltz for the amount, so any output would.
    pub(crate) fn may_confirm_as_lockup(&self, amount: Amount) -> bool {
        match *self {
            Self::AtLeast(expected) => amount >= expected,
            Self::Stated(_) | Self::Trusted => true,
        }
    }

    /// Applies the rule to the amount the chosen output, `txid:vout`, holds.
    /// The error names that output, for the caller to take to Boltz.
    pub(crate) fn validate(&self, amount: Amount, txid: String, vout: u32) -> Result<(), Error> {
        match *self {
            Self::AtLeast(expected) if amount < expected => Err(Error::LockupUnderfunded {
                swap_id: String::new(),
                txid,
                vout,
                amount_sat: amount.to_sat(),
                expected_sat: expected.to_sat(),
            }),
            _ => Ok(()),
        }
    }

    /// The rule of a swap restored through Boltz: the amount of Boltz's
    /// restore entry when it states one, and whatever the largest output
    /// holds otherwise. Without the amount, any larger unconfirmed output at
    /// the address, which anyone can send, holds a confirmed lockup back
    /// until the timeout.
    pub(crate) fn restored(amount_sat: Option<u64>) -> Self {
        match amount_sat {
            Some(sat) if sat > 0 => Self::Stated(Amount::from_sat(sat)),
            _ => Self::Trusted,
        }
    }
}

/// Checks that a lockup holds exactly the expected amount. Without it a
/// claim reveals the preimage for a lockup of another amount.
pub(crate) fn validate_exact_lockup_amount(actual: Amount, expected: Amount) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::Protocol(format!(
            "Lockup amount mismatch: {actual} != {expected}"
        )));
    }
    Ok(())
}

/// Liquid variant of [`validate_exact_lockup_amount`], on the unblinded
/// value.
pub(crate) fn validate_exact_lockup_amount_liquid(
    actual_sat: u64,
    expected_sat: u64,
) -> Result<(), Error> {
    if actual_sat != expected_sat {
        return Err(Error::Protocol(format!(
            "Lockup amount mismatch: {} BTC != {} BTC",
            Amount::from_sat(actual_sat),
            Amount::from_sat(expected_sat)
        )));
    }
    Ok(())
}

/// Checks that a verified lockup was verified for this swap id. Without it
/// the proof of one swap's lockup could be spent against another swap.
pub(crate) fn validate_lockup_swap_id(lockup_swap_id: &str, swap_id: &str) -> Result<(), Error> {
    if lockup_swap_id != swap_id {
        return Err(Error::Protocol(format!(
            "Lockup was verified for swap {lockup_swap_id}, not for swap {swap_id}"
        )));
    }
    Ok(())
}

/// The error for a verified lockup that is not an output of this swap.
pub(crate) fn foreign_lockup() -> Error {
    Error::Protocol("Lockup does not belong to this swap".to_string())
}

/// Checks that the output of a verified lockup pays this swap's script.
/// Without it a claim would be signed, and the preimage revealed, for an
/// output this swap's keys cannot spend.
pub(crate) fn validate_lockup_belongs_to_swap<S: PartialEq + ?Sized>(
    script_pubkey: &S,
    swap_script_pubkey: &S,
) -> Result<(), Error> {
    if !pays_script(script_pubkey, swap_script_pubkey) {
        return Err(foreign_lockup());
    }
    Ok(())
}

/// Checks that a lockup verified without confirmation is claimed only with
/// the zero-conf option of its chain set again. Without it a proof obtained
/// under zero-conf would let a default claim spend an unconfirmed lockup.
pub(crate) fn validate_claim_confirmation(confirmed: bool, zero_conf: bool) -> Result<(), Error> {
    if !confirmed && !zero_conf {
        return Err(Error::LockupNotConfirmed);
    }
    Ok(())
}

/// Checks a lockup taken under zero-conf against what the chain client
/// sees: it has to be among the outputs the client lists at the swap
/// address, and no transaction the client knows may spend it, unconfirmed
/// ones included. Without it a claim would reveal the preimage for a lockup
/// that was replaced or spent since it was read. A lockup the client does
/// not list is [`Error::LockupNotVisible`], for the caller to retry: right
/// after a broadcast the client may not have indexed it yet.
pub(crate) fn validate_unconfirmed_lockup(listed: bool, unspent: bool) -> Result<(), Error> {
    match (listed, unspent) {
        (false, _) => Err(Error::LockupNotVisible),
        (true, false) => Err(Error::LockupSpent),
        (true, true) => Ok(()),
    }
}

/// The error for a Liquid lockup the chain client no longer lists among the
/// unspent outputs at the swap address, from its state: spent once a
/// confirmed transaction spends it, otherwise not visible, for the caller to
/// retry.
pub(crate) fn unlisted_lockup(status: LockupStatus) -> Error {
    match status {
        LockupStatus::Spent => Error::LockupSpent,
        LockupStatus::Confirmed | LockupStatus::Unconfirmed => Error::LockupNotVisible,
    }
}

/// Checks, when the largest confirmed output at the swap address may not be
/// the lockup, that no unconfirmed output may be
/// ([`LockupAmount::may_be_confirming`]). Without it a confirmed output too
/// small to be the lockup, which anyone can send, would turn the retryable
/// [`Error::LockupNotConfirmed`] of a lockup still confirming into an amount
/// error, or, for a restored swap, be claimed in place of the lockup.
pub(crate) fn validate_no_confirming_lockup(confirming: bool) -> Result<(), Error> {
    if confirming {
        return Err(Error::LockupNotConfirmed);
    }
    Ok(())
}

/// Checks, at claim time, that a Bitcoin lockup verified earlier is still
/// among the confirmed unspent outputs of the swap script. Without it a
/// stale proof would let a claim reveal the preimage for a lockup that was
/// reorged out or spent since. The error is the retryable
/// [`Error::LockupNotConfirmed`]; the caller turns it into
/// [`Error::LockupSpent`] when the chain client lists a confirmed spend of
/// the lockup. On Liquid the same rule is [`validate_lockup_status`].
pub(crate) fn validate_lockup_still_confirmed(still_confirmed: bool) -> Result<(), Error> {
    if !still_confirmed {
        return Err(Error::LockupNotConfirmed);
    }
    Ok(())
}

/// Checks a claim at or after the timeout against every spend of the lockup
/// the chain client knows, unconfirmed ones included. Boltz's refund is valid
/// by then. Without it a claim would reveal the preimage while the refund is
/// already on its way to a block, and Boltz could keep its lockup and take
/// the user's side with the preimage.
pub(crate) fn validate_late_claim(unspent: bool) -> Result<(), Error> {
    if !unspent {
        return Err(Error::LockupSpent);
    }
    Ok(())
}

/// Refuses a cooperative chain swap claim without the refund keys when the
/// swap has its lockup side. Without it Boltz would be asked to co-sign
/// while its own claim of the user's lockup is left unsigned, which the
/// handle can provide.
pub(crate) fn require_refund_keys_for_cooperative_claim(
    cooperative: bool,
    has_refund_keys: bool,
) -> Result<(), Error> {
    if cooperative && !has_refund_keys {
        return Err(Error::Protocol(
            "Refund keys are needed to claim this chain swap cooperatively".to_string(),
        ));
    }
    Ok(())
}

/// Checks that the preimage opens the hashlock of the swap script, before a
/// claim is built. Without it a wrong preimage would be sent to Boltz or put
/// in a transaction that can never confirm.
pub(crate) fn validate_preimage_hashlock(
    preimage: &Preimage,
    hashlock: &hash160::Hash,
    missing_preimage: &str,
) -> Result<(), Error> {
    let preimage_bytes = preimage
        .bytes
        .ok_or(Error::Protocol(missing_preimage.to_string()))?;
    let actual_hashlock = hash160::Hash::hash(&preimage_bytes);
    if actual_hashlock != *hashlock {
        return Err(Error::Protocol(format!(
            "Preimage hashlock mismatch: {actual_hashlock},{hashlock}"
        )));
    }
    Ok(())
}

/// Proof-of-payment gate for cooperative submarine claims: the preimage the
/// server returns must hash to the payment hash committed in the invoice.
/// Partial-signing without this check would let the server key-path-sweep
/// the lockup without ever paying the invoice.
pub fn verify_submarine_preimage(invoice: &str, preimage_hex: &str) -> Result<(), Error> {
    let preimage = Preimage::from_str(preimage_hex)?;
    let invoice = LightningInvoice::from_str(invoice)?;
    if invoice.payment_hash() != preimage.sha256.to_string() {
        return Err(Error::Protocol(
            "Preimage does not match invoice payment hash".to_string(),
        ));
    }
    Ok(())
}

/// Checks that the preimage Boltz presents for a cooperative submarine claim
/// opens the hashlock of the swap script. Without it the proof of payment is
/// bound only to the invoice the caller passes, and a caller passing another
/// paid invoice would sign away a lockup whose own invoice was never paid.
pub(crate) fn validate_presented_preimage_hashlock(
    preimage_hex: &str,
    hashlock: &hash160::Hash,
) -> Result<(), Error> {
    let preimage = Preimage::from_str(preimage_hex)?;
    validate_preimage_hashlock(&preimage, hashlock, "Boltz presented no preimage")
}

/// Checks that the invoice a cooperative submarine claim is verified against
/// is the invoice the swap was created or restored with. Without it Boltz's
/// proof of payment could be checked against another invoice, one that was
/// paid, while this swap's was not.
pub(crate) fn validate_swap_invoice(known: Option<&str>, invoice: &str) -> Result<(), Error> {
    if known.is_some_and(|known| known != invoice) {
        return Err(Error::Protocol(
            "Invoice is not the invoice of this swap".to_string(),
        ));
    }
    Ok(())
}

/// Checks that the key Boltz presents for a cooperative signature is the
/// counterparty key of the swap script. Without it our partial signature
/// could be requested for a key aggregate other than the swap's.
pub(crate) fn validate_cooperative_counterparty(
    public_key: &PublicKey,
    expected: &PublicKey,
) -> Result<(), Error> {
    if public_key != expected {
        return Err(Error::Protocol(format!(
            "Cooperative counterparty public key mismatch: {public_key},{expected}"
        )));
    }
    Ok(())
}

/// Refuses a Boltz partial signature that does not verify, on Bitcoin.
/// Without it an invalid signature would be aggregated into a transaction
/// that cannot confirm, after the preimage was already sent to Boltz.
pub(crate) fn validate_boltz_partial_signature_bitcoin(valid: bool) -> Result<(), Error> {
    if !valid {
        return Err(Error::Protocol(
            "Invalid partial-sig received from Boltz".to_string(),
        ));
    }
    Ok(())
}

/// Liquid variant of [`validate_boltz_partial_signature_bitcoin`].
pub(crate) fn validate_boltz_partial_signature_liquid(valid: bool) -> Result<(), Error> {
    if !valid {
        return Err(Error::Taproot(
            "Unable to verify Partial Signature".to_string(),
        ));
    }
    Ok(())
}

/// Default timeout margin of a [`TimeoutGuard`], in blocks.
pub const DEFAULT_TIMEOUT_MARGIN: u8 = 3;

const DEFAULT_MARGIN: NonZeroU8 = match NonZeroU8::new(DEFAULT_TIMEOUT_MARGIN) {
    Some(margin) => margin,
    None => panic!("default timeout margin is zero"),
};

/// Keeps claim and refund signing away from the lockup's timeout.
///
/// Within `margin` blocks of the timeout (`tip + margin >= timeout`) nothing
/// is signed together with Boltz: a cooperative claim would hand Boltz the
/// preimage when its own refund is valid or about to be, and a refund needs
/// nobody once the timeout is reached. Such a transaction is built on the
/// script path instead. A claim at or after the timeout is refused with
/// [`Error::LockupTimeoutReached`] unless explicitly allowed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeoutGuard {
    tip_height: Option<u32>,
    margin: NonZeroU8,
    claim_after_timeout: bool,
}

impl Default for TimeoutGuard {
    fn default() -> Self {
        Self {
            tip_height: None,
            margin: DEFAULT_MARGIN,
            claim_after_timeout: false,
        }
    }
}

impl TimeoutGuard {
    /// Height of the chain tip the timeout is compared with. While it is not
    /// set, cooperative signing is refused with an error; script-path signing
    /// proceeds unchecked.
    pub fn with_tip_height(mut self, tip_height: u32) -> Self {
        self.tip_height = Some(tip_height);
        self
    }

    /// Margin in blocks, 1 to 255. Zero is rejected. Defaults to
    /// [`DEFAULT_TIMEOUT_MARGIN`].
    pub fn with_margin(mut self, blocks: u8) -> Result<Self, Error> {
        self.margin = NonZeroU8::new(blocks).ok_or_else(|| {
            Error::Generic("Timeout margin must be between 1 and 255 blocks".to_string())
        })?;
        Ok(self)
    }

    /// Allow a claim at or after the timeout. Boltz's refund is valid by then,
    /// so the claim races it: see
    /// [`TransactionOptions::with_claim_after_timeout`](crate::swaps::TransactionOptions::with_claim_after_timeout).
    pub fn with_claim_after_timeout(mut self, claim_after_timeout: bool) -> Self {
        self.claim_after_timeout = claim_after_timeout;
        self
    }

    pub fn tip_height(&self) -> Option<u32> {
        self.tip_height
    }

    pub fn margin(&self) -> u8 {
        self.margin.get()
    }

    pub fn claim_after_timeout(&self) -> bool {
        self.claim_after_timeout
    }

    /// Whether the tip is at or after the height `timeout`.
    pub(crate) fn timeout_reached(&self, timeout: Option<u32>) -> bool {
        matches!((self.tip_height, timeout), (Some(tip), Some(timeout)) if tip >= timeout)
    }

    /// Whether a claim of a lockup timing out at height `timeout` may be
    /// signed together with Boltz; `false` means the script path.
    pub(crate) fn claim_cooperative(
        &self,
        timeout: Option<u32>,
        cooperative: bool,
    ) -> Result<bool, Error> {
        if self.timeout_reached(timeout) && !self.claim_after_timeout {
            return Err(Error::LockupTimeoutReached);
        }
        self.cooperative(timeout, cooperative)
    }

    /// Whether a refund of a lockup timing out at height `timeout` may be
    /// signed together with Boltz; `false` means the script path.
    pub(crate) fn refund_cooperative(
        &self,
        timeout: Option<u32>,
        cooperative: bool,
    ) -> Result<bool, Error> {
        self.cooperative(timeout, cooperative)
    }

    fn cooperative(&self, timeout: Option<u32>, cooperative: bool) -> Result<bool, Error> {
        if !cooperative {
            return Ok(false);
        }
        match (self.tip_height, timeout) {
            (Some(tip), Some(timeout)) => {
                Ok(tip.saturating_add(u32::from(self.margin.get())) < timeout)
            }
            _ => Err(Error::Protocol(
                "Cooperative signing refused: the lockup timeout cannot be compared with the chain tip"
                    .to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::BitcoinChain;

    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    wasm_bindgen_test::wasm_bindgen_test_configure!(run_in_browser);

    const BTC: Chain = Chain::Bitcoin(BitcoinChain::Bitcoin);
    const LBTC: Chain = Chain::Liquid(LiquidChain::Liquid);

    #[test]
    fn claim_timeout_needs_six_hours() {
        assert!(validate_claim_timeout(BTC, 1_000 + 144, 1_000).is_ok());
        assert!(validate_claim_timeout(BTC, 1_000 + 36, 1_000).is_ok());
        assert!(validate_claim_timeout(BTC, 1_000 + 35, 1_000).is_err());
        assert!(validate_claim_timeout(LBTC, 1_000 + 1_440, 1_000).is_ok());
        assert!(validate_claim_timeout(LBTC, 1_000 + 359, 1_000).is_err());
    }

    #[test]
    fn refund_timeout_waits_at_most_fourteen_days() {
        assert!(validate_refund_timeout(BTC, 1_000 + 1_008, 1_000).is_ok());
        assert!(validate_refund_timeout(BTC, 1_000 + 2_016, 1_000).is_ok());
        assert!(validate_refund_timeout(BTC, 1_000 + 2_017, 1_000).is_err());
        assert!(validate_refund_timeout(LBTC, 1_000 + 10_080, 1_000).is_ok());
        assert!(validate_refund_timeout(LBTC, 1_000 + 20_161, 1_000).is_err());
    }

    #[test]
    fn refund_timeout_must_lie_ahead() {
        assert!(validate_refund_timeout(BTC, 1_000, 1_000).is_err());
        assert!(validate_refund_timeout(BTC, 999, 1_000).is_err());
    }

    const TIMEOUT: Option<u32> = Some(1_000);

    #[test]
    fn margin_defaults_to_three_and_rejects_zero() {
        let guard = TimeoutGuard::default();
        assert_eq!(guard.margin(), 3);
        assert_eq!(guard.margin(), DEFAULT_TIMEOUT_MARGIN);
        assert_eq!(guard.tip_height(), None);
        assert!(!guard.claim_after_timeout());

        assert!(matches!(guard.with_margin(0), Err(Error::Generic(_))));
        assert_eq!(guard.with_margin(1).unwrap().margin(), 1);
        assert_eq!(guard.with_margin(255).unwrap().margin(), 255);
    }

    #[test]
    fn cooperative_stops_inside_the_margin() {
        let at = |tip| TimeoutGuard::default().with_tip_height(tip);

        assert!(at(996).claim_cooperative(TIMEOUT, true).unwrap());
        assert!(!at(997).claim_cooperative(TIMEOUT, true).unwrap());
        assert!(!at(999).claim_cooperative(TIMEOUT, true).unwrap());
        assert!(at(996).refund_cooperative(TIMEOUT, true).unwrap());
        assert!(!at(997).refund_cooperative(TIMEOUT, true).unwrap());
        assert!(!at(1_000).refund_cooperative(TIMEOUT, true).unwrap());
        assert!(!at(u32::MAX).refund_cooperative(TIMEOUT, true).unwrap());

        let wide = at(745).with_margin(255).unwrap();
        assert!(!wide.claim_cooperative(TIMEOUT, true).unwrap());
        assert!(at(744)
            .with_margin(255)
            .unwrap()
            .claim_cooperative(TIMEOUT, true)
            .unwrap());

        assert!(!at(10).claim_cooperative(TIMEOUT, false).unwrap());
        assert!(!at(10).refund_cooperative(TIMEOUT, false).unwrap());
    }

    #[test]
    fn claim_at_or_after_timeout_needs_opt_in() {
        let at = |tip| TimeoutGuard::default().with_tip_height(tip);

        for tip in [1_000, 1_001, u32::MAX] {
            for cooperative in [true, false] {
                assert!(matches!(
                    at(tip).claim_cooperative(TIMEOUT, cooperative),
                    Err(Error::LockupTimeoutReached)
                ));
                assert!(!at(tip)
                    .with_claim_after_timeout(true)
                    .claim_cooperative(TIMEOUT, cooperative)
                    .unwrap());
            }
        }
        assert!(!at(999).claim_cooperative(TIMEOUT, false).unwrap());
    }

    #[test]
    fn unknown_tip_or_timeout_refuses_cooperative_only() {
        let guard = TimeoutGuard::default();
        assert!(matches!(
            guard.claim_cooperative(TIMEOUT, true),
            Err(Error::Protocol(_))
        ));
        assert!(matches!(
            guard.refund_cooperative(TIMEOUT, true),
            Err(Error::Protocol(_))
        ));
        assert!(matches!(
            guard.with_tip_height(10).claim_cooperative(None, true),
            Err(Error::Protocol(_))
        ));
        assert!(!guard.claim_cooperative(TIMEOUT, false).unwrap());
        assert!(!guard.refund_cooperative(TIMEOUT, false).unwrap());
        assert!(!guard
            .with_tip_height(u32::MAX)
            .claim_cooperative(None, false)
            .unwrap());
    }

    const BIP21_BTC: Chain = Chain::Bitcoin(crate::network::BitcoinChain::Bitcoin);
    const BIP21_LBTC: Chain = Chain::Liquid(crate::network::LiquidChain::Liquid);
    const LBTC_ASSET: &str = "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d";

    /// The URIs Boltz sends: recorded from its mainnet API on 2026-12-17, with
    /// the address shortened.
    #[test]
    fn bip21_uris_of_boltz_are_accepted() {
        for (uri, chain, address, amount_sat) in [
            (
                "bitcoin:bc1qaddr?amount=0.00078418&label=Send%20to%20L-BTC%20address".to_string(),
                BIP21_BTC,
                "bc1qaddr",
                78_418,
            ),
            (
                "bitcoin:bc1qaddr?amount=0.0001&label=Send%20to%20BTC%20lightning".to_string(),
                BIP21_BTC,
                "bc1qaddr",
                10_000,
            ),
            (
                "bitcoin:bc1qaddr?label=Send%20to%20L-BTC%20address".to_string(),
                BIP21_BTC,
                "bc1qaddr",
                0,
            ),
            (
                format!(
                    "liquidnetwork:lq1addr?amount=0.00025&label=Send%20to%20BTC%20address\
                     &assetid={LBTC_ASSET}"
                ),
                BIP21_LBTC,
                "lq1addr",
                25_000,
            ),
            (
                format!(
                    "liquidnetwork:lq1addr?label=Send%20to%20BTC%20address&assetid={LBTC_ASSET}"
                ),
                BIP21_LBTC,
                "lq1addr",
                0,
            ),
        ] {
            validate_bip21(&uri, chain, address, amount_sat)
                .unwrap_or_else(|error| panic!("{error:?}"));
        }
    }

    #[test]
    fn bip21_that_asks_for_anything_else_is_refused() {
        let asset = format!("assetid={LBTC_ASSET}");
        let testnet_asset =
            "assetid=144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";
        let btc = |rest: &str| (format!("bitcoin:{rest}"), BIP21_BTC, "bc1qaddr");
        let lbtc = |rest: &str| (format!("liquidnetwork:{rest}"), BIP21_LBTC, "lq1addr");
        let raw = |uri: &str, chain, address| (uri.to_string(), chain, address);

        for (what, cases) in [
            (
                "parameter",
                vec![
                    btc("bc1qaddr?amount=0.0001&lightning=lnbc1boltz"),
                    btc("bc1qaddr?lightning=lnbc1boltz&amount=0.0001"),
                    btc("bc1qaddr?amount=0.0001&LIGHTNING=lnbc1boltz"),
                    btc("bc1qaddr?amount=0.0001&pj=https://boltz/pj"),
                    btc("bc1qaddr?amount=0.0001&req-pay=1"),
                    btc("bc1qaddr?amount=0.0001&Amount=10"),
                    btc("bc1qaddr?%61mount=10&amount=0.0001"),
                    btc("bc1qaddr?amount=0.0001&amount=0.0001"),
                    btc("bc1qaddr?amount=0.0001&amount=1"),
                    btc("bc1qaddr?amount=0.0001&label=a&label=b"),
                    lbtc(&format!("lq1addr?amount=0.0001&{asset}&{asset}")),
                ],
            ),
            (
                "amount",
                vec![
                    btc("bc1qaddr"),
                    btc("bc1qaddr?label=x"),
                    btc("bc1qaddr?amount=0.00010001"),
                    btc("bc1qaddr?amount=0.00009999"),
                    btc("bc1qaddr?amount="),
                    btc("bc1qaddr?amount"),
                    btc("bc1qaddr?amount=abc"),
                    btc("bc1qaddr?amount=0.0001#"),
                    lbtc(&format!("lq1addr?{asset}")),
                ],
            ),
            (
                "asset",
                vec![
                    lbtc("lq1addr?amount=0.0001"),
                    lbtc(&format!("lq1addr?amount=0.0001&{testnet_asset}")),
                    btc(&format!("bc1qaddr?amount=0.0001&{asset}")),
                ],
            ),
            (
                "address",
                vec![
                    btc("bc1qother?amount=0.0001"),
                    btc("bc1qaddr2?amount=0.0001"),
                    btc("BC1QADDR?amount=0.0001"),
                    btc("?amount=0.0001"),
                ],
            ),
            (
                "scheme",
                vec![
                    raw(":bc1qaddr?amount=0.0001", BIP21_BTC, "bc1qaddr"),
                    raw("javascript:bc1qaddr?amount=0.0001", BIP21_BTC, "bc1qaddr"),
                    raw(
                        "liquidnetwork:bc1qaddr?amount=0.0001",
                        BIP21_BTC,
                        "bc1qaddr",
                    ),
                    raw("bitcoin:lq1addr?amount=0.0001", BIP21_LBTC, "lq1addr"),
                    raw("liquidfoo:lq1addr?amount=0.0001", BIP21_LBTC, "lq1addr"),
                    raw("liquidtestnet:lq1addr?amount=0.0001", BIP21_LBTC, "lq1addr"),
                ],
            ),
            ("format", vec![raw("bc1qaddr", BIP21_BTC, "bc1qaddr")]),
        ] {
            for (uri, chain, address) in cases {
                let error = validate_bip21(&uri, chain, address, 10_000).unwrap_err();
                assert_eq!(error.message(), format!("BIP21 {what} mismatch: {uri}"));
            }
        }
        assert!(
            validate_bip21("bitcoin:bc1qaddr?amount=0.0001", BIP21_BTC, "bc1qaddr", 0).is_err()
        );
    }

    fn signed_test_invoice(payment_hash: sha256::Hash) -> String {
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

        let secp = Secp256k1::new();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[41u8; 32]).unwrap();
        InvoiceBuilder::new(Currency::Bitcoin)
            .description("verify_submarine_preimage test".to_string())
            .payment_hash(payment_hash)
            .payment_secret(PaymentSecret([7u8; 32]))
            .duration_since_epoch(std::time::Duration::from_secs(1_726_000_000))
            .min_final_cltv_expiry_delta(144)
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
            .unwrap()
            .to_string()
    }

    #[test]
    fn submarine_preimage_matching_invoice_is_accepted() {
        let preimage = [42u8; 32];
        let invoice = signed_test_invoice(sha256::Hash::hash(&preimage));
        let preimage_hex = preimage
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        assert!(verify_submarine_preimage(&invoice, &preimage_hex).is_ok());
    }

    #[test]
    fn submarine_preimage_mismatch_is_rejected() {
        let preimage = [42u8; 32];
        let invoice = signed_test_invoice(sha256::Hash::hash(&preimage));
        let wrong = [43u8; 32]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        assert!(matches!(
            verify_submarine_preimage(&invoice, &wrong),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn presented_preimage_has_to_open_the_script_hashlock() {
        let preimage = [42u8; 32];
        let preimage_hex = preimage
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let hashlock = hash160::Hash::hash(&preimage);
        let other_hashlock = hash160::Hash::hash(&[43u8; 32]);

        validate_presented_preimage_hashlock(&preimage_hex, &hashlock).unwrap();
        let error =
            validate_presented_preimage_hashlock(&preimage_hex, &other_hashlock).unwrap_err();
        assert!(error.message().starts_with("Preimage hashlock mismatch"));
        assert!(validate_presented_preimage_hashlock("not-hex", &hashlock).is_err());
    }

    #[test]
    fn submarine_preimage_bad_hex_is_rejected() {
        let preimage = [42u8; 32];
        let invoice = signed_test_invoice(sha256::Hash::hash(&preimage));

        assert!(verify_submarine_preimage(&invoice, "not-hex").is_err());
    }

    fn invoice_of(amount_msat: Option<u64>) -> String {
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

        let secp = Secp256k1::new();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[41u8; 32]).unwrap();
        let builder = InvoiceBuilder::new(Currency::Regtest)
            .description("magic routing hint test".to_string())
            .payment_hash(sha256::Hash::hash(&[3; 32]))
            .payment_secret(PaymentSecret([7u8; 32]))
            .duration_since_epoch(std::time::Duration::from_secs(1_726_000_000))
            .min_final_cltv_expiry_delta(144);
        match amount_msat {
            Some(amount_msat) => builder.amount_milli_satoshis(amount_msat),
            None => builder,
        }
        .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
        .unwrap()
        .to_string()
    }

    fn regtest_liquid_address(confidential: bool) -> String {
        let secp = elements::secp256k1_zkp::Secp256k1::new();
        let key = bitcoin::secp256k1::SecretKey::from_slice(&[5u8; 32]).unwrap();
        let public_key = elements::bitcoin::PublicKey::new(key.public_key(&secp));
        let blinder = confidential.then(|| {
            bitcoin::secp256k1::SecretKey::from_slice(&[6u8; 32])
                .unwrap()
                .public_key(&secp)
        });
        elements::Address::p2wpkh(&public_key, blinder, &elements::AddressParams::ELEMENTS)
            .to_string()
    }

    #[test]
    fn mrh_payment_is_bound_to_the_invoice_asset_and_network() {
        let regtest = Chain::Liquid(LiquidChain::LiquidRegtest);
        let lbtc = LiquidChain::LiquidRegtest.bitcoin().to_string();
        let invoice = invoice_of(Some(100_000_000));
        let sat = Amount::from_sat;
        let check = |address: &str, amount: Amount, assetid: Option<&str>, invoice: &str| {
            validate_mrh_payment(regtest, address, amount, assetid, invoice)
        };

        for address in [regtest_liquid_address(true), regtest_liquid_address(false)] {
            check(&address, sat(99_000), Some(&lbtc), &invoice).unwrap();
            check(&address, sat(100_000), Some(&lbtc), &invoice).unwrap();
            check(&address, sat(1), Some(&lbtc.to_uppercase()), &invoice).unwrap();
        }
        let address = regtest_liquid_address(true);

        let error = check(&address, sat(100_001), Some(&lbtc), &invoice).unwrap_err();
        assert!(error
            .message()
            .starts_with("BIP21 amount of the magic routing hint exceeds the invoice amount"));
        let error = check(
            &address,
            sat(100_000),
            Some(&lbtc),
            &invoice_of(Some(99_999_999)),
        )
        .unwrap_err();
        assert!(error.message().contains("exceeds the invoice amount"));

        let error = check(&address, Amount::ZERO, Some(&lbtc), &invoice).unwrap_err();
        assert_eq!(
            error.message(),
            "BIP21 of the magic routing hint carries no amount"
        );
        let error = check(&address, sat(99_000), Some(&lbtc), &invoice_of(None)).unwrap_err();
        assert_eq!(error.message(), "Invoice carries no amount");

        for assetid in [
            None,
            Some(LiquidChain::Liquid.bitcoin().to_string()),
            Some(String::new()),
        ] {
            let error = check(&address, sat(99_000), assetid.as_deref(), &invoice).unwrap_err();
            assert_eq!(error.message(), "Asset Id missmatch in Magic Routing Hint");
        }

        for address in [
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            "not an address",
            "",
        ] {
            assert!(check(address, sat(99_000), Some(&lbtc), &invoice).is_err());
        }
        let mainnet = Chain::Liquid(LiquidChain::Liquid);
        assert!(validate_mrh_payment(
            mainnet,
            &regtest_liquid_address(true),
            sat(99_000),
            Some(&LiquidChain::Liquid.bitcoin().to_string()),
            &invoice
        )
        .is_err());

        let bitcoin = Chain::Bitcoin(BitcoinChain::BitcoinRegtest);
        validate_mrh_payment(
            bitcoin,
            "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
            sat(99_000),
            None,
            &invoice,
        )
        .unwrap();
        assert!(validate_mrh_payment(
            bitcoin,
            "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
            sat(99_000),
            None,
            &invoice
        )
        .is_err());
    }

    #[test]
    fn direct_payment_rules_reject_a_mismatch() {
        assert!(validate_single_bip21_parameter(true, "amount", "uri").is_err());
        validate_single_bip21_parameter(false, "amount", "uri").unwrap();

        assert!(require_direct_amount(None).is_err());
        assert_eq!(
            require_direct_amount(Some(Amount::from_sat(7))).unwrap(),
            Amount::from_sat(7)
        );
        assert!(validate_expected_direct_amount(0).is_err());
        validate_expected_direct_amount(1).unwrap();

        validate_direct_address(None, "lq1a").unwrap();
        validate_direct_address(Some("lq1a"), "lq1a").unwrap();
        assert!(validate_direct_address(Some("lq1a"), "lq1b").is_err());

        assert!(validate_direct_confirmation(LockupStatus::Confirmed, false).unwrap());
        assert!(validate_direct_confirmation(LockupStatus::Spent, false).unwrap());
        assert!(!validate_direct_confirmation(LockupStatus::Unconfirmed, true).unwrap());
        assert!(matches!(
            validate_direct_confirmation(LockupStatus::Unconfirmed, false),
            Err(Error::LockupNotConfirmed)
        ));
    }

    #[test]
    fn lockup_amount_is_exact_or_at_least() {
        let sat = Amount::from_sat;

        let at = || ("ab".repeat(32), 1);
        let validate = |rule: LockupAmount, amount: u64| {
            let (txid, vout) = at();
            rule.validate(sat(amount), txid, vout)
        };
        validate(LockupAmount::AtLeast(sat(100)), 100).unwrap();
        validate(LockupAmount::AtLeast(sat(100)), 101).unwrap();
        let err = validate(LockupAmount::AtLeast(sat(100)), 99).unwrap_err();
        assert!(matches!(
            &err,
            Error::LockupUnderfunded { swap_id, txid, vout: 1, amount_sat: 99, expected_sat: 100 }
                if swap_id.is_empty() && *txid == at().0
        ));
        assert_eq!(
            err.message(),
            format!(
                "Lockup amount is below the expected amount: output {}:1 holds 99 sat, expected at least 100 sat",
                at().0
            )
        );

        validate(LockupAmount::Trusted, 0).unwrap();
        validate(LockupAmount::Stated(sat(100)), 99).unwrap();

        assert!(matches!(
            LockupAmount::restored(Some(100)),
            LockupAmount::Stated(amount) if amount == sat(100)
        ));
        assert!(matches!(
            LockupAmount::restored(Some(0)),
            LockupAmount::Trusted
        ));
        assert!(matches!(
            LockupAmount::restored(None),
            LockupAmount::Trusted
        ));

        validate_exact_lockup_amount_liquid(100, 100).unwrap();
        assert!(validate_exact_lockup_amount_liquid(100, 101).is_err());
        assert!(validate_expected_amount_positive(0).is_err());
        validate_expected_amount_positive(1).unwrap();
        assert!(require_expected_lockup_amount(None).is_err());
        assert_eq!(
            require_expected_lockup_amount(Some(sat(1))).unwrap(),
            sat(1)
        );
    }

    #[test]
    fn a_larger_unconfirmed_output_may_be_the_lockup_only_when_it_would_be_taken() {
        let sat = Amount::from_sat;
        let at_least = LockupAmount::AtLeast(sat(100));

        assert!(at_least.wants_larger(sat(99)));
        assert!(!at_least.wants_larger(sat(100)));
        assert!(at_least.may_be_confirming(sat(99), sat(100)));
        assert!(!at_least.may_be_confirming(sat(99), sat(99)));
        assert!(!at_least.may_be_confirming(sat(100), sat(1_000)));

        let stated = LockupAmount::Stated(sat(100));
        assert!(stated.prefers_confirmed(sat(100)));
        assert!(!stated.prefers_confirmed(sat(99)));
        assert!(!stated.wants_larger(sat(100)));
        assert!(!stated.may_be_confirming(sat(100), sat(1_000)));
        assert!(stated.wants_larger(sat(99)));
        assert!(stated.may_be_confirming(sat(50), sat(99)));
        assert!(!stated.may_be_confirming(sat(50), sat(50)));

        assert!(LockupAmount::Trusted.wants_larger(sat(1_000)));
        assert!(LockupAmount::Trusted.may_be_confirming(sat(99), sat(100)));
        assert!(!LockupAmount::Trusted.may_be_confirming(sat(100), sat(100)));
        assert!(!LockupAmount::Trusted.may_be_confirming(sat(100), sat(99)));
    }

    #[test]
    fn lockup_status_maps_to_the_claim_errors() {
        validate_lockup_status(LockupStatus::Confirmed).unwrap();
        assert!(matches!(
            validate_lockup_status(LockupStatus::Unconfirmed),
            Err(Error::LockupNotConfirmed)
        ));
        assert!(matches!(
            validate_lockup_status(LockupStatus::Spent),
            Err(Error::LockupSpent)
        ));
        assert!(matches!(
            missing_bitcoin_lockup(false),
            Error::LockupNotConfirmed
        ));
        assert!(matches!(
            missing_bitcoin_lockup(true),
            Error::LockupNotVisible
        ));
    }

    #[test]
    fn zero_conf_is_per_chain() {
        let bitcoin_only = ZeroConfGuard {
            bitcoin: true,
            liquid: false,
        };
        let liquid_only = ZeroConfGuard {
            bitcoin: false,
            liquid: true,
        };
        assert!(bitcoin_only.allows(LockupChain::Bitcoin));
        assert!(!liquid_only.allows(LockupChain::Bitcoin));
        assert!(liquid_only.allows(LockupChain::Liquid));
        assert!(!bitcoin_only.allows(LockupChain::Liquid));
        assert_eq!(
            ZeroConfGuard::default(),
            ZeroConfGuard {
                bitcoin: false,
                liquid: false
            }
        );

        validate_claim_confirmation(true, false).unwrap();
        validate_claim_confirmation(false, true).unwrap();
        assert!(matches!(
            validate_claim_confirmation(false, false),
            Err(Error::LockupNotConfirmed)
        ));
    }

    #[test]
    fn claim_rechecks_every_lockup() {
        validate_unconfirmed_lockup(true, true).unwrap();
        assert!(matches!(
            validate_unconfirmed_lockup(true, false),
            Err(Error::LockupSpent)
        ));
        for unspent in [true, false] {
            assert!(matches!(
                validate_unconfirmed_lockup(false, unspent),
                Err(Error::LockupNotVisible)
            ));
        }
        assert!(matches!(
            unlisted_lockup(LockupStatus::Spent),
            Error::LockupSpent
        ));
        for status in [LockupStatus::Confirmed, LockupStatus::Unconfirmed] {
            assert!(matches!(unlisted_lockup(status), Error::LockupNotVisible));
        }
        validate_no_confirming_lockup(false).unwrap();
        assert!(matches!(
            validate_no_confirming_lockup(true),
            Err(Error::LockupNotConfirmed)
        ));
        validate_lockup_still_confirmed(true).unwrap();
        assert!(matches!(
            validate_lockup_still_confirmed(false),
            Err(Error::LockupNotConfirmed)
        ));
        require_refund_keys_for_cooperative_claim(true, true).unwrap();
        require_refund_keys_for_cooperative_claim(false, false).unwrap();
        assert!(require_refund_keys_for_cooperative_claim(true, false).is_err());
    }

    #[test]
    fn restored_chain_swap_needs_a_side() {
        validate_restore_side_key(true, true, "claim").unwrap();
        validate_restore_side_key(false, false, "claim").unwrap();
        validate_restore_side_key(false, true, "claim").unwrap();
        assert!(validate_restore_side_key(true, false, "claim").is_err());
        validate_restore_has_side(true).unwrap();
        assert!(validate_restore_has_side(false).is_err());
        assert_eq!(require_chain_swap_side(Some(1), "claim").unwrap(), 1);
        assert_eq!(
            require_chain_swap_side(None::<u8>, "refund")
                .unwrap_err()
                .message(),
            "This restored chain swap has no refund side"
        );
    }

    #[test]
    fn lockup_has_to_be_lbtc_of_the_network() {
        validate_lbtc_asset(LiquidChain::Liquid.bitcoin(), LiquidChain::Liquid).unwrap();
        for asset in [
            LiquidChain::LiquidTestnet.bitcoin(),
            elements::AssetId::from_byte_array([0x11; 32]),
        ] {
            let err = validate_lbtc_asset(asset, LiquidChain::Liquid).unwrap_err();
            assert!(err.message().starts_with("Asset is not bitcoin"));
        }
    }

    #[test]
    fn lockup_has_to_pay_the_script_of_its_swap() {
        assert!(pays_script("a", "a"));
        assert!(!pays_script("a", "b"));
        validate_liquid_lockup_script("a", "a").unwrap();
        assert!(validate_liquid_lockup_script("a", "b").is_err());
        validate_lockup_belongs_to_swap("a", "a").unwrap();
        assert_eq!(
            validate_lockup_belongs_to_swap("a", "b")
                .unwrap_err()
                .message(),
            "Lockup does not belong to this swap"
        );
        validate_lockup_swap_id("a", "a").unwrap();
        assert!(validate_lockup_swap_id("a", "b").is_err());
        validate_restored_origin(true).unwrap();
        assert!(validate_restored_origin(false).is_err());
    }

    #[test]
    fn script_bindings_reject_a_mismatch() {
        let hash = |byte: u8| hash160::Hash::hash(&[byte; 32]);

        validate_timelock(200, 200).unwrap();
        assert!(validate_timelock(200, 201).is_err());
        assert!(validate_timelock(0, u64::from(u32::MAX) + 1).is_err());
        validate_hashlock(&hash(1), &hash(1)).unwrap();
        assert!(validate_hashlock(&hash(1), &hash(2)).is_err());
        validate_shared_hashlock(&hash(1), &hash(1)).unwrap();
        assert!(validate_shared_hashlock(&hash(1), &hash(2)).is_err());
        validate_lockup_address("bc1qaddr", "bc1qaddr").unwrap();
        assert!(validate_lockup_address("bc1qaddr", "bc1qother").is_err());
        assert_eq!(submarine_timeout_height(200).unwrap(), 200);
        assert!(submarine_timeout_height(u64::from(u32::MAX) + 1).is_err());
        validate_script_swap_type(SwapType::Chain, SwapType::Chain).unwrap();
        assert!(validate_script_swap_type(SwapType::Chain, SwapType::Submarine).is_err());
        validate_chain_script_sides(Some(Side::Lockup), Some(Side::Claim)).unwrap();
        assert!(validate_chain_script_sides(Some(Side::Claim), Some(Side::Lockup)).is_err());
        assert!(validate_chain_script_sides(None, Some(Side::Claim)).is_err());
    }

    #[test]
    fn signing_gates_reject_a_mismatch() {
        let preimage = Preimage::random();

        validate_preimage_hashlock(&preimage, &preimage.hash160, "missing").unwrap();
        let err = validate_preimage_hashlock(&Preimage::random(), &preimage.hash160, "missing")
            .unwrap_err();
        assert!(err.message().starts_with("Preimage hashlock mismatch"));
        let hash_only = Preimage::from_sha256_str(&preimage.sha256.to_string()).unwrap();
        let err = validate_preimage_hashlock(&hash_only, &preimage.hash160, "missing").unwrap_err();
        assert_eq!(err.message(), "missing");

        validate_requested_preimage(None, &preimage).unwrap();
        validate_requested_preimage(Some(preimage.sha256), &preimage).unwrap();
        assert!(validate_requested_preimage(Some(Preimage::random().sha256), &preimage).is_err());

        validate_swap_invoice(None, "lnbc1").unwrap();
        validate_swap_invoice(Some("lnbc1"), "lnbc1").unwrap();
        assert!(validate_swap_invoice(Some("lnbc1"), "lnbc2").is_err());

        validate_boltz_partial_signature_bitcoin(true).unwrap();
        assert!(matches!(
            validate_boltz_partial_signature_bitcoin(false),
            Err(Error::Protocol(_))
        ));
        validate_boltz_partial_signature_liquid(true).unwrap();
        assert!(matches!(
            validate_boltz_partial_signature_liquid(false),
            Err(Error::Taproot(_))
        ));
    }

    fn quote_fees(percentage: f64, server: u64) -> ChainFees {
        ChainFees {
            percentage,
            miner_fees: crate::swaps::boltz::ChainMinerFees {
                server,
                user: crate::swaps::boltz::PairMinerFees {
                    lockup: 0,
                    claim: 0,
                },
            },
        }
    }

    #[test]
    fn chain_quote_is_bound_to_the_locked_amount() {
        let fees = quote_fees(0.25, 178);
        let expected = fees.server_lock_amount(60_000).unwrap();
        assert_eq!(expected, 60_000 - 150 - 178);

        validate_chain_quote(expected, 60_000, &fees).unwrap();
        validate_chain_quote(expected - 1, 60_000, &fees).unwrap();
        validate_chain_quote(expected + 1_000, 60_000, &fees).unwrap();
        let error = validate_chain_quote(expected - 2, 60_000, &fees).unwrap_err();
        assert!(error
            .message()
            .starts_with("Quote is below the locked amount minus fees"));

        assert_eq!(
            validate_chain_quote(0, 60_000, &fees)
                .unwrap_err()
                .message(),
            "Quote is zero"
        );
        assert!(validate_chain_quote(0, 179, &quote_fees(0.0, 178)).is_err());
    }

    #[test]
    fn chain_quote_refuses_fee_arithmetic_out_of_range() {
        for (locked_sat, fees, message) in [
            (
                60_000,
                quote_fees(f64::NAN, 0),
                "Fee percentage out of range",
            ),
            (
                60_000,
                quote_fees(f64::INFINITY, 0),
                "Fee percentage out of range",
            ),
            (60_000, quote_fees(100.0, 0), "Fee percentage out of range"),
            (
                60_000,
                quote_fees(0.25, u64::MAX),
                "Server lock amount is out of range",
            ),
            (
                60_000,
                quote_fees(0.25, 60_001),
                "Server lock amount is out of range",
            ),
            (u64::MAX, quote_fees(0.25, 0), "Amount is out of range"),
        ] {
            let error = validate_chain_quote(u64::MAX, locked_sat, &fees).unwrap_err();
            assert!(error.message().starts_with(message), "{error:?}");
        }
    }

    #[test]
    fn allowed_fee_is_the_boltz_fee_plus_one_satoshi() {
        assert_eq!(allowed_fee(0.1, 100_000, 4_379).unwrap(), 100 + 4_379 + 1);
        assert_eq!(allowed_fee(0.45, 2_000, 0).unwrap(), 10 + 1);
        assert_eq!(allowed_fee(-0.5, 100_000, 300).unwrap(), -500 + 300 + 1);
        for percentage in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, f64::MAX, 100.0] {
            assert!(allowed_fee(percentage, 100_000, 0).is_err());
        }
    }

    #[test]
    fn fee_bounds_are_exact_and_checked() {
        assert_eq!(percentage_fee(0.5, 100_000).unwrap(), 500);
        assert_eq!(percentage_fee(0.5, 100_001).unwrap(), 501);
        assert_eq!(percentage_fee(-0.5, 100_000).unwrap(), -500);
        assert_eq!(allowed_fee(0.5, 100_000, 300).unwrap(), 801);
        assert_eq!(amount_plus_fee(100_000, 800).unwrap(), 100_800);
        assert_eq!(amount_minus_fee(100_000, 800).unwrap(), 99_200);
        assert_eq!(amount_minus_fee(100_000, -200).unwrap(), 100_200);
        assert!(amount_plus_fee(u64::MAX, 1).is_err());
        assert!(amount_minus_fee(0, 1).is_err());
        assert!(check_limits_within(100, 10, 9).is_err());
        assert!(check_limits_within(100, 10, 101).is_err());
        check_limits_within(100, 10, 10).unwrap();
        check_limits_within(100, 10, 100).unwrap();
    }

    #[test]
    fn invoice_expiry_holds_for_bolt11_and_bolt12() {
        use crate::swaps::bitcoin::tests::TestInvoice;
        use crate::util::bolt12::tests::{invoice_for, new_keys, offer_of};

        let created_at = Duration::from_secs(unix_time().as_secs());
        let expiry = Duration::from_secs(7_200);
        let preimage = Preimage::random();
        let bolt11 = TestInvoice {
            created_at,
            expiry,
            ..TestInvoice::of(&preimage)
        }
        .signed();
        let keys = new_keys();
        let offer = offer_of(&keys, Network::Regtest);
        let bolt12 = invoice_for(
            &offer,
            &keys,
            Network::Regtest,
            1_000_000,
            preimage.sha256.to_byte_array(),
            created_at,
        );

        for invoice in [&bolt11, &bolt12] {
            validate_invoice_expiry(invoice, created_at).unwrap();
            validate_invoice_expiry(invoice, created_at + expiry).unwrap();
            assert_eq!(
                validate_invoice_expiry(invoice, created_at + expiry + Duration::from_secs(1))
                    .unwrap_err()
                    .message(),
                "Invoice is expired"
            );
        }

        let regtest = Chain::Bitcoin(BitcoinChain::BitcoinRegtest);
        let mainnet = Chain::Bitcoin(BitcoinChain::Bitcoin);
        for invoice in [&bolt11, &bolt12] {
            validate_submarine_request(invoice, regtest, created_at).unwrap();
            assert!(validate_submarine_request(invoice, mainnet, created_at)
                .unwrap_err()
                .message()
                .starts_with("Invoice is not for the network of the swap"));
            assert_eq!(
                validate_submarine_request(invoice, regtest, created_at + 2 * expiry)
                    .unwrap_err()
                    .message(),
                "Invoice is expired"
            );
        }
    }
}
