use bitcoin::Amount;

use crate::error::Error;
use crate::network::Chain;

/// Transaction sizes in virtual bytes for different swap operations
#[derive(Debug, Clone, Copy)]
pub struct TxSizes {
    /// Size of a normal (submarine) swap claim transaction
    pub normal_claim: u64,
    /// Size of a reverse swap lockup transaction
    pub reverse_lockup: u64,
    /// Size of a reverse swap claim transaction
    pub reverse_claim: u64,
}

/// Transaction sizes for Bitcoin
pub const BTC_TX_SIZES: TxSizes = TxSizes {
    normal_claim: 151,
    reverse_lockup: 154,
    reverse_claim: 111,
};

/// Transaction sizes for Liquid
pub const LIQUID_TX_SIZES: TxSizes = TxSizes {
    normal_claim: 181,
    reverse_lockup: 269,
    reverse_claim: 193,
};

/// Get transaction sizes for a given chain
fn get_tx_sizes(chain: Chain) -> TxSizes {
    match chain {
        Chain::Bitcoin(_) => BTC_TX_SIZES,
        Chain::Liquid(_) => LIQUID_TX_SIZES,
    }
}

pub fn estimate_claim_fee(chain: Chain, fee_rate: f64) -> Amount {
    let sizes = get_tx_sizes(chain);
    Amount::from_sat((sizes.reverse_claim as f64 * fee_rate).ceil() as u64)
}

/// Largest amount the amount arithmetic accepts: every integer up to here is
/// exact in the floating point Boltz calculates with.
const MAX_AMOUNT_SAT: u64 = 1 << 53;

fn amount_out_of_range(what: &str) -> Error {
    Error::Protocol(format!("{what} is out of range"))
}

fn fee_rate(percentage: f64) -> Result<f64, Error> {
    let rate = percentage / 100.0;
    if !rate.is_finite() || rate.abs() >= 1.0 {
        return Err(Error::Protocol(format!(
            "Fee percentage out of range: {percentage}"
        )));
    }
    Ok(rate)
}

fn checked_sat(amount: f64, what: &str) -> Result<u64, Error> {
    if !amount.is_finite() || amount < 0.0 || amount > MAX_AMOUNT_SAT as f64 {
        return Err(amount_out_of_range(what));
    }
    Ok(amount as u64)
}

fn apply_fee(amount_sat: u64, fee_sat: i128, what: &str) -> Result<u64, Error> {
    i128::from(amount_sat)
        .checked_add(fee_sat)
        .and_then(|amount| u64::try_from(amount).ok())
        .filter(|amount| *amount <= MAX_AMOUNT_SAT)
        .ok_or_else(|| amount_out_of_range(what))
}

/// The percentage fee Boltz charges on `amount_sat`, to the satoshi.
///
/// This is the calculation of the Boltz backend, operation for operation:
/// `ceil((percentage / 100) * amount)` in IEEE 754 double precision, which
/// Rust's `f64` and the backend's numbers share. It is not the mathematically
/// exact fee: on some round amounts the product lands just above a whole
/// number and rounds up to the next satoshi (0.45% of 2,000 is 10, not 9),
/// and Boltz charges that. A negative percentage gives a negative fee.
pub fn percentage_fee(percentage: f64, amount_sat: u64) -> Result<i128, Error> {
    if amount_sat > MAX_AMOUNT_SAT {
        return Err(amount_out_of_range("Amount"));
    }
    let fee = (fee_rate(percentage)? * amount_sat as f64).ceil();
    if !fee.is_finite() || fee.abs() > MAX_AMOUNT_SAT as f64 {
        return Err(amount_out_of_range("Percentage fee"));
    }
    Ok(fee as i128)
}

/// What a submarine swap asks the user to lock for an invoice of
/// `invoice_sat`: the invoice amount plus the percentage fee on it plus
/// Boltz's miner fee.
///
/// Boltz's own figure can differ from this by a satoshi if its rounding
/// changes; the amount to act on is the one in the validated response.
pub fn submarine_expected_amount(
    percentage: f64,
    miner_fee_sat: u64,
    invoice_sat: u64,
) -> Result<u64, Error> {
    let fee = percentage_fee(percentage, invoice_sat)?
        .checked_add(i128::from(miner_fee_sat))
        .ok_or_else(|| amount_out_of_range("Fee"))?;
    apply_fee(invoice_sat, fee, "Expected amount")
}

/// What Boltz locks on chain for a reverse swap with an invoice of
/// `invoice_sat`: the invoice amount less the percentage fee on it and
/// Boltz's lockup miner fee.
///
/// Boltz's own figure can differ from this by a satoshi if its rounding
/// changes; the amount to act on is the one in the validated response.
pub fn reverse_onchain_amount(
    percentage: f64,
    lockup_fee_sat: u64,
    invoice_sat: u64,
) -> Result<u64, Error> {
    let fee = percentage_fee(percentage, invoice_sat)?
        .checked_add(i128::from(lockup_fee_sat))
        .ok_or_else(|| amount_out_of_range("Fee"))?;
    apply_fee(invoice_sat, -fee, "Onchain amount")
}

/// The invoice amount of a reverse swap that makes Boltz lock `onchain_sat`.
///
/// Boltz's own figure can differ from this by a satoshi if its rounding
/// changes; the amount to act on is the one in the validated response.
pub fn reverse_invoice_amount(
    percentage: f64,
    lockup_fee_sat: u64,
    onchain_sat: u64,
) -> Result<u64, Error> {
    amount_before_fees(percentage, lockup_fee_sat, onchain_sat, "Invoice amount")
}

/// What Boltz locks for a chain swap in which the user locks
/// `user_lock_sat`: that amount less the percentage fee on it and Boltz's
/// miner fee.
///
/// Boltz's own figure can differ from this by a satoshi if its rounding
/// changes; the amount to act on is the one in the validated response.
pub fn chain_server_lock_amount(
    percentage: f64,
    server_fee_sat: u64,
    user_lock_sat: u64,
) -> Result<u64, Error> {
    let fee = percentage_fee(percentage, user_lock_sat)?
        .checked_add(i128::from(server_fee_sat))
        .ok_or_else(|| amount_out_of_range("Fee"))?;
    apply_fee(user_lock_sat, -fee, "Server lock amount")
}

/// What the user locks in a chain swap for Boltz to lock `server_lock_sat`.
///
/// Boltz's own figure can differ from this by a satoshi if its rounding
/// changes; the amount to act on is the one in the validated response.
pub fn chain_user_lock_amount(
    percentage: f64,
    server_fee_sat: u64,
    server_lock_sat: u64,
) -> Result<u64, Error> {
    amount_before_fees(
        percentage,
        server_fee_sat,
        server_lock_sat,
        "User lock amount",
    )
}

fn amount_before_fees(
    percentage: f64,
    miner_fee_sat: u64,
    amount_after_sat: u64,
    what: &str,
) -> Result<u64, Error> {
    let with_miner_fee = amount_after_sat
        .checked_add(miner_fee_sat)
        .filter(|amount| *amount <= MAX_AMOUNT_SAT)
        .ok_or_else(|| amount_out_of_range(what))?;
    checked_sat(
        (with_miner_fee as f64 / (1.0 - fee_rate(percentage)?)).ceil(),
        what,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{BitcoinChain, LiquidChain};

    fn exact_fee(hundredths_of_a_percent: u64, amount_sat: u64) -> i128 {
        i128::from((hundredths_of_a_percent * amount_sat).div_ceil(10_000))
    }

    #[test]
    fn percentage_fee_is_the_one_boltz_charges() {
        assert_eq!(percentage_fee(0.1, 100_000).unwrap(), 100);
        assert_eq!(percentage_fee(0.5, 100_000).unwrap(), 500);
        assert_eq!(percentage_fee(0.5, 100_001).unwrap(), 501);
        assert_eq!(percentage_fee(0.25, 1).unwrap(), 1);
        assert_eq!(percentage_fee(0.0, 100_000).unwrap(), 0);
        assert_eq!(percentage_fee(-0.5, 100_000).unwrap(), -500);
        assert_eq!(percentage_fee(-0.5, 100_001).unwrap(), -500);
        assert_eq!(percentage_fee(0.45, 2_000).unwrap(), 10);
        assert_eq!(exact_fee(45, 2_000), 9);
    }

    #[test]
    fn percentage_fee_is_the_exact_fee_or_one_satoshi_more() {
        for hundredths in [1, 5, 7, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55, 60, 75, 100] {
            let percentage = hundredths as f64 / 100.0;
            for amount in (1_000..=25_000_000u64).step_by(1_000) {
                let fee = percentage_fee(percentage, amount).unwrap();
                let exact = exact_fee(hundredths, amount);
                assert!(
                    fee == exact || fee == exact + 1,
                    "{percentage}% of {amount}: {fee} vs {exact}"
                );
            }
        }
    }

    #[test]
    fn percentage_fee_refuses_what_it_cannot_calculate() {
        for percentage in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            f64::MAX,
            100.0,
            -100.0,
        ] {
            assert!(percentage_fee(percentage, 100_000).is_err(), "{percentage}");
        }
        assert!(percentage_fee(0.5, u64::MAX).is_err());
        assert!(percentage_fee(0.5, MAX_AMOUNT_SAT + 1).is_err());
        percentage_fee(0.5, MAX_AMOUNT_SAT).unwrap();
    }

    #[test]
    fn amounts_are_the_documented_examples() {
        assert_eq!(
            submarine_expected_amount(0.1, 4_379, 100_000).unwrap(),
            104_479
        );

        assert_eq!(reverse_onchain_amount(0.5, 2_772, 100_000).unwrap(), 96_728);
        assert_eq!(reverse_invoice_amount(0.5, 2_772, 96_728).unwrap(), 100_000);

        assert_eq!(
            chain_server_lock_amount(0.5, 7_035, 100_000).unwrap(),
            92_465
        );
        assert_eq!(chain_user_lock_amount(0.5, 7_035, 92_465).unwrap(), 100_000);
    }

    #[test]
    fn amount_before_fees_is_enough_for_the_amount_after() {
        for percentage in [0.07, 0.1, 0.25, 0.45, 0.5, 0.55, 1.0] {
            for after in (50_000..=50_300u64).chain((3_000_000..=3_000_300).step_by(11)) {
                let invoice = reverse_invoice_amount(percentage, 2_772, after).unwrap();
                assert!(reverse_onchain_amount(percentage, 2_772, invoice).unwrap() >= after);

                let user_lock = chain_user_lock_amount(percentage, 7_035, after).unwrap();
                assert!(chain_server_lock_amount(percentage, 7_035, user_lock).unwrap() >= after);
            }
        }
    }

    #[test]
    fn amounts_below_the_fees_are_refused() {
        assert!(reverse_onchain_amount(0.5, 2_772, 2_000).is_err());
        assert!(chain_server_lock_amount(0.5, 7_035, 7_000).is_err());
        assert!(submarine_expected_amount(0.5, u64::MAX, 1).is_err());
        assert!(reverse_invoice_amount(0.5, u64::MAX, 1).is_err());
    }

    #[test]
    fn test_estimate_claim_fee() {
        let fee = estimate_claim_fee(Chain::Bitcoin(BitcoinChain::Bitcoin), 1.0);
        assert_eq!(fee, Amount::from_sat(111));

        let fee = estimate_claim_fee(Chain::Liquid(LiquidChain::Liquid), 0.1);
        assert_eq!(fee, Amount::from_sat(20));
    }
}
