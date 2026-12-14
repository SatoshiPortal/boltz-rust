//! Bounds on the HTLC timeouts Boltz chooses, checked against the current
//! tip of the chain the HTLC lives on.
//!
//! Boltz's own timeouts are one day for a lockup it funds (reverse swaps and
//! the server side of chain swaps) and up to seven days for a lockup the user
//! funds (Taproot submarine swaps). A lockup Boltz funds must leave the user
//! time to claim before Boltz can refund it; a lockup the user funds must not
//! keep the user's coins from a refund for longer than Boltz ever needs.

use std::num::NonZeroU8;

use crate::error::Error;
use crate::network::Chain;

/// Default timeout margin of a [`TimeoutGuard`], in blocks.
pub const DEFAULT_TIMEOUT_MARGIN: u8 = 3;

const DEFAULT_MARGIN: NonZeroU8 = match NonZeroU8::new(DEFAULT_TIMEOUT_MARGIN) {
    Some(margin) => margin,
    None => panic!("default timeout margin is zero"),
};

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

/// Checks the timeout of a lockup Boltz funds and the user claims.
pub fn validate_claim_timeout(chain: Chain, timeout: u32, tip: u32) -> Result<(), Error> {
    let min_blocks = MIN_CLAIM_WINDOW_MINUTES / block_minutes(chain);
    if timeout < tip.saturating_add(min_blocks) {
        return Err(Error::Protocol(format!(
            "Timeout too close: {timeout} at tip {tip} leaves less than {min_blocks} blocks to claim"
        )));
    }
    Ok(())
}

/// Checks the timeout of a lockup the user funds and refunds after it.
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

    /// Allow a claim at or after the timeout. Only for when the preimage is
    /// already public: Boltz's refund is valid by then, so the claim races it.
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

    /// Whether a claim of a lockup timing out at height `timeout` may be
    /// signed together with Boltz; `false` means the script path.
    pub(crate) fn claim_cooperative(
        &self,
        timeout: Option<u32>,
        cooperative: bool,
    ) -> Result<bool, Error> {
        if let (Some(tip), Some(timeout)) = (self.tip_height, timeout) {
            if tip >= timeout && !self.claim_after_timeout {
                return Err(Error::LockupTimeoutReached);
            }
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
    use crate::network::{BitcoinChain, LiquidChain};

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
}
