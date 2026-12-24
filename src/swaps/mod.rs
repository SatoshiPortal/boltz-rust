//! Swap logic.
//!
//! [`SubmarineSwap`], [`ReverseSwap`] and [`ChainSwap`] are the supported
//! interface: they validate what Boltz returns, verify Boltz's lockup through
//! the caller's chain client and build claims and refunds. See
//! [`swap`](crate::swaps::swap).
//!
//! [`SwapScript::construct_claim`](crate::swaps::SwapScript::construct_claim),
//! [`SwapScript::construct_refund`](crate::swaps::SwapScript::construct_refund)
//! and the `BtcSwapTx` / `LBtcSwapTx` builders underneath are low-level entry
//! points kept for existing callers. They leave it to the caller to run each
//! check in the right order, and are going to become private.

pub mod bitcoin;
pub mod boltz;
pub mod fees;
pub mod liquid;
pub mod magic_routing;
#[cfg(feature = "ws")]
mod status_stream;
pub mod swap;
pub mod timeout;
pub(crate) mod validations;
mod wrappers;

pub use swap::{
    ChainClaimParams, ChainSwap, ClaimParams, DirectPayment, RefundParams, ReverseSwap,
    SpentOutput, SubmarineSwap, UnspentOutput, VerifiedLockup,
};
pub use validations::{validate_bolt12_invoice, TimeoutGuard, ZeroConfGuard};
pub use wrappers::*;
