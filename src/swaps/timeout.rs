//! Bounds on the HTLC timeouts Boltz chooses, and the guard that keeps claim
//! and refund signing away from a lockup's timeout.
//!
//! The rules live in the crate-private `validations` module; this module
//! keeps their public paths.

pub use super::validations::{
    validate_claim_timeout, validate_refund_timeout, TimeoutGuard, DEFAULT_TIMEOUT_MARGIN,
};
