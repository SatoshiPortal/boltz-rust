//! A boltz client for submarine, reverse and chain swaps between Bitcoin, Lightning & Liquid
//!
//! [`SubmarineSwap`], [`ReverseSwap`] and [`ChainSwap`] are the supported
//! interface. Each validates what Boltz returns, verifies Boltz's lockup
//! through the caller's own chain client, and builds claims and refunds.
//! Start with the worked examples in [`swaps::swap`]: setup, a chain swap, a
//! reverse swap, a submarine swap, and restoring swaps from the seed.
//!
//! | Swap | The user | Handle |
//! |---|---|---|
//! | Submarine | locks on chain, Boltz pays a Lightning invoice | [`SubmarineSwap`] |
//! | Reverse | pays a Lightning invoice, claims on chain | [`ReverseSwap`] |
//! | Chain | locks on one chain, claims on the other | [`ChainSwap`] |
//!
//! Feature flags: `esplora` (default) and `electrum` provide the chain
//! clients, `ws` the status websocket, `lnurl` LNURL resolution.
//!
//! `BtcSwapTx`, `LBtcSwapTx` and `SwapScript::construct_claim` /
//! `construct_refund` are low-level entry points kept for existing callers.
//! They are deprecated and will become private; each deprecation warning
//! names the handle method to use instead.

/// Error Module
pub mod error;
/// Blockchain Network module. Currently only contains electrum interface.
pub mod network;
/// core swap logic
pub mod swaps;
/// utilities (key, preimage, error)
pub mod util;

// Re-export common libs, so callers can make use of them and avoid version conflicts
pub use bitcoin;
pub use elements;
pub use lightning;
pub use lightning_invoice;
#[cfg(feature = "lnurl")]
pub use lnurl;
pub use reqwest;

// Re-export relevant structs under boltz_client::StructName for simplicity
pub use bitcoin::{
    blockdata::locktime::absolute::LockTime,
    hashes::hash160::Hash,
    secp256k1::{Keypair, Secp256k1},
    Address, Amount, PublicKey,
};
pub use elements::{
    address::Address as ElementsAddress,
    hex::DisplayHex,
    locktime::LockTime as ElementsLockTime,
    pset::serialize::Serialize,
    secp256k1_zkp::{Keypair as ZKKeyPair, Secp256k1 as ZKSecp256k1},
};
pub use lightning_invoice::Bolt11Invoice;

pub use swaps::{
    bitcoin::BtcSwapScript,
    boltz,
    liquid::LBtcSwapScript,
    swap::{
        ChainClaimParams, ChainSwap, ClaimParams, DirectPayment, RefundParams, ReverseSwap,
        SpentOutput, SubmarineSwap, UnspentOutput, VerifiedLockup,
    },
    TimeoutGuard, ZeroConfGuard,
};
#[doc(hidden)]
pub use swaps::{bitcoin::BtcSwapTx, liquid::LBtcSwapTx};
pub use util::fees;
