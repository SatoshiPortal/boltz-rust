use crate::error::Error;
use crate::util::bolt12::{parse_bolt12_invoice, BECH32_BOLT12_INVOICE_HRP};
use bitcoin::constants::ChainHash;
use lightning::offers::invoice::Bolt12Invoice;
use lightning_invoice::Bolt11Invoice;
use std::str::FromStr;
use std::time::Duration;

#[derive(Clone, Debug)]
pub enum LightningInvoice {
    Bolt11(Box<Bolt11Invoice>),
    Bolt12(Box<Bolt12Invoice>),
}

impl LightningInvoice {
    pub fn payment_hash(&self) -> String {
        match self {
            LightningInvoice::Bolt11(i) => i.payment_hash().to_string(),
            LightningInvoice::Bolt12(i) => i.payment_hash().to_string(),
        }
    }
}

impl LightningInvoice {
    /// Whether the invoice is for `network`.
    pub(crate) fn is_for(&self, network: bitcoin::Network) -> bool {
        match self {
            LightningInvoice::Bolt11(invoice) => invoice.network() == network,
            LightningInvoice::Bolt12(invoice) => {
                invoice.chain() == ChainHash::using_genesis_block(network)
            }
        }
    }
}

/// Time since the Unix epoch. `SystemTime::now` panics in a browser.
pub(crate) fn unix_time() -> Duration {
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        Duration::from_millis(js_sys::Date::now() as u64)
    }
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
    }
}

impl FromStr for LightningInvoice {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.to_lowercase().starts_with(BECH32_BOLT12_INVOICE_HRP) {
            Ok(LightningInvoice::Bolt12(Box::new(parse_bolt12_invoice(s)?)))
        } else {
            Ok(LightningInvoice::Bolt11(Box::new(
                Bolt11Invoice::from_str(s).map_err(Error::Bolt11)?,
            )))
        }
    }
}
