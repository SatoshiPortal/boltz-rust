//! The local Core Lightning node, reached by running `lightning-cli`.
//!
//! Its answers carry preimages and payment secrets. Only the fields named
//! here are read; nothing else is kept, printed or put into an error.

use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use tokio::process::Command;
use tokio::task::JoinHandle;

pub const CLI_ENV: &str = "BOLTZ_MAINNET_LIGHTNING_CLI";

const CALL_TIMEOUT: Duration = Duration::from_secs(60);
const USABLE: &str = "CHANNELD_NORMAL";

#[derive(Clone)]
pub struct Node {
    cli: String,
}

#[derive(Deserialize, Debug)]
struct Channels {
    channels: Vec<Channel>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Channel {
    pub state: String,
    #[serde(default)]
    pub peer_connected: bool,
    #[serde(default)]
    pub spendable_msat: u64,
    #[serde(default)]
    pub receivable_msat: u64,
}

impl Channel {
    pub fn usable(&self) -> bool {
        self.state == USABLE && self.peer_connected
    }
}

#[derive(Deserialize, Debug)]
struct Payments {
    pays: Vec<Payment>,
}

#[derive(Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum PaymentStatus {
    Failed,
    Pending,
    Complete,
}

#[derive(Deserialize, Debug, Clone)]
pub struct Payment {
    pub status: PaymentStatus,
    pub amount_msat: Option<u64>,
    pub amount_sent_msat: Option<u64>,
    pub completed_at: Option<u64>,
}

#[derive(Deserialize, Debug)]
struct Invoices {
    invoices: Vec<InvoiceState>,
}

#[derive(Deserialize, Debug, Clone)]
pub struct InvoiceState {
    pub status: String,
    pub amount_received_msat: Option<u64>,
    pub paid_at: Option<u64>,
}

#[derive(Deserialize, Debug)]
pub struct NewInvoice {
    pub bolt11: String,
    pub payment_hash: String,
    warning_capacity: Option<String>,
    warning_offline: Option<String>,
    warning_deadends: Option<String>,
}

impl NewInvoice {
    /// Why nobody could pay this invoice at the moment.
    pub fn unpayable(&self) -> Option<&str> {
        self.warning_capacity
            .as_deref()
            .or(self.warning_offline.as_deref())
            .or(self.warning_deadends.as_deref())
    }
}

#[derive(Deserialize, Debug)]
pub struct NewOffer {
    pub bolt12: String,
    created: bool,
}

#[derive(Deserialize)]
struct Failure {
    code: i64,
    message: String,
}

impl Node {
    pub fn from_env() -> Self {
        Self::at(std::env::var(CLI_ENV).unwrap_or_else(|_| "lightning-cli".to_string()))
    }

    pub(crate) fn at(cli: String) -> Self {
        Self { cli }
    }

    async fn output(&self, args: &[String]) -> Result<Vec<u8>> {
        let command = args.first().map_or("", String::as_str).to_string();
        let output = Command::new(&self.cli)
            .args(["-N", "none"])
            .args(args)
            .output()
            .await
            .with_context(|| format!("Could not run {}", self.cli))?;
        if output.status.success() {
            return Ok(output.stdout);
        }
        match serde_json::from_slice::<Failure>(&output.stdout) {
            Ok(failure) => bail!("{command}: {} (code {})", failure.message, failure.code),
            Err(_) => bail!(
                "{command}: {} {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        }
    }

    async fn call<T: DeserializeOwned>(&self, args: &[String]) -> Result<T> {
        let stdout = tokio::time::timeout(CALL_TIMEOUT, self.output(args))
            .await
            .context("lightning-cli did not answer in time")??;
        serde_json::from_slice(&stdout).context("Unexpected answer of lightning-cli")
    }

    pub async fn channels(&self) -> Result<Vec<Channel>> {
        Ok(self
            .call::<Channels>(&["listpeerchannels".to_string()])
            .await?
            .channels)
    }

    /// Starts paying `invoice` and returns at once. The task ends when the
    /// payment does, which for a hold invoice is after the claim. The node
    /// goes on with the payment whatever happens to the task or to this
    /// process.
    ///
    /// `retry_for` bounds how long the node makes new attempts; an attempt
    /// the receiver holds is not cut off by it.
    pub fn start_payment(
        &self,
        invoice: &str,
        max_fee_msat: u64,
        retry_for: Duration,
    ) -> JoinHandle<Result<()>> {
        let node = self.clone();
        let args = payment_args(invoice, max_fee_msat, retry_for);
        tokio::spawn(async move { node.output(&args).await.map(|_| ()) })
    }

    /// What the node knows about the payment of `payment_hash`.
    pub async fn payment(&self, payment_hash: &str) -> Result<Option<Payment>> {
        let found: Payments = self
            .call(&[
                "listpays".to_string(),
                "-k".to_string(),
                format!("payment_hash={payment_hash}"),
            ])
            .await?;
        Ok(found.pays.into_iter().max_by_key(|payment| payment.status))
    }

    pub async fn new_invoice(
        &self,
        amount_sat: u64,
        label: &str,
        expiry: Duration,
    ) -> Result<NewInvoice> {
        self.call(&[
            "invoice".to_string(),
            "-k".to_string(),
            format!("amount_msat={}msat", amount_sat * 1_000),
            format!("label={label}"),
            "description=swap test".to_string(),
            format!("expiry={}", expiry.as_secs()),
        ])
        .await
    }

    /// A BOLT12 offer for exactly `amount_sat` that can be paid once and
    /// expires at `expires_at`. Offers with the same terms are one offer to
    /// the node, so `description` has to be unique.
    pub async fn new_offer(
        &self,
        amount_sat: u64,
        description: &str,
        expires_at: u64,
    ) -> Result<String> {
        let offer: NewOffer = self
            .call(&offer_args(amount_sat, description, expires_at))
            .await?;
        ensure!(offer.created, "The node has this offer already");
        Ok(offer.bolt12)
    }

    pub async fn invoice(&self, payment_hash: &str) -> Result<Option<InvoiceState>> {
        let found: Invoices = self
            .call(&[
                "listinvoices".to_string(),
                "-k".to_string(),
                format!("payment_hash={payment_hash}"),
            ])
            .await?;
        Ok(found.invoices.into_iter().next())
    }
}

fn payment_args(invoice: &str, max_fee_msat: u64, retry_for: Duration) -> Vec<String> {
    vec![
        "xpay".to_string(),
        "-k".to_string(),
        format!("invstring={invoice}"),
        format!("maxfee={max_fee_msat}msat"),
        format!("retry_for={}", retry_for.as_secs()),
    ]
}

fn offer_args(amount_sat: u64, description: &str, expires_at: u64) -> Vec<String> {
    vec![
        "offer".to_string(),
        "-k".to_string(),
        format!("amount={}msat", amount_sat * 1_000),
        format!("description={description}"),
        format!("absolute_expiry={expires_at}"),
        "single_use=true".to_string(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_offer_is_for_one_payment_of_one_amount() {
        assert_eq!(
            offer_args(500, "swap test 7", 90),
            [
                "offer",
                "-k",
                "amount=500000msat",
                "description=swap test 7",
                "absolute_expiry=90",
                "single_use=true"
            ]
        );
    }

    #[test]
    fn payment_names_its_fee_limit_and_retry_time() {
        assert_eq!(
            payment_args("lnbc1", 50_000, Duration::from_secs(90)),
            [
                "xpay",
                "-k",
                "invstring=lnbc1",
                "maxfee=50000msat",
                "retry_for=90"
            ]
        );
    }

    #[test]
    fn only_a_connected_normal_channel_is_usable() {
        let channel = |state: &str, peer_connected| Channel {
            state: state.to_string(),
            peer_connected,
            spendable_msat: 1,
            receivable_msat: 1,
        };
        assert!(channel("CHANNELD_NORMAL", true).usable());
        assert!(!channel("CHANNELD_NORMAL", false).usable());
        assert!(!channel("CHANNELD_AWAITING_LOCKIN", true).usable());
    }

    #[test]
    fn secrets_of_the_node_are_not_kept() {
        let payment: Payment = serde_json::from_str(
            r#"{"status":"complete","preimage":"feed","amount_msat":5,"amount_sent_msat":6}"#,
        )
        .unwrap();
        assert!(!format!("{payment:?}").contains("feed"));
        assert!(PaymentStatus::Complete > PaymentStatus::Pending);
        assert!(PaymentStatus::Pending > PaymentStatus::Failed);
    }

    #[test]
    fn an_invoice_without_inbound_is_unpayable() {
        let invoice: NewInvoice = serde_json::from_str(
            r#"{"bolt11":"lnbc1","payment_hash":"00","warning_capacity":"no inbound"}"#,
        )
        .unwrap();
        assert_eq!(invoice.unpayable(), Some("no inbound"));
    }
}
