//! Lightning addresses and LNURL-pay codes of real services, run through the
//! LUD-06 checks of `fetch_invoice_for_network`. Invoices are requested and
//! never paid; nothing of the wallet is used.

use std::str::FromStr;
use std::time::Duration;

use anyhow::{bail, ensure, Result};
use boltz_client::bitcoin::hashes::{sha256, Hash};
use boltz_client::error::{Error, LnurlError};
use boltz_client::lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use boltz_client::lnurl::lightning_address::LightningAddress;
use boltz_client::lnurl::lnurl::LnUrl;
use boltz_client::lnurl::pay::PayResponse;
use boltz_client::lnurl::{AsyncClient, LnUrlResponse};
use boltz_client::network::Network;
use boltz_client::util::lnurl::fetch_invoice_for_network;
use boltz_client::{bitcoin, reqwest};

use crate::shared::{decode_bolt11, now};

/// What is asked of each service when its limits allow it.
const AMOUNT_MSAT: u64 = 1_000_000;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Checks every service in `addresses` and fails when one does not pass.
pub async fn check(addresses: &[&str]) -> Result<()> {
    println!("Each service is asked for invoices, which are never paid.");
    let mut failed = 0;
    for address in addresses {
        match check_one(address).await {
            Ok(lines) => {
                println!("PASS {address}");
                for line in lines {
                    println!("  {line}");
                }
            }
            Err(error) => {
                failed += 1;
                println!("FAIL {address}: {error:#}");
            }
        }
    }
    ensure!(
        failed == 0,
        "{failed} of {} service(s) failed",
        addresses.len()
    );
    Ok(())
}

async fn check_one(address: &str) -> Result<Vec<String>> {
    let client = own_client()?;
    let pay = pay_request(&client, address).await?;
    let amount_msat = amount_within(pay.min_sendable, pay.max_sendable)?;
    let metadata_hash = sha256::Hash::hash(pay.metadata.as_bytes()).to_byte_array();
    let invoice = match fetch_invoice_for_network(address, amount_msat, Network::Mainnet).await {
        Ok(invoice) => invoice,
        Err(error) => {
            let own = own_invoice(&client, &pay, amount_msat, metadata_hash).await;
            bail!(
                "the library refused it for mainnet: {} ({error:?}). The service's own invoice: {own}",
                error.message()
            );
        }
    };
    let decoded = decode_bolt11(&invoice)?;
    let problems = invoice_problems(&decoded, amount_msat, metadata_hash, now());
    ensure!(
        problems.is_empty(),
        "the library passed an invoice that {}",
        problems.join(", ")
    );
    let testnet = fetch_invoice_for_network(address, amount_msat, Network::Testnet).await;
    if let Some(problem) = testnet_problem(&testnet) {
        bail!("asked for testnet, {problem}");
    }
    Ok(vec![
        format!(
            "mainnet: {} msat, description hash = sha256 of the metadata served, mainnet, expires in {}s",
            amount_msat,
            expires_at(&decoded).saturating_sub(now())
        ),
        "testnet: refused with WrongNetwork { expected: testnet, invoice: mainnet }".to_string(),
    ])
}

/// A client of our own, so the metadata is not taken from the library.
fn own_client() -> Result<AsyncClient> {
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .timeout(TIMEOUT)
        .build()?;
    Ok(AsyncClient::from_client(client))
}

async fn pay_request(client: &AsyncClient, address: &str) -> Result<PayResponse> {
    let address = address.to_lowercase();
    let lnurl = match LnUrl::from_str(&address) {
        Ok(lnurl) => lnurl,
        Err(_) => LightningAddress::from_str(&address)
            .map_err(|_| anyhow::anyhow!("Neither an LNURL nor a Lightning address"))?
            .lnurl(),
    };
    ensure!(
        lnurl.url.starts_with("https://"),
        "The service is not reached over https"
    );
    match client.make_request(&lnurl.url).await {
        Ok(LnUrlResponse::LnUrlPayResponse(pay)) => Ok(pay),
        Ok(_) => bail!("The service does not answer with a pay request"),
        Err(error) => bail!("The pay request failed: {error}"),
    }
}

/// [`AMOUNT_MSAT`], or the least the service takes in whole satoshis when that
/// is more.
fn amount_within(min_msat: u64, max_msat: u64) -> Result<u64> {
    let amount_msat = AMOUNT_MSAT.max(min_msat.div_ceil(1_000) * 1_000);
    ensure!(
        amount_msat <= max_msat,
        "The service takes {min_msat} to {max_msat} msat"
    );
    Ok(amount_msat)
}

fn expires_at(invoice: &Bolt11Invoice) -> u64 {
    (invoice.duration_since_epoch() + invoice.expiry_time()).as_secs()
}

/// What is wrong with `invoice` for a payment of `amount_msat` on mainnet, to
/// a service whose metadata hashes to `metadata_hash`, at `at`.
fn invoice_problems(
    invoice: &Bolt11Invoice,
    amount_msat: u64,
    metadata_hash: [u8; 32],
    at: u64,
) -> Vec<String> {
    let mut problems = Vec::new();
    if invoice.amount_milli_satoshis() != Some(amount_msat) {
        problems.push(format!(
            "is for {:?} msat, not {amount_msat}",
            invoice.amount_milli_satoshis()
        ));
    }
    match invoice.description() {
        Bolt11InvoiceDescriptionRef::Hash(hash) if hash.0.to_byte_array() == metadata_hash => {}
        Bolt11InvoiceDescriptionRef::Hash(_) => {
            problems.push("has a description hash that is not the metadata's".to_string())
        }
        Bolt11InvoiceDescriptionRef::Direct(_) => {
            problems.push("has a plain description, not the metadata's hash".to_string())
        }
    }
    if invoice.network() != bitcoin::Network::Bitcoin {
        problems.push(format!("is for {}", invoice.network()));
    }
    if invoice.would_expire(Duration::from_secs(at)) {
        problems.push("is expired".to_string());
    }
    problems
}

/// What is wrong with the answer for a testnet payment to a mainnet service.
fn testnet_problem(result: &Result<String, Error>) -> Option<String> {
    match result {
        Err(Error::Lnurl(LnurlError::WrongNetwork {
            expected: bitcoin::Network::Testnet,
            invoice: bitcoin::Network::Bitcoin,
        })) => None,
        Err(error) => Some(format!(
            "expected WrongNetwork {{ expected: testnet, invoice: mainnet }}, got {error:?}"
        )),
        Ok(_) => Some("the library passed a mainnet invoice".to_string()),
    }
}

/// The service's invoice as fetched without the library, told against the
/// rules the library applies.
async fn own_invoice(
    client: &AsyncClient,
    pay: &PayResponse,
    amount_msat: u64,
    metadata_hash: [u8; 32],
) -> String {
    let fetched = match client.get_invoice(pay, amount_msat, None, None).await {
        Ok(fetched) => fetched,
        Err(error) => return format!("not fetched either: {error}"),
    };
    match decode_bolt11(fetched.invoice()) {
        Ok(invoice) => {
            match invoice_problems(&invoice, amount_msat, metadata_hash, now()).as_slice() {
                [] => "follows every rule, so the library refused a valid invoice".to_string(),
                problems => format!("it {}", problems.join(", ")),
            }
        }
        Err(error) => format!("{error:#}"),
    }
}

#[cfg(test)]
mod tests {
    use boltz_client::bitcoin::secp256k1::{Secp256k1, SecretKey};
    use boltz_client::lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

    use super::*;

    const METADATA: &str = r#"[["text/plain","pay"]]"#;
    const CREATED: u64 = 1_800_000_000;

    fn invoice(currency: Currency, hash_of: Option<&str>, msat: u64) -> Bolt11Invoice {
        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[41u8; 32]).unwrap();
        let builder = InvoiceBuilder::new(currency);
        let builder = match hash_of {
            Some(text) => builder.description_hash(sha256::Hash::hash(text.as_bytes())),
            None => builder.description(METADATA.to_string()),
        };
        builder
            .payment_hash(sha256::Hash::hash(&[1u8; 32]))
            .payment_secret(PaymentSecret([7u8; 32]))
            .amount_milli_satoshis(msat)
            .duration_since_epoch(Duration::from_secs(CREATED))
            .expiry_time(Duration::from_secs(600))
            .min_final_cltv_expiry_delta(144)
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
            .unwrap()
    }

    fn metadata_hash() -> [u8; 32] {
        sha256::Hash::hash(METADATA.as_bytes()).to_byte_array()
    }

    #[test]
    fn an_invoice_has_to_follow_lud06_to_the_letter() {
        let valid = invoice(Currency::Bitcoin, Some(METADATA), 1_000_000);
        assert!(invoice_problems(&valid, 1_000_000, metadata_hash(), CREATED + 10).is_empty());
        assert_eq!(
            invoice_problems(&valid, 1_000_000, metadata_hash(), CREATED + 601),
            ["is expired"]
        );
        assert_eq!(
            invoice_problems(&valid, 999_000, metadata_hash(), CREATED).len(),
            1
        );
        let plain = invoice(Currency::Bitcoin, None, 1_000_000);
        assert_eq!(
            invoice_problems(&plain, 1_000_000, metadata_hash(), CREATED),
            ["has a plain description, not the metadata's hash"]
        );
        let other = invoice(Currency::Bitcoin, Some("other"), 1_000_000);
        assert_eq!(
            invoice_problems(&other, 1_000_000, metadata_hash(), CREATED).len(),
            1
        );
        let testnet = invoice(Currency::BitcoinTestnet, Some(METADATA), 1_000_000);
        assert_eq!(
            invoice_problems(&testnet, 1_000_000, metadata_hash(), CREATED),
            ["is for testnet"]
        );
    }

    #[test]
    fn only_the_exact_network_refusal_passes_for_testnet() {
        let wrong =
            |expected, invoice| Err(Error::Lnurl(LnurlError::WrongNetwork { expected, invoice }));
        assert_eq!(
            testnet_problem(&wrong(bitcoin::Network::Testnet, bitcoin::Network::Bitcoin)),
            None
        );
        assert!(
            testnet_problem(&wrong(bitcoin::Network::Testnet, bitcoin::Network::Regtest)).is_some()
        );
        assert!(testnet_problem(&Err(Error::Lnurl(LnurlError::DescriptionHashMissing))).is_some());
        assert!(testnet_problem(&Ok("lnbc1".to_string())).is_some());
    }

    #[test]
    fn the_amount_is_one_the_service_takes() {
        assert_eq!(amount_within(1_000, 10_000_000).unwrap(), AMOUNT_MSAT);
        assert_eq!(amount_within(2_000_500, 10_000_000).unwrap(), 2_001_000);
        assert!(amount_within(1_000, 500_000).is_err());
    }
}
