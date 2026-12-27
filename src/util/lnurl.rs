use crate::error::{Error, LnurlError};
use crate::network::Network;
use crate::util::invoice::unix_time;
use bitcoin::hashes::Hash;
use lightning_invoice::{Bolt11Invoice, Bolt11InvoiceDescriptionRef};
use lnurl::lightning_address::LightningAddress;
use lnurl::pay::PayResponse;
use lnurl::withdraw::WithdrawalResponse;
use lnurl::{lnurl::LnUrl, AsyncClient, LnUrlResponse, Response};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::Duration;
use url::{Host, Url};

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
const MAX_REDIRECTS: usize = 5;

pub fn validate_lnurl(string: &str) -> bool {
    let string = string.to_lowercase();
    LnUrl::from_str(&string).is_ok() || LightningAddress::from_str(&string).is_ok()
}

/// Fetches a BOLT11 invoice for `amount_msats` from an LNURL-pay code or a
/// Lightning address. The invoice has to be for exactly that amount, carry
/// the hash of the service's metadata as its description (LUD-06), and not be
/// expired.
///
/// Deprecated: the invoice's network is not checked, so a service can return
/// an invoice for another network (a testnet invoice when paying on mainnet).
/// Use [`fetch_invoice_for_network`] with the network the payment is made on.
#[deprecated(note = "does not check the invoice's network; use fetch_invoice_for_network")]
pub async fn fetch_invoice(address: &str, amount_msats: u64) -> Result<String, Error> {
    fetch_checked_invoice(address, amount_msats, None).await
}

/// Fetches a BOLT11 invoice for `amount_msats` from an LNURL-pay code or a
/// Lightning address. The invoice has to be for exactly that amount, carry
/// the hash of the service's metadata as its description (LUD-06), be for
/// `network`, and not be expired.
pub async fn fetch_invoice_for_network(
    address: &str,
    amount_msats: u64,
    network: Network,
) -> Result<String, Error> {
    fetch_checked_invoice(address, amount_msats, Some(network.into())).await
}

async fn fetch_checked_invoice(
    address: &str,
    amount_msats: u64,
    network: Option<bitcoin::Network>,
) -> Result<String, Error> {
    let address = address.to_lowercase();
    let lnurl = match LnUrl::from_str(&address) {
        Ok(lnurl) => lnurl,
        Err(_) => match LightningAddress::from_str(&address) {
            Ok(lightning_address) => lightning_address.lnurl(),
            Err(_) => return Err(Error::Generic("Not a valid LnUrl or LnAddress".to_string())),
        },
    };

    let client = client()?;
    require_allowed_url(&lnurl.url)?;
    let res = client
        .make_request(&lnurl.url)
        .await
        .map_err(|e| Error::HTTP(e.to_string()))?;

    match res {
        LnUrlResponse::LnUrlPayResponse(pay) => {
            require_allowed_url(&pay.callback)?;
            let pay_result = client
                .get_invoice(&pay, amount_msats, None, None)
                .await
                .map_err(pay_request_error)?;
            check_invoice(
                &pay,
                pay_result.invoice(),
                amount_msats,
                network,
                unix_time(),
            )?;
            Ok(pay_result.invoice().to_string())
        }
        _ => Err(Error::Generic("Unexpected response type".to_string())),
    }
}

fn pay_request_error(error: lnurl::Error) -> Error {
    match error {
        lnurl::Error::InvoiceAmountMismatch {
            requested_msats,
            invoice_msats,
        } => LnurlError::AmountMismatch {
            requested_msats,
            invoice_msats,
        }
        .into(),
        error => Error::HTTP(error.to_string()),
    }
}

fn check_invoice(
    pay: &PayResponse,
    invoice: &str,
    amount_msats: u64,
    network: Option<bitcoin::Network>,
    now: Duration,
) -> Result<(), Error> {
    let invoice = Bolt11Invoice::from_str(invoice).map_err(Error::Bolt11)?;

    let invoice_msats = invoice.amount_milli_satoshis();
    if invoice_msats != Some(amount_msats) {
        return Err(LnurlError::AmountMismatch {
            requested_msats: amount_msats,
            invoice_msats,
        }
        .into());
    }
    match invoice.description() {
        Bolt11InvoiceDescriptionRef::Hash(hash)
            if hash.0.to_byte_array() == pay.metadata_hash() => {}
        Bolt11InvoiceDescriptionRef::Hash(_) => {
            return Err(LnurlError::DescriptionHashMismatch.into())
        }
        Bolt11InvoiceDescriptionRef::Direct(_) => {
            return Err(LnurlError::DescriptionHashMissing.into())
        }
    }
    if let Some(expected) = network {
        if invoice.network() != expected {
            return Err(LnurlError::WrongNetwork {
                expected,
                invoice: invoice.network(),
            }
            .into());
        }
    }
    if invoice.would_expire(now) {
        return Err(LnurlError::InvoiceExpired.into());
    }
    Ok(())
}

pub async fn create_withdraw_response(voucher: &str) -> Result<WithdrawalResponse, Error> {
    let lnurl = LnUrl::from_str(&voucher.to_lowercase())
        .map_err(|_| Error::Generic("Invalid LNURL".to_string()))?;

    let client = client()?;

    require_allowed_url(&lnurl.url)?;
    let res = client
        .make_request(&lnurl.url)
        .await
        .map_err(|e| Error::HTTP(e.to_string()))?;

    match res {
        LnUrlResponse::LnUrlWithdrawResponse(withdraw) => Ok(withdraw),
        _ => Err(Error::Generic("Unexpected response type".to_string())),
    }
}

pub async fn process_withdrawal(withdraw: &WithdrawalResponse, invoice: &str) -> Result<(), Error> {
    let client = client()?;

    require_allowed_url(&withdraw.callback)?;
    let response = client
        .do_withdrawal(withdraw, invoice)
        .await
        .map_err(|e| Error::HTTP(e.to_string()))?;
    withdrawal_outcome(response)
}

fn withdrawal_outcome(response: Response<()>) -> Result<(), Error> {
    match response {
        Response::Ok(()) => Ok(()),
        Response::Error { reason } => {
            Err(Error::Generic(format!("Withdrawal was refused: {reason}")))
        }
    }
}

/// Refuses a URL that anyone on the network path could answer, or that points
/// into the user's own network.
///
/// Only the service can read and answer `https`, or `http` to an onion
/// address, as LUD-01 has it. Over plain `http` anyone on the network path can
/// answer with an invoice of their own and be paid.
///
/// A scanned code must not make the wallet send requests to the device or its
/// local network, so a host that is a loopback, private, link-local or
/// otherwise non-public IP address, or `localhost`, is refused. Only the URL is
/// checked: a public name that resolves to such an address is not.
fn check_url(url: &Url) -> Result<(), Error> {
    let host = url.host();
    match url.scheme() {
        "https" => {}
        "http" if matches!(&host, Some(Host::Domain(domain)) if domain.ends_with(".onion")) => {
            return Ok(())
        }
        _ => return Err(LnurlError::InsecureUrl.into()),
    }
    let public = match host {
        Some(Host::Domain(domain)) => !is_localhost(domain),
        Some(Host::Ipv4(ip)) => !is_local_ipv4(ip),
        Some(Host::Ipv6(ip)) => !is_local_ipv6(ip),
        None => false,
    };
    if !public {
        return Err(LnurlError::LocalAddress.into());
    }
    Ok(())
}

fn is_localhost(domain: &str) -> bool {
    let domain = domain.trim_end_matches('.');
    domain == "localhost" || domain.ends_with(".localhost")
}

fn is_local_ipv4(ip: Ipv4Addr) -> bool {
    let [first, second, ..] = ip.octets();
    let shared = first == 100 && (64..128).contains(&second);
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || first == 0
        || shared
}

fn is_local_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(ipv4) = ip.to_ipv4_mapped() {
        return is_local_ipv4(ipv4);
    }
    ip.is_loopback() || ip.is_unspecified() || ip.is_unique_local() || ip.is_unicast_link_local()
}

fn require_allowed_url(url: &str) -> Result<(), Error> {
    let parsed = Url::parse(url).map_err(|e| Error::Generic(format!("Invalid LNURL: {e}")))?;
    check_url(&parsed)
}

/// A client that uses rustls, gives up after [`TIMEOUT`] and follows a
/// redirect only to another address [`check_url`] allows. A browser follows
/// redirects itself, and blocks those from `https` to `http`.
fn client() -> Result<AsyncClient, Error> {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        let redirects = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > MAX_REDIRECTS || check_url(attempt.url()).is_err() {
                attempt.error("LNURL redirect is not allowed")
            } else {
                attempt.follow()
            }
        });
        let client = reqwest::Client::builder()
            .use_rustls_tls()
            .timeout(TIMEOUT)
            .redirect(redirects)
            .build()?;
        Ok(AsyncClient::from_client(client))
    }
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        Ok(AsyncClient::from_client(reqwest::Client::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_lnurl_error(result: Result<(), Error>, expected: LnurlError) {
        match result {
            Err(Error::Lnurl(error)) => assert_eq!(error, expected),
            other => panic!("expected {expected:?}, got {other:?}"),
        }
    }

    async fn test_address(address: &str, amount_msats: u64, format: &str) {
        let result = fetch_invoice_for_network(address, amount_msats, Network::Mainnet).await;

        match result {
            Ok(invoice) => {
                assert!(!invoice.is_empty(), "Invoice should not be empty");
                assert!(
                    invoice.starts_with("lnbc"),
                    "Invoice should start with 'lnbc'"
                );
                println!("Successfully fetched invoice, format : {format}")
            }
            Err(e) => {
                println!("Error occured with {} format: {}", format, e.message());
            }
        }
    }

    #[test]
    fn only_https_and_onion_addresses_are_private() {
        for url in [
            "https://pay.example/lnurlp/a",
            "http://expyuzz4wqqyqhjn.onion/lnurlp/a",
        ] {
            require_allowed_url(url).unwrap();
        }
        for url in [
            "http://pay.example/lnurlp/a",
            "http://pay.example/.onion",
            "http://expyuzz4wqqyqhjn.onion.pay.example/",
            "http://expyuzz4wqqyqhjn.onion@pay.example/",
            "http://192.168.1.1/",
            "ftp://pay.example/",
        ] {
            assert_lnurl_error(require_allowed_url(url), LnurlError::InsecureUrl);
        }
    }

    #[macros::async_test_all]
    async fn plain_http_is_refused_before_any_request() {
        let encoded = LnUrl::from_url("http://127.0.0.1:1/lnurl".to_string()).encode();
        let withdraw: WithdrawalResponse = serde_json::from_str(
            r#"{"tag":"withdrawRequest","callback":"http://127.0.0.1:1/","k1":"00",
                "defaultDescription":"","minWithdrawable":1,"maxWithdrawable":2}"#,
        )
        .unwrap();

        for error in [
            fetch_invoice_for_network(&encoded, 1_000, Network::Mainnet)
                .await
                .unwrap_err(),
            create_withdraw_response(&encoded).await.unwrap_err(),
            process_withdrawal(&withdraw, "lnbc1").await.unwrap_err(),
        ] {
            assert_lnurl_error(Err(error), LnurlError::InsecureUrl);
        }
    }

    #[test]
    fn local_and_private_addresses_are_refused() {
        for url in [
            "https://127.0.0.1/",
            "https://127.1.2.3:8443/lnurlp/a",
            "https://0x7f.1/",
            "https://2130706433/",
            "https://10.0.0.1/",
            "https://172.16.0.1/",
            "https://192.168.1.1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/",
            "https://0.0.0.0/",
            "https://255.255.255.255/",
            "https://[::1]/",
            "https://[::]/",
            "https://[fd00::1]/",
            "https://[fe80::1]/",
            "https://[::ffff:192.168.1.1]/",
            "https://localhost/",
            "https://LOCALHOST./",
            "https://wallet.localhost/",
        ] {
            assert_lnurl_error(require_allowed_url(url), LnurlError::LocalAddress);
        }
        for url in [
            "https://1.1.1.1/lnurlp/a",
            "https://[2001:db8::1]/",
            "https://[::ffff:1.1.1.1]/",
            "https://localhost.example/",
            "https://expyuzz4wqqyqhjn.onion/",
            "http://expyuzz4wqqyqhjn.onion/",
        ] {
            require_allowed_url(url).unwrap();
        }
    }

    #[macros::async_test_all]
    async fn local_address_is_refused_before_any_request() {
        let encoded = LnUrl::from_url("https://127.0.0.1:1/lnurl".to_string()).encode();
        let withdraw: WithdrawalResponse = serde_json::from_str(
            r#"{"tag":"withdrawRequest","callback":"https://[::1]:1/","k1":"00",
                "defaultDescription":"","minWithdrawable":1,"maxWithdrawable":2}"#,
        )
        .unwrap();

        for error in [
            fetch_invoice_for_network(&encoded, 1_000, Network::Mainnet)
                .await
                .unwrap_err(),
            create_withdraw_response(&encoded).await.unwrap_err(),
            process_withdrawal(&withdraw, "lnbc1").await.unwrap_err(),
        ] {
            assert_lnurl_error(Err(error), LnurlError::LocalAddress);
        }
    }

    const METADATA: &str = r#"[["text/plain","test payment"]]"#;
    const CREATED: Duration = Duration::from_secs(1_726_000_000);
    const EXPIRY: Duration = Duration::from_secs(600);

    fn pay_response() -> PayResponse {
        serde_json::from_value(serde_json::json!({
            "tag": "payRequest",
            "callback": "https://pay.example/cb",
            "minSendable": 1_000,
            "maxSendable": 1_000_000,
            "metadata": METADATA,
        }))
        .unwrap()
    }

    fn invoice(currency: lightning_invoice::Currency, description: &str, msats: u64) -> String {
        use bitcoin::hashes::sha256;
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use lightning_invoice::{InvoiceBuilder, PaymentSecret};

        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[41u8; 32]).unwrap();
        InvoiceBuilder::new(currency)
            .description_hash(sha256::Hash::hash(description.as_bytes()))
            .payment_hash(sha256::Hash::hash(&[1u8; 32]))
            .payment_secret(PaymentSecret([7u8; 32]))
            .amount_milli_satoshis(msats)
            .duration_since_epoch(CREATED)
            .expiry_time(EXPIRY)
            .min_final_cltv_expiry_delta(144)
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
            .unwrap()
            .to_string()
    }

    fn check(invoice: &str, network: Option<Network>, now: Duration) -> Result<(), Error> {
        check_invoice(
            &pay_response(),
            invoice,
            10_000,
            network.map(Into::into),
            now,
        )
    }

    #[test]
    fn invoice_matching_the_request_is_accepted() {
        use lightning_invoice::Currency;

        let now = CREATED + Duration::from_secs(10);
        check(&invoice(Currency::Bitcoin, METADATA, 10_000), None, now).unwrap();
        check(
            &invoice(Currency::Bitcoin, METADATA, 10_000),
            Some(Network::Mainnet),
            now,
        )
        .unwrap();
        check(
            &invoice(Currency::BitcoinTestnet, METADATA, 10_000),
            Some(Network::Testnet),
            now,
        )
        .unwrap();
    }

    #[test]
    fn invoice_with_another_description_hash_is_refused() {
        use lightning_invoice::Currency;

        let invoice = invoice(Currency::Bitcoin, r#"[["text/plain","other"]]"#, 10_000);
        assert_lnurl_error(
            check(&invoice, None, CREATED),
            LnurlError::DescriptionHashMismatch,
        );
    }

    #[test]
    fn invoice_with_a_plain_description_is_refused() {
        use bitcoin::hashes::sha256;
        use bitcoin::secp256k1::{Secp256k1, SecretKey};
        use lightning_invoice::{Currency, InvoiceBuilder, PaymentSecret};

        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[41u8; 32]).unwrap();
        let invoice = InvoiceBuilder::new(Currency::Bitcoin)
            .description(METADATA.to_string())
            .payment_hash(sha256::Hash::hash(&[1u8; 32]))
            .payment_secret(PaymentSecret([7u8; 32]))
            .amount_milli_satoshis(10_000)
            .duration_since_epoch(CREATED)
            .min_final_cltv_expiry_delta(144)
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &key))
            .unwrap()
            .to_string();
        assert_lnurl_error(
            check(&invoice, None, CREATED),
            LnurlError::DescriptionHashMissing,
        );
    }

    #[test]
    fn lnurl_errors_read_as_sentences() {
        assert_eq!(
            Error::from(LnurlError::DescriptionHashMissing).message(),
            "This Lightning address returned an invoice that doesn't follow LNURL (LUD-06): \
             its description is not the hash of the payment details"
        );
        assert_eq!(
            Error::from(LnurlError::WrongNetwork {
                expected: bitcoin::Network::Bitcoin,
                invoice: bitcoin::Network::Testnet,
            })
            .message(),
            "This Lightning address returned an invoice for testnet instead of mainnet"
        );
        assert_eq!(Error::from(LnurlError::InvoiceExpired).name(), "Lnurl");
    }

    #[test]
    fn invoice_for_another_network_is_refused() {
        use lightning_invoice::Currency;

        for (currency, network) in [
            (Currency::BitcoinTestnet, Network::Mainnet),
            (Currency::Regtest, Network::Mainnet),
            (Currency::Bitcoin, Network::Testnet),
        ] {
            let invoice = invoice(currency.clone(), METADATA, 10_000);
            assert_lnurl_error(
                check(&invoice, Some(network), CREATED),
                LnurlError::WrongNetwork {
                    expected: network.into(),
                    invoice: currency.into(),
                },
            );
        }
    }

    #[test]
    fn expired_invoice_is_refused() {
        use lightning_invoice::Currency;

        let invoice = invoice(Currency::Bitcoin, METADATA, 10_000);
        check(&invoice, None, CREATED + EXPIRY).unwrap();
        assert_lnurl_error(
            check(&invoice, None, CREATED + EXPIRY + Duration::from_secs(1)),
            LnurlError::InvoiceExpired,
        );
    }

    #[test]
    fn invoice_for_another_amount_is_refused() {
        use lightning_invoice::Currency;

        let invoice = invoice(Currency::Bitcoin, METADATA, 9_000);
        assert_lnurl_error(
            check(&invoice, None, CREATED),
            LnurlError::AmountMismatch {
                requested_msats: 10_000,
                invoice_msats: Some(9_000),
            },
        );
    }

    #[test]
    fn pay_request_keeps_typed_amount_mismatch() {
        for invoice_msats in [None, Some(9_000)] {
            let error = pay_request_error(lnurl::Error::InvoiceAmountMismatch {
                requested_msats: 10_000,
                invoice_msats,
            });
            assert_lnurl_error(
                Err(error),
                LnurlError::AmountMismatch {
                    requested_msats: 10_000,
                    invoice_msats,
                },
            );
        }
    }

    #[test]
    fn refused_withdrawal_is_an_error() {
        let outcome = |json: &str| withdrawal_outcome(serde_json::from_str(json).unwrap());

        outcome(r#"{"status":"OK"}"#).unwrap();
        let refused = outcome(r#"{"status":"ERROR","reason":"already used"}"#);
        assert_eq!(
            refused.unwrap_err().message(),
            "Withdrawal was refused: already used"
        );
    }

    #[ignore = "contacts public mainnet servers; run with --ignored"]
    #[macros::async_test_all]
    async fn test_fetch_invoice() {
        let amount_msats = 100000;
        let lnurl = "lnurl1dp68gurn8ghj7um9wfmxjcm99e3k7mf0v9cxj0m385ekvcenxc6r2c35xvukxefcv5mkvv34x5ekzd3ev56nyd3hxqurzepexejxxepnxscrvwfnv9nxzcn9xq6xyefhvgcxxcmyxymnserxfq5fns";
        let uppercase_lnurl = lnurl.to_uppercase();
        assert!(validate_lnurl(lnurl));
        test_address(lnurl, amount_msats, "LNURL").await;
        test_address(&uppercase_lnurl, amount_msats, "LNURL").await;

        let email_lnurl = "drunksteel17@walletofsatoshi.com";
        assert!(validate_lnurl(email_lnurl));
        test_address(email_lnurl, amount_msats, "Lightning Address").await;
    }

    #[ignore = "Requires using an new lnurl-w voucher and invoice to match the max_withdrawble amount"]
    #[macros::async_test_all]
    async fn test_process_withdrawal() {
        let voucher = "LNURL1DP68GURN8GHJ7ER9D4HJUMRWVF5HGUEWVDHK6TMHD96XSERJV9MJ7CTSDYHHVVF0D3H82UNV9AVYS6ZV899XS4J6WFYRV6Z9TQU4GUT9VF48SWY20AR";
        let invoice = "lnbc4u1pnsywcypp5eamm4c3v42vlyr0asmt55muv02zusjp2dy7j6e3kuz5vv3cuyj6scqpjsp56hujjsj4r76gp9gk6y435rz99682uxjx924a06wwqm0av6ezxepq9q7sqqqqqqqqqqqqqqqqqqqsqqqqqysgqdqqmqz9gxqyjw5qrzjqwryaup9lh50kkranzgcdnn2fgvx390wgj5jd07rwr3vxeje0glcllm8u4a8gvusysqqqqlgqqqqqeqqjqtgxt57vzea9xaygxu806xf7w5872n737ptuc6al0plf3544a2f5y2e42j9qv7gvkqkn9k2yxzmew6rr40z2gyq9nu8atj2yt4dlfm3gpjevcgu";
        assert!(validate_lnurl(voucher));
        let withdraw_response = match create_withdraw_response(voucher).await {
            Ok(response) => response,
            Err(e) => {
                println!("Failed to create withdraw response: {e:?}");
                return;
            }
        };

        let invoice_amount = match Bolt11Invoice::from_str(invoice) {
            Ok(invoice) => invoice.amount_milli_satoshis(),
            Err(e) => {
                println!("Failed to parse invoice: {e:?}");
                return;
            }
        };

        assert_eq!(
            invoice_amount,
            Option::from(withdraw_response.max_withdrawable),
            "Invoice of {:?} doesn't match with withdrawable {} sats",
            invoice_amount,
            withdraw_response.max_withdrawable
        );
        println!("Successfully created withdraw response{withdraw_response:?}");
        let result = process_withdrawal(&withdraw_response, invoice).await;

        assert!(result.is_ok(), "Withdrawal failed: {:?}", result.err());

        println!("Withdrawal test passed successfully");
    }
}
