use crate::error::Error;
use lightning_invoice::Bolt11Invoice;
use lnurl::lightning_address::LightningAddress;
use lnurl::withdraw::WithdrawalResponse;
use lnurl::{lnurl::LnUrl, AsyncClient, LnUrlResponse, Response};
use std::str::FromStr;
use url::Url;

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
const MAX_REDIRECTS: usize = 5;

pub fn validate_lnurl(string: &str) -> bool {
    let string = string.to_lowercase();
    LnUrl::from_str(&string).is_ok() || LightningAddress::from_str(&string).is_ok()
}

pub async fn fetch_invoice(address: &str, amount_msats: u64) -> Result<String, Error> {
    let address = address.to_lowercase();
    let lnurl = match LnUrl::from_str(&address) {
        Ok(lnurl) => lnurl,
        Err(_) => match LightningAddress::from_str(&address) {
            Ok(lightning_address) => lightning_address.lnurl(),
            Err(_) => return Err(Error::Generic("Not a valid LnUrl or LnAddress".to_string())),
        },
    };

    let client = client()?;
    require_private_transport(&lnurl.url)?;
    let res = client
        .make_request(&lnurl.url)
        .await
        .map_err(|e| Error::HTTP(e.to_string()))?;

    match res {
        LnUrlResponse::LnUrlPayResponse(pay) => {
            require_private_transport(&pay.callback)?;
            let pay_result = client
                .get_invoice(&pay, amount_msats, None, None)
                .await
                .map_err(|e| Error::HTTP(e.to_string()))?;
            let invoice = Bolt11Invoice::from_str(pay_result.invoice()).map_err(Error::Bolt11)?;

            if invoice.amount_milli_satoshis() != Some(amount_msats) {
                return Err(Error::Generic(
                    "Invoice amount doesn't match requested amount".to_string(),
                ));
            }

            Ok(pay_result.invoice().to_string())
        }
        _ => Err(Error::Generic("Unexpected response type".to_string())),
    }
}

pub async fn create_withdraw_response(voucher: &str) -> Result<WithdrawalResponse, Error> {
    let lnurl = LnUrl::from_str(&voucher.to_lowercase())
        .map_err(|_| Error::Generic("Invalid LNURL".to_string()))?;

    let client = client()?;

    require_private_transport(&lnurl.url)?;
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

    require_private_transport(&withdraw.callback)?;
    let response = client
        .do_withdrawal(withdraw, invoice)
        .await
        .map_err(|e| Error::HTTP(e.to_string()))?;
    withdrawal_outcome(response)
}

fn withdrawal_outcome(response: Response) -> Result<(), Error> {
    match response {
        Response::Ok { .. } => Ok(()),
        Response::Error { reason } => {
            Err(Error::Generic(format!("Withdrawal was refused: {reason}")))
        }
    }
}

/// Whether only the service can read and answer a request to `url`: `https`,
/// or `http` to an onion address, as LUD-01 has it. Over plain `http` anyone
/// on the network path can answer with an invoice of their own and be paid.
fn is_private_transport(url: &Url) -> bool {
    match url.scheme() {
        "https" => true,
        "http" => url.host_str().is_some_and(|host| host.ends_with(".onion")),
        _ => false,
    }
}

fn require_private_transport(url: &str) -> Result<(), Error> {
    let parsed = Url::parse(url).map_err(|e| Error::Generic(format!("Invalid LNURL: {e}")))?;
    if !is_private_transport(&parsed) {
        return Err(Error::Generic(
            "LNURL has to use https, or http to an onion address".to_string(),
        ));
    }
    Ok(())
}

/// A client that gives up after [`TIMEOUT`] and follows a redirect only to
/// another address [`is_private_transport`] allows. A browser follows
/// redirects itself, and blocks those from `https` to `http`.
fn client() -> Result<AsyncClient, Error> {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        let redirects = reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() > MAX_REDIRECTS || !is_private_transport(attempt.url()) {
                attempt.error("LNURL redirect is not allowed")
            } else {
                attempt.follow()
            }
        });
        let client = reqwest::Client::builder()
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

    async fn test_address(address: &str, amount_msats: u64, format: &str) {
        let result = fetch_invoice(address, amount_msats).await;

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

    const REFUSED: &str = "LNURL has to use https, or http to an onion address";

    #[test]
    fn only_https_and_onion_addresses_are_private() {
        for url in [
            "https://pay.example/lnurlp/a",
            "http://expyuzz4wqqyqhjn.onion/lnurlp/a",
        ] {
            require_private_transport(url).unwrap();
        }
        for url in [
            "http://pay.example/lnurlp/a",
            "http://pay.example/.onion",
            "http://expyuzz4wqqyqhjn.onion.pay.example/",
            "http://expyuzz4wqqyqhjn.onion@pay.example/",
            "http://192.168.1.1/",
            "ftp://pay.example/",
        ] {
            assert_eq!(
                require_private_transport(url).unwrap_err().message(),
                REFUSED,
                "{url}"
            );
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
            fetch_invoice(&encoded, 1_000).await.unwrap_err(),
            create_withdraw_response(&encoded).await.unwrap_err(),
            process_withdrawal(&withdraw, "lnbc1").await.unwrap_err(),
        ] {
            assert_eq!(error.message(), REFUSED);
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
