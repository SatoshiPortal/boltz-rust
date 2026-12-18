use std::str::FromStr;

use super::boltz::BoltzApiClientV2;
use crate::{error::Error, network::Chain};
use bitcoin::{
    hashes::{sha256, Hash},
    key::{Keypair, Secp256k1},
    secp256k1::{schnorr::Signature, Message},
};
use lightning_invoice::{Bolt11Invoice, RouteHintHop};

use super::validations::{
    validate_invoice_expiry, validate_invoice_network, validate_mrh_payment,
    validate_single_bip21_parameter,
};
pub use super::validations::{validate_magic_routing_hint, verify_mrh_signature};
use crate::util::invoice::unix_time;

pub(crate) const MAGIC_ROUTING_HINT_CONSTANT: u64 = 596385002596073472;

pub type Bip21Components = (String, String, bitcoin::Amount, Option<String>);

/// Every magic routing hint the invoice carries.
pub fn find_magic_routing_hints(invoice: &str) -> Result<Vec<RouteHintHop>, Error> {
    let invoice = Bolt11Invoice::from_str(invoice)?;
    Ok(invoice
        .private_routes()
        .iter()
        .flat_map(|route| &route.0)
        .filter(|hint| hint.short_channel_id == MAGIC_ROUTING_HINT_CONSTANT)
        .cloned()
        .collect())
}

/// Decodes the provided invoice to find the magic routing hint.
pub fn find_magic_routing_hint(invoice: &str) -> Result<Option<RouteHintHop>, Error> {
    let invoice = Bolt11Invoice::from_str(invoice)?;
    Ok(invoice
        .private_routes()
        .iter()
        .flat_map(|route| &route.0)
        .find(|hint| hint.short_channel_id == MAGIC_ROUTING_HINT_CONSTANT)
        .cloned())
}

/// Parse a BIP21 String and get the network, address, amount and asset_id if
/// present. An absent amount is returned as zero. A URI without a scheme or
/// an address, an amount that is not a bitcoin amount, and an `amount` or
/// `assetid` given twice are errors.
pub fn parse_bip21(uri: &str) -> Result<Bip21Components, Error> {
    let malformed = |what: &str| Error::Protocol(format!("Malformed BIP21 {what}: {uri}"));

    let (network, rest) = uri.split_once(':').ok_or_else(|| malformed("scheme"))?;
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    if network.is_empty() {
        return Err(malformed("scheme"));
    }
    if address.is_empty() {
        return Err(malformed("address"));
    }

    let mut amount = None::<bitcoin::Amount>;
    let mut assetid = None::<String>;
    for param in query.split('&').filter(|param| !param.is_empty()) {
        let (key, value) = param.split_once('=').unwrap_or((param, ""));
        match key {
            "amount" => {
                validate_single_bip21_parameter(amount.is_some(), key, uri)?;
                amount = Some(
                    bitcoin::Amount::from_str_in(value, bitcoin::Denomination::Bitcoin)
                        .map_err(|_| malformed("amount"))?,
                );
            }
            "assetid" => {
                validate_single_bip21_parameter(assetid.is_some(), key, uri)?;
                if value.is_empty() {
                    return Err(malformed("assetid"));
                }
                assetid = Some(value.to_string());
            }
            _ => {}
        }
    }

    Ok((
        network.to_string(),
        address.to_string(),
        amount.unwrap_or(bitcoin::Amount::ZERO),
        assetid,
    ))
}

/// Check for magic routing hint in invoice. If present, get the BIP21 from
/// Boltz and verify it. Returns the BIP21 (address, amount) tuple: the payer
/// pays exactly that amount to that address.
///
/// Verified before Boltz is asked: the invoice is for the network of
/// `network` and not expired.
///
/// Verified before returning: the address is signed by the key in the
/// invoice's routing hint, so it is the receiver's and not Boltz's; it is an
/// address of `network`; the amount is present, above zero and not above the
/// invoice amount; on Liquid the asset is the L-BTC of `network`.
///
/// There is no lower bound on the amount. It is what the receiver asked Boltz
/// to announce, the amount the receiver gets in place of the swap's payout,
/// and a payer has no fee data of the receiver to recompute it from. A lower
/// amount costs the payer less and is the receiver's to judge: the receiver
/// checks what arrives with `ReverseSwap::verify_direct_payment`.
pub async fn check_for_mrh(
    boltz_api_v2: &BoltzApiClientV2,
    invoice: &str,
    network: Chain,
) -> Result<Option<(String, bitcoin::Amount)>, Error> {
    if let Some(route_hint) = find_magic_routing_hint(invoice)? {
        validate_invoice_network(invoice, network)?;
        validate_invoice_expiry(invoice, unix_time())?;
        let mrh_resp = boltz_api_v2.get_mrh_bip21(invoice).await?;

        let (_, address, amount, assetid) = verify_mrh_signature(
            &mrh_resp.bip21,
            &route_hint.src_node_id.to_string(),
            &mrh_resp.signature,
        )?;

        validate_mrh_payment(network, &address, amount, assetid.as_deref(), invoice)?;

        Ok(Some((address, amount)))
    } else {
        Ok(None)
    }
}

/// Sign the address signature by a priv key.
pub fn sign_address(addr: &str, keys: &Keypair) -> Result<Signature, Error> {
    let address_hash = sha256::Hash::hash(addr.as_bytes());
    let msg = Message::from_digest_slice(address_hash.as_byte_array())?;
    Ok(Secp256k1::new().sign_schnorr(&msg, keys))
}

#[cfg(test)]
mod tests {
    use crate::swaps::magic_routing::{
        find_magic_routing_hint, parse_bip21, validate_magic_routing_hint,
        MAGIC_ROUTING_HINT_CONSTANT,
    };
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::key::{Keypair, Secp256k1};
    use bitcoin::PublicKey;
    use lightning_invoice::{
        Currency, InvoiceBuilder, PaymentSecret, RouteHint, RouteHintHop, RoutingFees,
    };

    fn invoice_with_hint(src_node_id: Option<bitcoin::secp256k1::PublicKey>) -> String {
        let secp = Secp256k1::new();
        let node_keys = Keypair::new(&secp, &mut bitcoin::secp256k1::rand::thread_rng());
        let builder = InvoiceBuilder::new(Currency::Bitcoin)
            .description("mrh".to_string())
            .payment_hash(sha256::Hash::hash(&[1; 32]))
            .payment_secret(PaymentSecret([2; 32]))
            .duration_since_epoch(std::time::Duration::from_secs(1_700_000_000))
            .min_final_cltv_expiry_delta(144);
        let builder = match src_node_id {
            Some(src_node_id) => builder.private_route(RouteHint(vec![RouteHintHop {
                src_node_id,
                short_channel_id: MAGIC_ROUTING_HINT_CONSTANT,
                fees: RoutingFees {
                    base_msat: 0,
                    proportional_millionths: 0,
                },
                cltv_expiry_delta: 0,
                htlc_minimum_msat: None,
                htlc_maximum_msat: None,
            }])),
            None => builder,
        };
        builder
            .build_signed(|hash| secp.sign_ecdsa_recoverable(hash, &node_keys.secret_key()))
            .unwrap()
            .to_string()
    }

    #[macros::test_all]
    fn magic_routing_hint_must_carry_our_claim_key() {
        let secp = Secp256k1::new();
        let ours = Keypair::new(&secp, &mut bitcoin::secp256k1::rand::thread_rng());
        let theirs = Keypair::new(&secp, &mut bitcoin::secp256k1::rand::thread_rng());
        let claim_pubkey = PublicKey::new(ours.public_key());

        assert!(validate_magic_routing_hint(
            &invoice_with_hint(Some(ours.public_key())),
            &claim_pubkey
        )
        .is_ok());
        assert_eq!(
            validate_magic_routing_hint(
                &invoice_with_hint(Some(theirs.public_key())),
                &claim_pubkey
            )
            .unwrap_err()
            .message()
            .split(':')
            .next(),
            Some("Magic routing hint key mismatch")
        );
        assert_eq!(
            validate_magic_routing_hint(&invoice_with_hint(None), &claim_pubkey)
                .unwrap_err()
                .message(),
            "Invoice is missing the magic routing hint"
        );
    }

    #[macros::test_all]
    fn test_bip21_parsing() {
        let uri = "liquidtestnet:tlq1qqt3sgky7zert7237tred5rqmmx0eargp625zkyhr2ldw6yqdvh5fusnm5xk0qfjpejvgm37q7mqtv5epfksv78jweytmqgpd8?amount=0.00005122&assetid=144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a4";
        let (network, address, amount, assetid) = parse_bip21(uri).unwrap();

        assert_eq!(network, "liquidtestnet");
        assert_eq!(address, "tlq1qqt3sgky7zert7237tred5rqmmx0eargp625zkyhr2ldw6yqdvh5fusnm5xk0qfjpejvgm37q7mqtv5epfksv78jweytmqgpd8");
        assert_eq!(amount.to_btc(), 0.00005122);
        assert_eq!(
            assetid,
            Some("144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a4".to_string())
        );
    }

    #[macros::test_all]
    fn bip21_parsing_never_panics_and_refuses_malformed_input() {
        let (network, address, amount, assetid) = parse_bip21("liquidnetwork:lq1addr").unwrap();
        assert_eq!(
            (network.as_str(), address.as_str()),
            ("liquidnetwork", "lq1addr")
        );
        assert_eq!(amount, bitcoin::Amount::ZERO);
        assert_eq!(assetid, None);

        let (_, _, amount, assetid) =
            parse_bip21("liquidnetwork:lq1addr?label=a&amount=0.0001&assetid=ab&x").unwrap();
        assert_eq!(amount.to_sat(), 10_000);
        assert_eq!(assetid.as_deref(), Some("ab"));

        for uri in [
            "",
            "lq1addr",
            "lq1addr?amount=0.0001",
            ":lq1addr?amount=0.0001",
            "liquidnetwork:",
            "liquidnetwork:?amount=0.0001",
            "liquidnetwork:lq1addr?amount",
            "liquidnetwork:lq1addr?amount=",
            "liquidnetwork:lq1addr?amount=abc",
            "liquidnetwork:lq1addr?amount=-1",
            "liquidnetwork:lq1addr?assetid",
            "liquidnetwork:lq1addr?assetid=",
        ] {
            let error = parse_bip21(uri).unwrap_err();
            assert!(
                error.message().starts_with("Malformed BIP21"),
                "{uri}: {error:?}"
            );
        }

        for uri in [
            "liquidnetwork:lq1addr?amount=0.0001&amount=0.0001",
            "liquidnetwork:lq1addr?amount=0.0001&label=a&amount=1",
            "liquidnetwork:lq1addr?assetid=ab&assetid=ab",
        ] {
            let error = parse_bip21(uri).unwrap_err();
            assert!(
                error.message().contains("is given twice"),
                "{uri}: {error:?}"
            );
        }
    }

    /// BIP21 amounts which can lead to rounding errors when converting from BTC amount (f64) to sats (u64).
    /// The format is: (sat amount, BIP21 BTC amount)
    fn get_bip21_rounding_test_vectors() -> Vec<(u64, f64)> {
        vec![
            (999, 0.0000_0999),
            (1_000, 0.0000_1000),
            (59_810, 0.0005_9810),
        ]
    }

    #[macros::test_all]
    fn test_bip21_parsing_with_rounding_edge_cases() {
        let liquid_address = "tlq1qqt3sgky7zert7237tred5rqmmx0eargp625zkyhr2ldw6yqdvh5fusnm5xk0qfjpejvgm37q7mqtv5epfksv78jweytmqgpd8";
        let asset_id = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a4";

        for (amount_sat, amount_btc) in get_bip21_rounding_test_vectors() {
            let uri =
                format!("liquidtestnet:{liquid_address}?amount={amount_btc}&assetid={asset_id}");
            let (_network, _address, bip21_amount, _assetid) = parse_bip21(&uri).unwrap();

            let parsed_amount_sat = bip21_amount.to_sat();

            assert_eq!(parsed_amount_sat, amount_sat);
        }
    }

    #[macros::test_all]
    fn test_mrh() {
        let route_hint = find_magic_routing_hint("lntb1m1pnrv328pp5zymney8y48234em5lakrkuk8rfrftn5dkwfys7zghe2c40hxfmusdpz2djkuepqw3hjqnpdgf2yxgrpv3j8yetnwvcqz95xqyp2xqrzjqwyg6p2yhhqvq5d97kkwuk0mnrp3su6sn5fvtxn63gppms9fkegajzzxeyqq28qqqqqqqqqqqqqqq9gq2ysp5znw62my456pnzq7vyfgje2yjfat8gzgf88q8rl30dt3cgpmpk9eq9qyyssq55qds9y2vrtmqxq00fgrnartdhs0wwlt7u5uflzs5wnx8wad8y3y86y8lgre4qaszhvhesa6ts99g7m088j6dgjfe6hhtkfglqfqwjcp03v2nh").unwrap().expect("route hint expected");
        assert_eq!(route_hint.short_channel_id, MAGIC_ROUTING_HINT_CONSTANT);
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod payer {
        use super::super::{check_for_mrh, sign_address, verify_mrh_signature};
        use crate::error::Error;
        use crate::network::{Chain, LiquidChain};
        use crate::swaps::bitcoin::tests::TestInvoice;
        use crate::swaps::liquid::tests::confidential_address;
        use crate::swaps::swap::tests::mock_boltz::MockBoltz;
        use crate::util::secrets::Preimage;
        use bitcoin::key::{Keypair, Secp256k1};

        const LIQUID: Chain = Chain::Liquid(LiquidChain::Liquid);
        const INVOICE_SAT: u64 = 100_000;

        fn new_keys() -> Keypair {
            Keypair::new(
                &Secp256k1::new(),
                &mut bitcoin::secp256k1::rand::thread_rng(),
            )
        }

        fn new_address() -> String {
            confidential_address(&elements::secp256k1_zkp::Secp256k1::new())
                .0
                .to_string()
        }

        fn bip21(address: &str, amount: &str, chain: LiquidChain) -> String {
            format!(
                "liquidnetwork:{address}?amount={amount}&assetid={}",
                chain.bitcoin()
            )
        }

        fn signature(address: &str, keys: &Keypair) -> String {
            sign_address(address, keys).unwrap().to_string()
        }

        /// A mainnet invoice of `INVOICE_SAT` with a magic routing hint of
        /// `receiver`.
        fn hinted_invoice(receiver: &Keypair) -> TestInvoice {
            TestInvoice {
                currency: lightning_invoice::Currency::Bitcoin,
                amount_msat: Some(INVOICE_SAT * 1_000),
                hint_keys: vec![receiver.public_key()],
                ..TestInvoice::of(&Preimage::random())
            }
        }

        /// Looks up the magic routing hint of an invoice whose receiver has
        /// `receiver`, at a Boltz that serves `bip21` and `signature`.
        async fn pay(
            receiver: &Keypair,
            bip21: String,
            signature: String,
        ) -> Result<Option<(String, bitcoin::Amount)>, Error> {
            let invoice = hinted_invoice(receiver).signed();
            let boltz = MockBoltz::answering(move |_, _, _| {
                serde_json::json!({ "bip21": bip21, "signature": signature }).to_string()
            });
            let checked = check_for_mrh(&boltz.client, &invoice, LIQUID).await;
            assert_eq!(
                boltz.requests(),
                [format!("GET /swap/reverse/{invoice}/bip21 ")]
            );
            checked
        }

        fn assert_forged(error: Error) {
            assert!(
                matches!(
                    error,
                    Error::Secp(bitcoin::secp256k1::Error::IncorrectSignature)
                ),
                "{error:?}"
            );
        }

        #[macros::async_test]
        async fn payer_pays_only_an_address_the_receiver_signed() {
            let (receiver, boltz) = (new_keys(), new_keys());
            let (address, other_address) = (new_address(), new_address());
            let uri = |address: &str| bip21(address, "0.00099", LiquidChain::Liquid);

            let checked = pay(&receiver, uri(&address), signature(&address, &receiver)).await;
            assert_eq!(
                checked.unwrap(),
                Some((address.clone(), bitcoin::Amount::from_sat(99_000)))
            );

            let checked = pay(&receiver, uri(&address), signature(&address, &boltz)).await;
            assert_forged(checked.unwrap_err());
            let checked = pay(
                &receiver,
                uri(&other_address),
                signature(&address, &receiver),
            )
            .await;
            assert_forged(checked.unwrap_err());
        }

        #[macros::async_test]
        async fn payer_refuses_a_signed_address_with_false_payment_terms() {
            let receiver = new_keys();
            let address = new_address();
            for (uri, message) in [
                (
                    bip21(&address, "0.00100001", LiquidChain::Liquid),
                    "BIP21 amount of the magic routing hint exceeds the invoice amount: 100001 sat > 100000000 msat",
                ),
                (
                    format!("liquidnetwork:{address}"),
                    "BIP21 of the magic routing hint carries no amount",
                ),
                (
                    bip21(&address, "0.00099", LiquidChain::LiquidRegtest),
                    "Asset Id missmatch in Magic Routing Hint",
                ),
            ] {
                let checked = pay(&receiver, uri, signature(&address, &receiver)).await;
                assert_eq!(checked.unwrap_err().message(), message);
            }
        }

        #[macros::async_test]
        async fn payer_refuses_an_invoice_of_another_network_or_expired() {
            let receiver = new_keys();
            let hour = std::time::Duration::from_secs(3_600);
            let of_regtest = TestInvoice {
                currency: lightning_invoice::Currency::Regtest,
                ..hinted_invoice(&receiver)
            };
            let expired = TestInvoice {
                created_at: crate::util::invoice::unix_time() - 2 * hour,
                ..hinted_invoice(&receiver)
            };
            for (invoice, message) in [
                (
                    of_regtest,
                    "Invoice is not for the network of the swap: bitcoin",
                ),
                (expired, "Invoice is expired"),
            ] {
                let boltz = MockBoltz::answering(|_, _, _| "{}".to_string());
                let checked = check_for_mrh(&boltz.client, &invoice.signed(), LIQUID).await;
                assert_eq!(checked.unwrap_err().message(), message);
                assert!(boltz.requests().is_empty(), "{:?}", boltz.requests());
            }
        }

        #[macros::test]
        fn address_signature_verifies_for_its_key_and_address_only() {
            let (receiver, other) = (new_keys(), new_keys());
            let (address, other_address) = (new_address(), new_address());
            let uri = |address: &str| bip21(address, "0.00099", LiquidChain::Liquid);
            let key = |keys: &Keypair| keys.public_key().to_string();
            let signed = signature(&address, &receiver);

            let (_, verified, ..) =
                verify_mrh_signature(&uri(&address), &key(&receiver), &signed).unwrap();
            assert_eq!(verified, address);
            for (address, key) in [(&address, key(&other)), (&other_address, key(&receiver))] {
                assert_forged(verify_mrh_signature(&uri(address), &key, &signed).unwrap_err());
            }
        }
    }
}
