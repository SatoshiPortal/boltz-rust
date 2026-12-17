use bitcoin::bech32::{primitives::decode::CheckedHrpstring, NoChecksum};
use lightning::offers::invoice::Bolt12Invoice;
use lightning::offers::offer::Offer;

use crate::error::Error;

pub const BECH32_BOLT12_INVOICE_HRP: &str = "lni";
pub fn parse_bolt12_invoice(bolt12_invoice: &str) -> Result<Bolt12Invoice, Error> {
    let dec = match CheckedHrpstring::new::<NoChecksum>(bolt12_invoice) {
        Ok(dec) => dec,
        Err(err) => return Err(Error::Generic(format!("{err:?}"))),
    };
    if dec.hrp().to_lowercase() != BECH32_BOLT12_INVOICE_HRP {
        return Err(Error::Generic(format!("invalid hrp: {}", dec.hrp())));
    }

    let data = dec.byte_iter().collect::<Vec<_>>();
    lightning::offers::invoice::Bolt12Invoice::try_from(data)
        .map_err(|err| Error::Generic(format!("{err:?}")))
}

/// Parses a BOLT12 offer (`lno1...`).
pub fn parse_bolt12_offer(offer: &str) -> Result<Offer, Error> {
    offer
        .parse()
        .map_err(|err| Error::Generic(format!("Invalid BOLT12 offer: {err:?}")))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use bitcoin::constants::ChainHash;
    use bitcoin::key::rand::{thread_rng, RngCore};
    use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
    use lightning::blinded_path::payment::{BlindedPayInfo, BlindedPaymentPath};
    use lightning::blinded_path::BlindedHop;
    use lightning::ln::channelmanager::PaymentId;
    use lightning::ln::inbound_payment::ExpandedKey;
    use lightning::offers::invoice::UnsignedBolt12Invoice;
    use lightning::offers::nonce::Nonce;
    use lightning::offers::offer::{Offer, OfferBuilder};
    use lightning::sign::EntropySource;
    use lightning::types::features::BlindedHopFeatures;
    use lightning::types::payment::PaymentHash;
    use lightning::util::ser::Writeable;

    use super::{parse_bolt12_invoice, parse_bolt12_offer, BECH32_BOLT12_INVOICE_HRP};
    use crate::network::Network;
    use crate::swaps::validate_bolt12_invoice;
    use crate::util::invoice::unix_time;

    const EXAMPLE_INVOICE_1: &str = "lni1qqg0ec390prlx7twmetwtsutqlkjkq3qqc3xu3s3rg94nj40zfsy866mhu5vxne6tcej5878k2mneuvgjy83vggzcncmzqua57ytd2r5l00ka7n599v57rctrwqa5rpn57gqhvgrxph4qgqxyfhyvyg6pdvu4tcjvpp7kkal9rp57wj7xv4pl3ajku70rzy3pafq8xyksp2qqkppqfyczd00f00puf4x6leqj8fpsg57yk70vp2mjqhtea4x0e8rwuf9egycqtz0rvgrnknc3d4gwnaa7mh6ws54jnc0pvdcrksvxwneqza3qvcx7q5rtnnrrl78j37an98k7ffqpr5x2ha9mdwgmqt62269cqpdwqkv2cqs92fuq9z94zjpztk5phdr8cvh6669ca344fgzlrwza6v9tuuedls3qqezmqareeuj86qssuck00fxs4ysrmzzj2fy6qjkquxpavnjnmntxzf6ptxkv54e6r9f65q526cnxnpnk056y8qqqqqqqqqqqqqqqysqqqqqqqqqqqqp6f9jm7k9yqqqqqq2gprfegm0l2pqtxd3nlg5qgcax3mu7n4xjassnt5sy6yhvthctf8duvh5gsw0muu65qucj6q2uqczqqqtqggzcncmzqua57ytd2r5l00ka7n599v57rctrwqa5rpn57gqhvgrxphlqsyn7q548cgapx4z4x9sjfr2fmz9mqtgsqrnyjwl6fzfdgls3tu97w29jcnfedyvzfqm8qlr5g279a0xep6w3w67y0we8kk83kzwrvhtw";
    const EXAMPLE_INVOICE_2: &str = "lni1qqg99wlxfjy9xt6fqae765px3an7vzsqzrhq8pjw7qjlm68mtp7e3yvxee4y5xrgjhhyf2fxhlphpckrvevh50u0qgw9suh47dqt052gn4sznndrfjpe0u23895kf6sawlyaep5hpnxp5qszjlapxvh7xp6lxnmt66yzyucchmsjkn2t3dgxvldvy94zf8rxplfqqvcc633sg8spja2d7xaqwjymxxaa2fzxwzk6wlu6jtqjfnkdgwraxtct7z95nng5rn83elaae6352smcj3tyqdmagvuj8xrtzlkgegxnh8gkzk4lrpm4yvxztncx8g4t7e8chgl7vqpj7dagt698qxnfwunqqx5zzrjjpygn809dp48m7tnvnsfk88qesfjejegp6d28flc75ar5z22vq3yg5r092gpsmrxq2sq9sggrj8927agtlmqlp0wqq3g0a9n86tkd0v79e96v09rhqypev9u4llt2plgpvgpcvnhsyh77376c0kvfrpkwdf9ps6y4aez2jf4lcdcw9smxt9arlrcrvheggdr20rhf3njfjvk26x0jscgnun2nm2ayar2647zk6yy82k9qyq6zkcxa55yqx79akzku0u82e85e3r2qfg54gmrdk6dg87y4z30v4qqyt6acldfnw3azw6ykskffzp7ngsuq3nqf89v288uxrxaad7uuxuk87gvt36ga3hwyt3uxe7tu62n43cwwzh6d234f4xuuj5d8558g2w4vakhd8zuqy08cc9wrlvysmd4q0dlr8d2c5uedds7hxz4qlfu64mnrsdm9tq2aqz2fm2zf0npju4vvzvtm8hujdl7pjycu377sp9vqluvrw3z85l6vz8el74npwudhtz2frtqw5uyczw75juxfjrr4y0j74ew0yw2u50q364hh3zuza3ed9l36l940rdk83rtrxnwaz84j0x3yemtvaued2u5glatxp0km7d6jm0ky58t26mew73t9egly4q34fh9yldhlypwa9kx27pf9d7xnwhdj6wp6em3nm4ajlnkcad025gwqqqqraqqqqqryqysqqqqqqqqqqqlgqqqqqqqqrvvcqqqq5szxnj3hhwnqxq23sz5zqzs2h6gaty8fkx3vvnp2sdnhlrlsnc2h8696zr37veaw5p4kt9664gpsmrxq4cpsyqqqkqssxa75xwfrnp430myv5rfmn5tpt2l3sa6jxrp9eurr524lvnut50lx7pqqn286x7t92kumtpd02ycv5nsalz6gfx0zqyc0d6jsu6ytvvt4l6ua9evzr8fqksc023v9ypjd98zwc22f2gmsad4e4m2mrjv9yv34lu";

    struct Entropy;

    impl EntropySource for Entropy {
        fn get_secure_random_bytes(&self) -> [u8; 32] {
            let mut bytes = [0; 32];
            thread_rng().fill_bytes(&mut bytes);
            bytes
        }
    }

    pub(crate) fn new_keys() -> Keypair {
        Keypair::new(&Secp256k1::new(), &mut thread_rng())
    }

    pub(crate) fn offer_of(keys: &Keypair, network: Network) -> Offer {
        OfferBuilder::new(keys.public_key())
            .description("coffee".to_string())
            .chain(network.into())
            .build()
            .unwrap()
    }

    fn encode(bytes: &[u8]) -> String {
        let hrp = bitcoin::bech32::Hrp::parse(BECH32_BOLT12_INVOICE_HRP).unwrap();
        bitcoin::bech32::encode::<bitcoin::bech32::NoChecksum>(hrp, bytes).unwrap()
    }

    /// The invoice the owner of `keys` answers a request for `offer` with.
    pub(crate) fn invoice_for(
        offer: &Offer,
        keys: &Keypair,
        network: Network,
        amount_msat: u64,
        payment_hash: [u8; 32],
        created_at: Duration,
    ) -> String {
        let secp = Secp256k1::new();
        let path = BlindedPaymentPath::from_blinded_path_and_payinfo(
            new_keys().public_key(),
            new_keys().public_key(),
            vec![BlindedHop {
                blinded_node_id: new_keys().public_key(),
                encrypted_payload: vec![0; 40],
            }],
            BlindedPayInfo {
                fee_base_msat: 0,
                fee_proportional_millionths: 0,
                cltv_expiry_delta: 144,
                htlc_minimum_msat: 1,
                htlc_maximum_msat: u64::MAX,
                features: BlindedHopFeatures::empty(),
            },
        );
        let invoice = offer
            .request_invoice(
                &ExpandedKey::new([3; 32]),
                Nonce::from_entropy_source(&Entropy),
                &secp,
                PaymentId([4; 32]),
            )
            .unwrap()
            .chain(network.into())
            .unwrap()
            .amount_msats(amount_msat)
            .unwrap()
            .build_and_sign()
            .unwrap()
            .respond_with_no_std(vec![path], PaymentHash(payment_hash), created_at)
            .unwrap()
            .build()
            .unwrap()
            .sign(|message: &UnsignedBolt12Invoice| {
                let digest = Message::from_digest(*message.as_ref().as_digest().as_ref());
                Ok(secp.sign_schnorr_no_aux_rand(&digest, keys))
            })
            .unwrap();
        let mut bytes = Vec::new();
        invoice.write(&mut bytes).unwrap();
        encode(&bytes)
    }

    /// Now, in whole seconds: what an invoice records.
    fn whole_seconds() -> Duration {
        Duration::from_secs(unix_time().as_secs())
    }

    fn refusal(
        invoice: &str,
        offer: &Offer,
        amount_sat: u64,
        network: Network,
        now: Duration,
    ) -> String {
        validate_bolt12_invoice(invoice, &offer.to_string(), amount_sat, network, now)
            .unwrap_err()
            .message()
    }

    #[test]
    fn bolt12_invoice_has_to_answer_the_offer_as_asked() {
        let now = whole_seconds();
        let main = Network::Mainnet;
        let (payee, boltz) = (new_keys(), new_keys());
        let offer = offer_of(&payee, main);
        let invoice = invoice_for(&offer, &payee, main, 50_000_000, [1; 32], now);
        let validate = |amount_sat, network, now| {
            validate_bolt12_invoice(&invoice, &offer.to_string(), amount_sat, network, now)
        };

        validate(50_000, main, now).unwrap();
        validate(50_000, main, now + Duration::from_secs(7_200)).unwrap();

        let of_boltz = offer_of(&boltz, main);
        let of_boltz = invoice_for(&of_boltz, &boltz, main, 50_000_000, [1; 32], now);
        assert_eq!(
            refusal(&of_boltz, &offer, 50_000, main, now),
            "BOLT12 invoice is not for the offer"
        );

        for (msat, requested) in [
            (50_001_000, 50_000),
            (49_999_000, 50_000),
            (50_000_001, 50_000),
            (1, 0),
        ] {
            let other_amount = invoice_for(&offer, &payee, main, msat, [1; 32], now);
            assert_eq!(
                refusal(&other_amount, &offer, requested, main, now),
                format!("BOLT12 invoice amount mismatch: {msat} msat, requested {requested} sat")
            );
        }

        assert_eq!(
            refusal(&invoice, &offer, 50_000, Network::Testnet, now),
            "BOLT12 invoice is not for the network of the swap: Testnet"
        );
        assert_eq!(
            refusal(
                &invoice,
                &offer,
                50_000,
                main,
                now + Duration::from_secs(7_201)
            ),
            "BOLT12 offer or invoice is expired"
        );
    }

    #[test]
    fn bolt12_invoice_for_another_network_of_the_offer_is_refused() {
        let now = whole_seconds();
        let payee = new_keys();
        let offer = OfferBuilder::new(payee.public_key())
            .chain(Network::Mainnet.into())
            .chain(Network::Testnet.into())
            .build()
            .unwrap();
        let testnet = invoice_for(&offer, &payee, Network::Testnet, 1_000_000, [1; 32], now);

        let offer_string = offer.to_string();
        validate_bolt12_invoice(&testnet, &offer_string, 1_000, Network::Testnet, now).unwrap();
        assert_eq!(
            refusal(&testnet, &offer, 1_000, Network::Mainnet, now),
            "BOLT12 invoice is not for the network of the swap: Mainnet"
        );
    }

    #[test]
    fn expired_offer_is_refused() {
        let now = whole_seconds();
        let payee = new_keys();
        let offer = OfferBuilder::new(payee.public_key())
            .absolute_expiry(now + Duration::from_secs(60))
            .build()
            .unwrap();
        let invoice = invoice_for(&offer, &payee, Network::Mainnet, 1_000_000, [1; 32], now);
        let offer_string = offer.to_string();
        let validate =
            |now| validate_bolt12_invoice(&invoice, &offer_string, 1_000, Network::Mainnet, now);

        validate(now).unwrap();
        assert_eq!(
            validate(now + Duration::from_secs(61))
                .unwrap_err()
                .message(),
            "BOLT12 offer or invoice is expired"
        );
    }

    /// The offer inside an invoice: the records of the offer are repeated in
    /// it unchanged.
    fn offer_in(invoice: &str) -> Offer {
        let mut bytes = Vec::new();
        parse_bolt12_invoice(invoice)
            .unwrap()
            .write(&mut bytes)
            .unwrap();
        let big_size = |at: usize| match bytes[at] {
            0xfd => (u64::from(bytes[at + 1]) << 8 | u64::from(bytes[at + 2]), 3),
            0xfe => (
                bytes[at + 1..at + 5]
                    .iter()
                    .fold(0, |value, byte| value << 8 | u64::from(*byte)),
                5,
            ),
            small => (u64::from(small), 1),
        };
        let (mut at, mut offer) = (0, Vec::new());
        while at < bytes.len() {
            let (record, record_size) = big_size(at);
            let (length, length_size) = big_size(at + record_size);
            let end = at + record_size + length_size + length as usize;
            if (1..80).contains(&record) || (1_000_000_000..2_000_000_000).contains(&record) {
                offer.extend_from_slice(&bytes[at..end]);
            }
            at = end;
        }
        Offer::try_from(offer).unwrap()
    }

    #[test]
    fn real_invoices_answer_their_own_offers_only() {
        let (first, second) = (EXAMPLE_INVOICE_1, EXAMPLE_INVOICE_2);
        let (first_offer, second_offer) = (offer_in(first), offer_in(second));
        assert!(first_offer.issuer_signing_pubkey().is_some());
        assert_eq!(
            parse_bolt12_offer(&second_offer.to_string()).unwrap().id(),
            second_offer.id()
        );

        for (invoice, offer, amount_sat) in
            [(first, &first_offer, 10_000), (second, &second_offer, 888)]
        {
            let parsed = parse_bolt12_invoice(invoice).unwrap();
            let network = [Network::Mainnet, Network::Testnet, Network::Regtest]
                .into_iter()
                .find(|network| {
                    let network = bitcoin::Network::from(*network);
                    parsed.chain() == ChainHash::using_genesis_block(network)
                })
                .unwrap();
            validate_bolt12_invoice(
                invoice,
                &offer.to_string(),
                amount_sat,
                network,
                parsed.created_at(),
            )
            .unwrap();
        }
        assert_eq!(
            refusal(
                first,
                &second_offer,
                10_000,
                Network::Mainnet,
                Duration::ZERO
            ),
            "BOLT12 invoice is not for the offer"
        );
    }

    #[test]
    fn test_parse_bolt12_invoice_example_1() {
        let invoice_str = EXAMPLE_INVOICE_1;

        let invoice = parse_bolt12_invoice(invoice_str).unwrap();

        assert_eq!(
            invoice.payment_hash().to_string(),
            "599b19fd140231d3477cf4ea6976109ae902689762ef85a4ede32f4441cfdf39"
        );
        assert_eq!(invoice.amount_msats(), 10_000_000);
    }

    #[test]
    fn test_parse_bolt12_invoice_example_2() {
        let invoice_str = EXAMPLE_INVOICE_2;

        let invoice = parse_bolt12_invoice(invoice_str).unwrap();

        assert_eq!(
            invoice.payment_hash().to_string(),
            "0a0abe91d590e9b1a2c64c2a83677f8ff09e1573e8ba10e3e667aea06b65975a"
        );
        assert_eq!(invoice.amount_msats(), 888_000);
    }
}
