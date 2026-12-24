use std::fmt::{Display, Formatter};

use secp256k1_musig::musig;
use secp256k1_musig::scalar;
use serde_json::Value;

/// The Global Error enum. Encodes all possible internal library errors
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    #[cfg(feature = "electrum")]
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    Electrum(electrum_client::Error),
    #[cfg(feature = "esplora")]
    Esplora(String),
    Hex(String),
    Protocol(String),
    LockupNotConfirmed,
    LockupNotVisible,
    LockupSpent,
    LockupTimeoutReached,
    /// The lockup Boltz funded holds less than the amount passed to
    /// `verify_server_lockup`. `server_lockup` of a restored swap, which
    /// trusts Boltz for the amount, never returns it. Nothing was signed and
    /// the preimage was not revealed. `txid` and `vout` name the output that
    /// was read, the largest one that could be the lockup, and `amount_sat`
    /// is what it holds: with `swap_id` that is what Boltz needs to check
    /// the shortfall. `swap_id` is empty where the caller gave none.
    ///
    /// It describes the address when it was read. Anyone can send to the
    /// address, so the output named is not always Boltz's, and a lockup that
    /// arrives later changes the answer: reading again is harmless, and
    /// `unspent_outputs` of the swap lists everything at the address.
    LockupUnderfunded {
        swap_id: String,
        txid: String,
        vout: u32,
        amount_sat: u64,
        expected_sat: u64,
    },
    /// A cooperative claim failed after its request, which carries the
    /// preimage, was sent to Boltz, or may have been: a transport error once
    /// the request went out counts too. Boltz can use the preimage (settle the
    /// invoice of a reverse swap, claim the user's lockup of a chain swap), so
    /// the claim has to go through before the lockup timeout. A claim with
    /// `TransactionOptions::with_cooperative(false)` spends the script path
    /// without Boltz. Holds the error that ended the cooperative claim.
    PreimageSent(Box<Error>),
    Key(bitcoin::key::ParsePublicKeyError),
    Address(String),
    Sighash(bitcoin::sighash::TaprootError),
    ElSighash(elements::sighash::Error),
    Secp(bitcoin::secp256k1::Error),
    HTTP(String),
    JSON(serde_json::Error),
    IO(std::io::Error),
    Bolt11(lightning_invoice::ParseOrSemanticError),
    LiquidEncode(elements::encode::Error),
    BitcoinEncode(bitcoin::consensus::encode::Error),
    Blind(String),
    ConfidentialTx(elements::ConfidentialTxOutError),
    BIP32(bitcoin::bip32::Error),
    BIP39(bip39::Error),
    BIP85(bip85_extended::Error),
    Hash(bitcoin::hashes::FromSliceError),
    Locktime(String),
    Url(url::ParseError),
    #[cfg(feature = "ws")]
    WebSocket(Box<tokio_tungstenite_wasm::Error>),
    Taproot(String),
    Musig2(String),
    Lnurl(LnurlError),
    Generic(String),
    HTTPStatusNotSuccess(reqwest::StatusCode, Value),
}

/// Why an LNURL request or the invoice it returned was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LnurlError {
    /// The URL, its callback or a redirect uses neither `https` nor `http` to
    /// an onion address.
    InsecureUrl,
    /// The URL, its callback or a redirect names `localhost` or a loopback,
    /// private, link-local, shared or unspecified IP address.
    LocalAddress,
    /// The invoice has a plain description instead of the hash of the
    /// metadata (LUD-06).
    DescriptionHashMissing,
    /// The invoice's description hash is not the hash of the metadata.
    DescriptionHashMismatch,
    /// The invoice is not for the amount requested. `invoice_msats` is `None`
    /// for an invoice without an amount.
    AmountMismatch {
        requested_msats: u64,
        invoice_msats: Option<u64>,
    },
    /// The invoice is for another network.
    WrongNetwork {
        expected: bitcoin::Network,
        invoice: bitcoin::Network,
    },
    /// The invoice is expired.
    InvoiceExpired,
}

fn network_name(network: bitcoin::Network) -> String {
    match network {
        bitcoin::Network::Bitcoin => "mainnet".to_string(),
        other => other.to_string(),
    }
}

impl Display for LnurlError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            LnurlError::InsecureUrl => f.write_str(
                "This LNURL is not secure: it has to use https, or http to an onion address",
            ),
            LnurlError::LocalAddress => {
                f.write_str("This LNURL points to a local or private network address")
            }
            LnurlError::DescriptionHashMissing => f.write_str(
                "This Lightning address returned an invoice that doesn't follow LNURL (LUD-06): \
                 its description is not the hash of the payment details",
            ),
            LnurlError::DescriptionHashMismatch => f.write_str(
                "This Lightning address returned an invoice for other payment details than it \
                 announced (LUD-06 description hash mismatch)",
            ),
            LnurlError::AmountMismatch {
                requested_msats,
                invoice_msats: Some(invoice_msats),
            } => write!(
                f,
                "This Lightning address returned an invoice for {invoice_msats} msat instead of \
                 the {requested_msats} msat requested"
            ),
            LnurlError::AmountMismatch {
                requested_msats,
                invoice_msats: None,
            } => write!(
                f,
                "This Lightning address returned an invoice without an amount instead of the \
                 {requested_msats} msat requested"
            ),
            LnurlError::WrongNetwork { expected, invoice } => write!(
                f,
                "This Lightning address returned an invoice for {} instead of {}",
                network_name(*invoice),
                network_name(*expected)
            ),
            LnurlError::InvoiceExpired => {
                f.write_str("This Lightning address returned an expired invoice")
            }
        }
    }
}

impl From<LnurlError> for Error {
    fn from(value: LnurlError) -> Self {
        Self::Lnurl(value)
    }
}

#[cfg(feature = "electrum")]
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
impl From<electrum_client::Error> for Error {
    fn from(value: electrum_client::Error) -> Self {
        Self::Electrum(value)
    }
}

impl From<bitcoin::hex::HexToBytesError> for Error {
    fn from(value: bitcoin::hex::HexToBytesError) -> Self {
        Self::Hex(value.to_string())
    }
}

impl From<bitcoin::key::ParsePublicKeyError> for Error {
    fn from(value: bitcoin::key::ParsePublicKeyError) -> Self {
        Self::Key(value)
    }
}

impl From<bitcoin::hex::HexToArrayError> for Error {
    fn from(value: bitcoin::hex::HexToArrayError) -> Self {
        Self::Hex(value.to_string())
    }
}

impl From<hex::FromHexError> for Error {
    fn from(value: hex::FromHexError) -> Self {
        Self::Hex(value.to_string())
    }
}

impl From<bitcoin::address::ParseError> for Error {
    fn from(value: bitcoin::address::ParseError) -> Self {
        Self::Address(value.to_string())
    }
}

impl From<elements::address::AddressError> for Error {
    fn from(value: elements::address::AddressError) -> Self {
        Self::Address(value.to_string())
    }
}

impl From<elements::sighash::Error> for Error {
    fn from(value: elements::sighash::Error) -> Self {
        Self::ElSighash(value)
    }
}

impl From<bitcoin::sighash::TaprootError> for Error {
    fn from(value: bitcoin::sighash::TaprootError) -> Self {
        Self::Sighash(value)
    }
}

impl From<bitcoin::secp256k1::Error> for Error {
    fn from(value: bitcoin::secp256k1::Error) -> Self {
        Self::Secp(value)
    }
}

impl From<reqwest::Error> for Error {
    fn from(value: reqwest::Error) -> Self {
        Self::HTTP(value.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Self::JSON(value)
    }
}

impl From<std::io::Error> for Error {
    fn from(value: std::io::Error) -> Self {
        Self::IO(value)
    }
}

impl From<lightning_invoice::ParseOrSemanticError> for Error {
    fn from(value: lightning_invoice::ParseOrSemanticError) -> Self {
        Self::Bolt11(value)
    }
}

impl From<elements::hex::DecodeVariableLengthBytesError> for Error {
    fn from(value: elements::hex::DecodeVariableLengthBytesError) -> Self {
        Self::Hex(value.to_string())
    }
}

impl From<elements::hex::DecodeFixedLengthBytesError> for Error {
    fn from(value: elements::hex::DecodeFixedLengthBytesError) -> Self {
        Self::Hex(value.to_string())
    }
}

impl From<elements::encode::Error> for Error {
    fn from(value: elements::encode::Error) -> Self {
        Self::LiquidEncode(value)
    }
}

impl From<elements::BlindError> for Error {
    fn from(value: elements::BlindError) -> Self {
        Self::Blind(value.to_string())
    }
}

impl From<elements::UnblindError> for Error {
    fn from(value: elements::UnblindError) -> Self {
        Self::Blind(value.to_string())
    }
}

impl From<elements::ConfidentialTxOutError> for Error {
    fn from(value: elements::ConfidentialTxOutError) -> Self {
        Self::ConfidentialTx(value)
    }
}

impl From<bitcoin::bip32::Error> for Error {
    fn from(value: bitcoin::bip32::Error) -> Self {
        Self::BIP32(value)
    }
}

impl From<bitcoin::hashes::FromSliceError> for Error {
    fn from(value: bitcoin::hashes::FromSliceError) -> Self {
        Self::Hash(value)
    }
}

impl From<bip39::Error> for Error {
    fn from(value: bip39::Error) -> Self {
        Self::BIP39(value)
    }
}

impl From<bip85_extended::Error> for Error {
    fn from(value: bip85_extended::Error) -> Self {
        Self::BIP85(value)
    }
}

impl From<bitcoin::absolute::ConversionError> for Error {
    fn from(value: bitcoin::absolute::ConversionError) -> Self {
        Self::Locktime(value.to_string())
    }
}

impl From<elements::locktime::Error> for Error {
    fn from(value: elements::locktime::Error) -> Self {
        Self::Locktime(value.to_string())
    }
}

impl From<url::ParseError> for Error {
    fn from(value: url::ParseError) -> Self {
        Self::Url(value)
    }
}

#[cfg(feature = "ws")]
impl From<tokio_tungstenite_wasm::Error> for Error {
    fn from(value: tokio_tungstenite_wasm::Error) -> Self {
        Self::WebSocket(value.into())
    }
}

impl From<bitcoin::taproot::TaprootError> for Error {
    fn from(value: bitcoin::taproot::TaprootError) -> Self {
        Self::Taproot(value.to_string())
    }
}

impl From<elements::taproot::TaprootError> for Error {
    fn from(value: elements::taproot::TaprootError) -> Self {
        Self::Taproot(value.to_string())
    }
}

impl From<elements::taproot::TaprootBuilderError> for Error {
    fn from(value: elements::taproot::TaprootBuilderError) -> Self {
        Self::Taproot(value.to_string())
    }
}

impl From<bitcoin::taproot::TaprootBuilderError> for Error {
    fn from(value: bitcoin::taproot::TaprootBuilderError) -> Self {
        Self::Taproot(value.to_string())
    }
}

impl From<bitcoin::consensus::encode::Error> for Error {
    fn from(value: bitcoin::consensus::encode::Error) -> Self {
        Self::BitcoinEncode(value)
    }
}

impl From<musig::InvalidTweakErr> for Error {
    fn from(value: musig::InvalidTweakErr) -> Self {
        Self::Musig2(value.to_string())
    }
}

impl From<scalar::OutOfRangeError> for Error {
    fn from(value: scalar::OutOfRangeError) -> Self {
        Self::Musig2(value.to_string())
    }
}

impl From<musig::ParseError> for Error {
    fn from(value: musig::ParseError) -> Self {
        Self::Musig2(value.to_string())
    }
}

impl Error {
    // Returns the name of the enum variant as a string
    pub fn name(&self) -> String {
        match self {
            #[cfg(feature = "electrum")]
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            Error::Electrum(_) => "Electrum",
            #[cfg(feature = "esplora")]
            Error::Esplora(_) => "Esplora",
            Error::Hex(_) => "Hex",
            Error::LockupNotConfirmed => "LockupNotConfirmed",
            Error::LockupNotVisible => "LockupNotVisible",
            Error::LockupSpent => "LockupSpent",
            Error::LockupTimeoutReached => "LockupTimeoutReached",
            Error::LockupUnderfunded { .. } => "LockupUnderfunded",
            Error::PreimageSent(_) => "PreimageSent",
            Error::Protocol(_) => "Protocol",
            Error::Key(_) => "Key",
            Error::Address(_) => "Address",
            Error::Sighash(_) => "Sighash",
            Error::ElSighash(_) => "Elements-Sighash",
            Error::Secp(_) => "Secp",
            Error::HTTP(_) => "HTTP",
            Error::JSON(_) => "JSON",
            Error::IO(_) => "IO",
            Error::Bolt11(_) => "Bolt11",
            Error::LiquidEncode(_) => "LiquidEncode",
            Error::BitcoinEncode(_) => "BitcoinEncode",
            Error::Blind(_) => "Blind",
            Error::ConfidentialTx(_) => "ConfidentialTx",
            Error::BIP32(_) => "BIP32",
            Error::BIP39(_) => "BIP39",
            Error::BIP85(_) => "BIP85",
            Error::Hash(_) => "Hash",
            Error::Locktime(_) => "Locktime",
            Error::Url(_) => "Url",
            #[cfg(feature = "ws")]
            Error::WebSocket(_) => "WebSocket",
            Error::Taproot(_) => "Taproot",
            Error::Musig2(_) => "Musig2",
            Error::Lnurl(_) => "Lnurl",
            Error::Generic(_) => "Generic",
            Error::HTTPStatusNotSuccess(_, _) => "HTTPStatusNotSuccess",
        }
        .to_string()
    }

    // Returns the error message as a string
    pub fn message(&self) -> String {
        match self {
            #[cfg(feature = "electrum")]
            #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
            Error::Electrum(e) => e.to_string(),
            #[cfg(feature = "esplora")]
            Error::Esplora(e) => e.clone(),
            Error::Hex(e) => e.clone(),
            Error::LockupNotConfirmed => "Lockup output is not confirmed".into(),
            Error::LockupNotVisible => {
                "Lockup output is not yet visible to the chain client".into()
            }
            Error::LockupSpent => "Lockup output is already spent".into(),
            Error::LockupTimeoutReached => "Lockup timeout has been reached".into(),
            Error::LockupUnderfunded {
                swap_id,
                txid,
                vout,
                amount_sat,
                expected_sat,
            } => {
                let swap = match swap_id.is_empty() {
                    true => String::new(),
                    false => format!("swap {swap_id}, "),
                };
                format!(
                    "Lockup amount is below the expected amount: {swap}output {txid}:{vout} holds {amount_sat} sat, expected at least {expected_sat} sat"
                )
            }
            Error::PreimageSent(e) => format!(
                "The cooperative claim failed after the preimage was sent to Boltz: {}",
                e.message()
            ),
            Error::Protocol(e) => e.clone(),
            Error::Key(e) => e.to_string(),
            Error::Address(e) => e.clone(),
            Error::Sighash(e) => e.to_string(),
            Error::ElSighash(e) => e.to_string(),
            Error::Secp(e) => e.to_string(),
            Error::HTTP(e) => e.to_string(),
            Error::JSON(e) => e.to_string(),
            Error::IO(e) => e.to_string(),
            Error::Bolt11(e) => e.to_string(),
            Error::LiquidEncode(e) => e.to_string(),
            Error::BitcoinEncode(e) => e.to_string(),
            Error::Blind(e) => e.clone(),
            Error::ConfidentialTx(e) => e.to_string(),
            Error::BIP32(e) => e.to_string(),
            Error::BIP39(e) => e.to_string(),
            Error::BIP85(e) => e.to_string(),
            Error::Hash(e) => e.to_string(),
            Error::Locktime(e) => e.clone(),
            Error::Url(e) => e.to_string(),
            #[cfg(feature = "ws")]
            Error::WebSocket(e) => e.to_string(),
            Error::Taproot(e) => e.clone(),
            Error::Musig2(e) => e.clone(),
            Error::Lnurl(e) => e.to_string(),
            Error::Generic(e) => e.clone(),
            Error::HTTPStatusNotSuccess(status, body) => {
                format!("HTTP Status Not Success: {status}, {body}")
            }
        }
    }
}

impl Error {
    /// Marks `error`, which ended a cooperative claim after its request went
    /// to Boltz, as [`Error::PreimageSent`].
    pub(crate) fn preimage_sent(error: Error) -> Self {
        match error {
            Error::PreimageSent(_) => error,
            error => Error::PreimageSent(Box::new(error)),
        }
    }

    /// Names the swap in an [`Error::LockupUnderfunded`] that has none yet.
    pub(crate) fn for_swap(self, id: &str) -> Self {
        match self {
            Error::LockupUnderfunded {
                swap_id,
                txid,
                vout,
                amount_sat,
                expected_sat,
            } if swap_id.is_empty() => Error::LockupUnderfunded {
                swap_id: id.to_string(),
                txid,
                vout,
                amount_sat,
                expected_sat,
            },
            other => other,
        }
    }

    #[cfg(test)]
    pub(crate) fn preimage_sent_cause(&self) -> &Error {
        match self {
            Error::PreimageSent(cause) => cause,
            other => panic!("expected PreimageSent, got {other:?}"),
        }
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn underfunded_lockup_names_the_swap_and_the_output() {
        let unnamed = || Error::LockupUnderfunded {
            swap_id: String::new(),
            txid: "ab".repeat(32),
            vout: 1,
            amount_sat: 24_000,
            expected_sat: 25_000,
        };
        assert_eq!(unnamed().name(), "LockupUnderfunded");

        let named = unnamed().for_swap("swap1");
        assert_eq!(
            named.message(),
            format!(
                "Lockup amount is below the expected amount: swap swap1, output {}:1 holds 24000 sat, expected at least 25000 sat",
                "ab".repeat(32)
            )
        );
        let kept = named.for_swap("swap2");
        assert!(matches!(&kept, Error::LockupUnderfunded { swap_id, .. } if swap_id == "swap1"));

        assert!(matches!(
            Error::LockupSpent.for_swap("swap1"),
            Error::LockupSpent
        ));
    }

    #[test]
    fn preimage_sent_keeps_the_cause_and_is_not_wrapped_twice() {
        let error = Error::preimage_sent(Error::HTTP("connection reset".to_string()));
        assert_eq!(error.name(), "PreimageSent");
        assert_eq!(
            error.message(),
            "The cooperative claim failed after the preimage was sent to Boltz: connection reset"
        );
        let again = Error::preimage_sent(error);
        assert!(matches!(again.preimage_sent_cause(), Error::HTTP(_)));
    }
}
