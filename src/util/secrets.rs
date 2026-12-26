//! # Usage Instructions
//!
//! ## Creating SwapMasterKey
//! Use `SwapMasterKey::new` with your wallet mnemonic and passphrase to create a SwapMasterKey.
//! The method will internally derive the BIP85 swap mnemonic from your wallet mnemonic.
//! The SwapMasterKey should then be stored (it can be serialized to JSON) to use for each swap with the `derive_swapkey` method.
//!
//! ## Example
//! ```no_run
//! use boltz_client::util::secrets::SwapMasterKey;
//! use boltz_client::network::Network;
//!
//! // Create SwapMasterKey from wallet mnemonic (BIP85 derivation happens internally)
//! let wallet_mnemonic = "bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon";
//! let swap_master_key = SwapMasterKey::new(wallet_mnemonic, None, Network::Mainnet)?;
//!
//! // Store swap_master_key (can be serialized to JSON)
//! // Later, derive keys for each swap
//! let swap_key = swap_master_key.derive_swapkey(0)?;
//! # Ok::<(), boltz_client::error::Error>(())
//! ```

use std::{fmt, str::FromStr};

use crate::util::invoice::LightningInvoice;
use bip39::Mnemonic;
use bip85_extended;
use bitcoin::bip32::{DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::hashes::{hash160, ripemd160, sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::key::rand::{rngs::OsRng, RngCore};
use bitcoin::secp256k1::{Keypair, Secp256k1};
use elements::secp256k1_zkp::{Keypair as ZKKeyPair, Secp256k1 as ZKSecp256k1};
use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::network::Network;
use crate::swaps::boltz::BoltzApiClientV2;

const MNEMONIC_BIP85_INDEX: u32 = 26589;
const SWAP_KEY_DERIVATION_PATH: &str = "m/44/0/0/0";
const NEXT_INDEX_GAP_LIMIT: u32 = 100;
/// The first index [`SwapMasterKey::derive_swapkey`] cannot derive: swap keys
/// are non-hardened children.
const SWAP_KEY_INDEX_END: u64 = 1 << 31;

/// Swap master key to derive swap keys for all swaps.
///
/// This struct holds the BIP85-derived swap mnemonic and the master private key derived from it.
/// It can be stored (serialized to JSON) and reused to derive individual swap keys without
/// needing to pass the mnemonic and passphrase repeatedly.
///
/// The mnemonic field contains the BIP85-derived swap mnemonic, which can be used for recovery
/// on: <https://boltz.exchange/rescue/external?mode=rescue-key>
///
/// Can also be used to get the root xpubs that can be used with the swap/restore API.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
pub struct SwapMasterKey {
    /// The BIP85-derived swap mnemonic
    pub mnemonic: Mnemonic,
    /// The child xprv derived from the swap mnemonic at the standard derivation path
    pub xprv: Xpriv,
    /// The fingerprint of the root key
    pub fingerprint: Fingerprint,
    /// The network this key is for
    pub network: Network,
}

impl fmt::Debug for SwapMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwapMasterKey")
            .field("fingerprint", &self.fingerprint)
            .field("network", &self.network)
            .finish_non_exhaustive()
    }
}

impl SwapMasterKey {
    /// Creates SwapMasterKey from a wallet mnemonic.
    ///
    /// This method internally derives the BIP85 swap mnemonic from the wallet mnemonic
    /// using BIP85 index `26589`, then creates the SwapMasterKey
    /// from that derived mnemonic.
    ///
    /// The swap mnemonic stored in the returned struct can be used for recovery on:
    /// <https://boltz.exchange/rescue/external?mode=rescue-key>
    ///
    /// # Arguments
    /// * `wallet_mnemonic` - The wallet mnemonic to derive the swap mnemonic from
    /// * `wallet_passphrase` - Optional passphrase for the wallet mnemonic
    /// * `network` - The network (Mainnet, Testnet, or Regtest)
    pub fn new(
        wallet_mnemonic: &str,
        wallet_passphrase: Option<&str>,
        network: Network,
    ) -> Result<SwapMasterKey, Error> {
        let secp = Secp256k1::new();
        let root = Self::derive_root_xpriv(wallet_mnemonic, wallet_passphrase, network)?;
        let swap_mnemonic =
            bip85_extended::mnemonic::to_mnemonic(&secp, &root, 12, MNEMONIC_BIP85_INDEX)?;
        Self::from_mnemonic(&swap_mnemonic.to_string(), None, network)
    }

    /// Creates SwapMasterKey directly from a mnemonic.
    ///
    /// Use this method if you already have the swap mnemonic (e.g., from a previous
    /// SwapMasterKey that was serialized, or if you're restoring from the rescue key).
    ///
    /// The master key is derived from the mnemonic at `m/44/0/0/0`, without
    /// hardening. 26589 is the BIP85 index [`Self::new`] derives the swap
    /// mnemonic with; it is not part of this path.
    ///
    /// # Arguments
    /// * `mnemonic` - The swap mnemonic (12-word BIP39 mnemonic)
    /// * `passphrase` - Optional passphrase for the mnemonic
    /// * `network` - The network (Mainnet, Testnet, or Regtest)
    pub fn from_mnemonic(
        mnemonic: &str,
        passphrase: Option<&str>,
        network: Network,
    ) -> Result<SwapMasterKey, Error> {
        let secp = Secp256k1::new();
        let root = Self::derive_root_xpriv(mnemonic, passphrase, network)?;
        let fingerprint = root.fingerprint(&secp);

        let master_path = DerivationPath::from_str(SWAP_KEY_DERIVATION_PATH)?;
        let xprv = root.derive_priv(&secp, &master_path)?;

        let mnemonic_struct = Mnemonic::from_str(mnemonic)?;

        Ok(SwapMasterKey {
            mnemonic: mnemonic_struct,
            xprv,
            fingerprint,
            network,
        })
    }
    /// Derives a KeyPair for a specific swap index.
    ///
    /// Use a fresh index for every swap key, never one used before: one per
    /// submarine or reverse swap, two for a chain swap (claim and refund).
    /// Bitcoin and Liquid swaps draw from the same sequence, so keep one counter
    /// for both. The counter is the next unused index; persist it before the
    /// swap is requested from Boltz.
    ///
    /// With [`Preimage::from_swap_key`] a reused index repeats the preimage, and
    /// anyone who learned it from the earlier swap (Boltz, the Lightning route,
    /// the chain) can take the new one: reuse loses funds. It also ties the
    /// swaps together at Boltz, and on chain when they are spent by the script
    /// path.
    ///
    /// Without a counter of its own, after a restore or on a new device, the
    /// client continues from [`Self::next_index`].
    ///
    /// # Arguments
    /// * `index` - The swap index (0, 1, 2, etc.)
    ///
    /// # Returns
    /// A `KeyPair` derived from the swap mnemonic at path `m/44/0/0/0/{index}`
    pub fn derive_swapkey(&self, index: u64) -> Result<Keypair, Error> {
        let secp = Secp256k1::new();
        let child_path = DerivationPath::from_str(&format!("m/{index}"))?;
        let child_xprv = self.xprv.derive_priv(&secp, &child_path)?;
        let key_pair = Keypair::from_secret_key(&secp, &child_xprv.private_key);
        Ok(key_pair)
    }

    /// Derives a ZKKeyPair for Liquid swaps at a specific swap index.
    ///
    /// Same key as [`Self::derive_swapkey`] at the same index, under the same
    /// rule: a fresh index for every swap key, drawn from the one sequence that
    /// Bitcoin and Liquid swaps share. Without a counter of its own, the client
    /// continues from [`Self::next_index`].
    ///
    /// # Arguments
    /// * `index` - The swap index (0, 1, 2, etc.)
    ///
    /// # Returns
    /// A `ZKKeyPair` derived from the swap mnemonic at path `m/44/0/0/0/{index}`
    pub fn derive_liquid_swapkey(&self, index: u64) -> Result<ZKKeyPair, Error> {
        let keypair = self.derive_swapkey(index)?;
        let secp = ZKSecp256k1::new();
        let zk_keypair = ZKKeyPair::from_seckey_slice(&secp, &keypair.secret_bytes())?;
        Ok(zk_keypair)
    }

    /// Gets the master extended public key (xpub) derived from the master private key.
    ///
    /// This xpub can be used with the swap/restore API to enable key recovery.
    ///
    /// # Returns
    /// The master extended public key
    pub fn get_master_xpub(&self) -> Xpub {
        let secp = Secp256k1::new();
        Xpub::from_priv(&secp, &self.xprv)
    }

    /// The first swap index after every index Boltz's scan finds a swap for
    /// with this key: the highest such index plus one, or 0 when it finds none.
    ///
    /// For a client without a counter of its own: after a restore, or on a new
    /// device once the old one no longer makes swaps. Not for an active device,
    /// whose own counter is the source of truth, and not for two devices making
    /// swaps at once, which can be handed the same index.
    ///
    /// It trusts Boltz's answer both ways. Too low, an index already used is
    /// handed out again, and with [`Preimage::from_swap_key`] it repeats a
    /// preimage Boltz may know. Too high, the next swaps sit past a run of
    /// unused indices that a later restore may not scan across.
    ///
    /// Asks Boltz's `swap/restore/index` endpoint for the xpub of
    /// [`Self::get_master_xpub`], with derivation path `"m"` and a gap limit of
    /// 100. Boltz scans the indices in blocks of the gap limit and stops at the
    /// first block without a swap, so a run of 100 or more unused indices can
    /// hide every index after it. An index used only on this side, for a swap
    /// Boltz never created, is not counted either.
    ///
    /// Fails if Boltz cannot be reached, answers with a negative index other
    /// than -1, or with an index whose successor [`Self::derive_swapkey`] cannot
    /// derive (2^31 - 1 or more).
    pub async fn next_index(&self, boltz: &BoltzApiClientV2) -> Result<u64, Error> {
        let response = boltz
            .post_swap_restore_index(
                &self.get_master_xpub().to_string(),
                Some("m".to_string()),
                Some(NEXT_INDEX_GAP_LIMIT),
            )
            .await?;
        let next = match response.index {
            -1 => Some(0),
            index => u64::try_from(index)
                .ok()
                .map(|index| index + 1)
                .filter(|next| *next < SWAP_KEY_INDEX_END),
        };
        next.ok_or_else(|| {
            Error::Protocol(format!(
                "Boltz returned an invalid swap key index: {}",
                response.index
            ))
        })
    }

    fn derive_root_xpriv(
        mnemonic: &str,
        passphrase: Option<&str>,
        network: Network,
    ) -> Result<Xpriv, Error> {
        let mnemonic_struct = Mnemonic::from_str(mnemonic)?;
        let seed = mnemonic_struct.to_seed(passphrase.unwrap_or(""));
        let root = Xpriv::new_master(bitcoin::Network::from(network), &seed)?;
        Ok(root)
    }
}

/// For Liquid keys, first create a KeyPair from SwapMasterKey and then convert it to ZKKeyPair
/// let swap_master_key = SwapMasterKey::new(wallet_mnemonic, None, Network::Mainnet)?;
/// let keypair = swap_master_key.derive_swapkey(1)?;
/// let zk_keypair = ZKKeyPair::from_seckey_slice(&ZKSecp256k1::new(), &keypair.secret_bytes())?;
/// Internally used rng to generate secure 32 byte preimages
pub(crate) fn rng_32b() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

/// Helper to work with Preimage & Hashes required for swap scripts.
#[derive(Serialize, Deserialize, Clone, Eq, PartialEq)]
pub struct Preimage {
    pub bytes: Option<[u8; 32]>,
    pub sha256: sha256::Hash,
    pub hash160: hash160::Hash,
}

impl fmt::Debug for Preimage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Preimage")
            .field("has_bytes", &self.bytes.is_some())
            .field("sha256", &self.sha256)
            .field("hash160", &self.hash160)
            .finish()
    }
}

impl FromStr for Preimage {
    type Err = Error;

    /// Creates a struct from a preimage string.
    fn from_str(preimage: &str) -> Result<Self, Self::Err> {
        Self::from_vec(Vec::from_hex(preimage)?)
    }
}

impl Default for Preimage {
    fn default() -> Self {
        Preimage::random()
    }
}

impl Preimage {
    /// Creates a new random preimage
    /// RECOMMENDED NOT TO USE THIS FUNCTION
    /// USE FROM_SWAP_KEY INSTEAD
    pub fn random() -> Preimage {
        let preimage = rng_32b();
        let sha256 = sha256::Hash::hash(&preimage);
        let hash160 = hash160::Hash::hash(&preimage);

        Preimage {
            sha256,
            hash160,
            bytes: Some(preimage),
        }
    }

    /// Creates a struct from a preimage vector.
    pub fn from_vec(preimage: Vec<u8>) -> Result<Preimage, Error> {
        // Ensure the decoded bytes are exactly 32 bytes long
        let preimage: [u8; 32] = preimage
            .try_into()
            .map_err(|_| Error::Protocol("Decoded Preimage input is not 32 bytes".to_string()))?;
        let sha256 = sha256::Hash::hash(&preimage);
        let hash160 = hash160::Hash::hash(&preimage);
        Ok(Preimage {
            sha256,
            hash160,
            bytes: Some(preimage),
        })
    }

    /// Creates a Preimage struct without a value and only a hash
    /// Used only in submarine swaps where we do not know the preimage, only the hash
    pub fn from_sha256_str(preimage_sha256: &str) -> Result<Preimage, Error> {
        Self::from_sha256_vec(Vec::from_hex(preimage_sha256)?)
    }

    /// Creates a Preimage struct without a value and only a hash
    /// Used only in submarine swaps where we do not know the preimage, only the hash
    pub fn from_sha256_vec(preimage_sha256: Vec<u8>) -> Result<Preimage, Error> {
        let sha256 = sha256::Hash::from_slice(preimage_sha256.as_slice())?;
        let hash160 = Self::hash160_from_sha256(&sha256)?;
        // will never fail as long as sha256 is a valid sha256::Hash
        Ok(Preimage {
            sha256,
            hash160,
            bytes: None,
        })
    }

    /// Derives `RIPEMD160(SHA256(preimage))` from `SHA256(preimage)`.
    /// This is the same computation used when only the preimage hash (and not the
    /// preimage itself) is known, e.g. for chain and reverse swap validation.
    pub fn hash160_from_sha256(sha256: &sha256::Hash) -> Result<hash160::Hash, Error> {
        Ok(hash160::Hash::from_slice(
            ripemd160::Hash::hash(sha256.as_byte_array()).as_byte_array(),
        )?)
    }

    /// Extracts the preimage sha256 hash from a lightning invoice
    /// Creates a Preimage struct without a value and only a hash
    /// (BOLT11 or BOLT12).
    pub fn from_invoice_str(invoice_str: &str) -> Result<Preimage, Error> {
        let invoice = LightningInvoice::from_str(invoice_str)?;
        Preimage::from_sha256_str(&invoice.payment_hash())
    }

    /// Converts the preimage value bytes to String
    pub fn to_string(&self) -> Option<String> {
        self.bytes.map(|res| res.to_lower_hex_string())
    }

    /// Creates a Preimage from a KeyPair's private key hash
    /// sha256(privateKey(index))
    /// RECOMMENDED TO ENSURE SWAPS CAN BE RESTORED MORE EASILY
    pub fn from_swap_key(keypair: &Keypair) -> Preimage {
        let private_key_bytes = keypair.secret_key().secret_bytes();
        let preimage = sha256::Hash::hash(&private_key_bytes);
        let preimage_bytes: [u8; 32] = *preimage.as_byte_array();
        let sha256 = sha256::Hash::hash(&preimage_bytes);
        let hash160 = hash160::Hash::hash(&preimage_bytes);

        Preimage {
            bytes: Some(preimage_bytes),
            sha256,
            hash160,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[macros::test_all]
    fn test_derivation() {
        let mnemonic: &str = "bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon";
        let index = 0_u64; // 0
        let swap_master_key =
            SwapMasterKey::from_mnemonic(mnemonic, None, Network::Mainnet).unwrap();
        let keypair = swap_master_key.derive_swapkey(index).unwrap();
        let secp = ZKSecp256k1::new();
        let zk_keypair = ZKKeyPair::from_seckey_slice(&secp, &keypair.secret_bytes()).unwrap();
        assert_eq!(keypair.public_key(), zk_keypair.public_key());
    }

    #[macros::test_all]
    fn test_preimage_from_str() {
        let preimage = Preimage::random();
        assert_eq!(
            Preimage::from_str(&hex::encode(preimage.bytes.unwrap()).to_string()).unwrap(),
            preimage
        );
    }

    #[macros::test_all]
    fn test_preimage_from_vec() {
        let preimage = Preimage::random();
        assert_eq!(
            Preimage::from_vec(Vec::from(preimage.bytes.unwrap())).unwrap(),
            preimage
        );
    }

    #[macros::test_all]
    fn test_preimage_from_vec_invalid_length() {
        let mut bytes = [0u8; 33];
        OsRng.fill_bytes(&mut bytes);
        assert_eq!(
            Preimage::from_vec(Vec::from(bytes))
                .err()
                .unwrap()
                .message(),
            "Decoded Preimage input is not 32 bytes".to_string()
        );
    }

    #[test]
    fn secret_debug_output_is_redacted() {
        let mnemonic = "bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon";
        let swap_master_key =
            SwapMasterKey::from_mnemonic(mnemonic, None, Network::Mainnet).unwrap();
        let master_debug = format!("{swap_master_key:?}");
        assert!(!master_debug.contains(&swap_master_key.mnemonic.to_string()));
        assert!(!master_debug.contains(&swap_master_key.xprv.to_string()));

        let preimage = Preimage::from_vec([7; 32].to_vec()).unwrap();
        assert!(!format!("{preimage:?}").contains(&preimage.to_string().unwrap()));
    }

    #[macros::test_all]
    fn test_preimage_from_sha256_str() {
        let preimage = Preimage::random();
        let compare = Preimage::from_sha256_str(preimage.sha256.to_string().as_str()).unwrap();

        assert_eq!(compare.bytes, None);
        assert_eq!(compare.sha256, preimage.sha256);
        assert_eq!(compare.hash160, preimage.hash160);
    }

    #[macros::test_all]
    fn test_preimage_from_sha256_vec() {
        let preimage = Preimage::random();
        let compare = Preimage::from_sha256_vec(preimage.sha256.to_byte_array().to_vec()).unwrap();

        assert_eq!(compare.bytes, None);
        assert_eq!(compare.sha256, preimage.sha256);
        assert_eq!(compare.hash160, preimage.hash160);
    }

    #[macros::test_all]
    fn test_swap_master_key() -> Result<(), Error> {
        let wallet_mnemonic = "bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon";
        let wallet_passphrase = None;
        let network = Network::Mainnet;

        let swap_master_key = SwapMasterKey::new(wallet_mnemonic, wallet_passphrase, network)?;

        assert_eq!(
            swap_master_key.mnemonic.to_string(),
            "velvet engage shaft effort clarify annual protect client only surround sock gain"
                .to_string(),
            "BIP85 extended method should produce the same mnemonic as raw derivation"
        );

        assert_eq!(
            swap_master_key.xprv.to_string(),
            "xprvA2Cw2wgWLdz9ppAYGVYpfVT6zjdVpQg9MPh9vuFQj3CMDguEv1reAdHiaSPyjqmk7sb7BA9X8T29snJGMtLBWKmATtdPaQijCbc5bbViDsH",
            "xpriv should match expected value"
        );

        let master_xpub = swap_master_key.get_master_xpub();
        assert_eq!(
            master_xpub.to_string(),
            "xpub6FCHSTDQB1YT3JF1NX5q2dPqYmTzDsPzicckjHf2HNjL6VEPTZAtiRcCRixiSpfKinRfWGFQ5b1yw74jzsBd1hkm25864ZpH8uND7rjKjiV",
            "xpub should match expected value"
        );

        let swap_key_at_index_0 = swap_master_key.derive_swapkey(0)?;

        let xprv_str = "xprvA44z2P7u7pXcG23soQ32XV9jUgbnQukETR1sNT2HKu681zaNU7iPEo3qQ6tMrAzNK8kQmFqEqFURCxXEZpEuVLK4KdXH8atNQpxrqYGjq17";
        let swap_xprv = Xpriv::from_str(xprv_str)?;
        let secp = Secp256k1::new();

        let keypair_from_xprv = Keypair::from_secret_key(&secp, &swap_xprv.private_key);

        assert_eq!(
            swap_key_at_index_0.public_key(),
            keypair_from_xprv.public_key(),
            "Swap key at index 0 should match KeyPair derived from xprv"
        );
        assert_eq!(
            swap_key_at_index_0.secret_key(),
            keypair_from_xprv.secret_key(),
            "Swap key secret at index 0 should match KeyPair secret derived from xprv"
        );

        let preimage = Preimage::from_swap_key(&swap_key_at_index_0);
        assert_eq!(
            preimage.bytes.unwrap().to_lower_hex_string(),
            "f19d42c70bf00267b6c5dcfe6e1094386f8c72389f1ced91e0132d1502bbd244".to_string(),
        );

        Ok(())
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    mod next_index {
        use super::*;
        use crate::swaps::swap::tests::mock_boltz::MockBoltz;

        fn swap_master_key() -> SwapMasterKey {
            let mnemonic = "bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon bacon";
            SwapMasterKey::new(mnemonic, None, Network::Mainnet).unwrap()
        }

        async fn next_index_when_boltz_answers(index: i64) -> Result<u64, Error> {
            let key = swap_master_key();
            let boltz = MockBoltz::answering(move |_, _, _| {
                serde_json::json!({ "index": index }).to_string()
            });
            let next = key.next_index(&boltz.client).await;

            let requests = boltz.requests();
            assert_eq!(requests.len(), 1, "{requests:?}");
            let body = requests[0]
                .strip_prefix("POST /swap/restore/index ")
                .unwrap_or_else(|| panic!("{requests:?}"));
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(body).unwrap(),
                serde_json::json!({
                    "xpub": key.get_master_xpub().to_string(),
                    "derivationPath": "m",
                    "gapLimit": 100,
                })
            );
            next
        }

        #[macros::async_test]
        async fn next_index_is_zero_when_boltz_knows_no_swap() {
            assert_eq!(next_index_when_boltz_answers(-1).await.unwrap(), 0);
        }

        #[macros::async_test]
        async fn next_index_follows_the_highest_index_boltz_has_seen() {
            assert_eq!(next_index_when_boltz_answers(41).await.unwrap(), 42);
            assert_eq!(next_index_when_boltz_answers(0).await.unwrap(), 1);
            let last = next_index_when_boltz_answers((1 << 31) - 2).await.unwrap();
            assert_eq!(last, (1 << 31) - 1);
            swap_master_key().derive_swapkey(last).unwrap();
        }

        #[macros::async_test]
        async fn next_index_refuses_an_index_it_cannot_continue_from() {
            for index in [-2, i64::MIN, (1 << 31) - 1, 1 << 31, i64::MAX] {
                let error = next_index_when_boltz_answers(index).await.unwrap_err();
                assert_eq!(
                    error.message(),
                    format!("Boltz returned an invalid swap key index: {index}")
                );
            }
        }
    }
}
