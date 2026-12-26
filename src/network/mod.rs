use core::fmt;
use std::str::FromStr;

use crate::error::Error;
use elements::{AddressParams, AssetId};

#[cfg(feature = "electrum")]
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub mod electrum;

#[cfg(feature = "esplora")]
pub mod esplora;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    Bitcoin(BitcoinChain),
    Liquid(LiquidChain),
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Chain::Bitcoin(_) => write!(f, "BTC"),
            Chain::Liquid(_) => write!(f, "L-BTC"),
        }
    }
}

impl From<BitcoinChain> for Chain {
    fn from(value: BitcoinChain) -> Self {
        Chain::Bitcoin(value)
    }
}

impl From<LiquidChain> for Chain {
    fn from(value: LiquidChain) -> Self {
        Chain::Liquid(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitcoinChain {
    Bitcoin,
    BitcoinTestnet,
    BitcoinRegtest,
}

impl From<BitcoinChain> for bitcoin::Network {
    fn from(value: BitcoinChain) -> Self {
        match value {
            BitcoinChain::Bitcoin => Self::Bitcoin,
            BitcoinChain::BitcoinTestnet => Self::Testnet,
            BitcoinChain::BitcoinRegtest => Self::Regtest,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiquidChain {
    Liquid,
    LiquidTestnet,
    LiquidRegtest,
}

const ASSET_ID_REGTEST: &str = "5ac9f65c0efcc4775e0baec4ec03abdde22473cd3cf33c0419ca290e0751b225";
const ASSET_ID_TESTNET: &str = "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49";

impl LiquidChain {
    pub fn bitcoin(self) -> AssetId {
        match self {
            LiquidChain::Liquid => AssetId::LIQUID_BTC,
            LiquidChain::LiquidTestnet => AssetId::from_str(ASSET_ID_TESTNET).unwrap(),
            LiquidChain::LiquidRegtest => AssetId::from_str(ASSET_ID_REGTEST).unwrap(),
        }
    }
}

impl From<LiquidChain> for &'static AddressParams {
    fn from(value: LiquidChain) -> Self {
        match value {
            LiquidChain::Liquid => &AddressParams::LIQUID,
            LiquidChain::LiquidTestnet => &AddressParams::LIQUID_TESTNET,
            LiquidChain::LiquidRegtest => &AddressParams::ELEMENTS,
        }
    }
}

#[derive(serde::Deserialize, serde::Serialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Testnet,
    Regtest,
}

impl From<Network> for BitcoinChain {
    fn from(value: Network) -> Self {
        match value {
            Network::Mainnet => BitcoinChain::Bitcoin,
            Network::Testnet => BitcoinChain::BitcoinTestnet,
            Network::Regtest => BitcoinChain::BitcoinRegtest,
        }
    }
}

impl From<Network> for LiquidChain {
    fn from(value: Network) -> Self {
        match value {
            Network::Mainnet => LiquidChain::Liquid,
            Network::Testnet => LiquidChain::LiquidTestnet,
            Network::Regtest => LiquidChain::LiquidRegtest,
        }
    }
}

impl From<Network> for bitcoin::Network {
    fn from(value: Network) -> Self {
        match value {
            Network::Mainnet => Self::Bitcoin,
            Network::Testnet => Self::Testnet,
            Network::Regtest => Self::Regtest,
        }
    }
}

impl From<Chain> for Network {
    fn from(value: Chain) -> Self {
        match value {
            Chain::Bitcoin(BitcoinChain::Bitcoin) | Chain::Liquid(LiquidChain::Liquid) => {
                Network::Mainnet
            }
            Chain::Bitcoin(BitcoinChain::BitcoinTestnet)
            | Chain::Liquid(LiquidChain::LiquidTestnet) => Network::Testnet,
            Chain::Bitcoin(BitcoinChain::BitcoinRegtest)
            | Chain::Liquid(LiquidChain::LiquidRegtest) => Network::Regtest,
        }
    }
}

#[macros::async_trait]
pub trait BitcoinClient: Send + Sync {
    async fn get_address_balance(&self, address: &bitcoin::Address) -> Result<(u64, i64), Error>;

    async fn get_address_utxos(
        &self,
        address: &bitcoin::Address,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error>;

    /// Like [`Self::get_address_utxos`], but only outputs of confirmed
    /// transactions.
    async fn get_confirmed_address_utxos(
        &self,
        _address: &bitcoin::Address,
    ) -> Result<Vec<(bitcoin::OutPoint, bitcoin::TxOut)>, Error> {
        Err(Error::Protocol(
            "This Bitcoin client cannot tell confirmed outputs".to_string(),
        ))
    }

    /// Height of the chain tip.
    async fn get_tip_height(&self) -> Result<u32, Error> {
        Err(Error::Protocol(
            "This Bitcoin client cannot tell the tip height".to_string(),
        ))
    }

    /// Whether no transaction the client knows spends `outpoint`, an output
    /// paying `address`, counting unconfirmed ones. Needed for a zero-conf
    /// claim, for a claim at or after the timeout and for `unspent_outputs`
    /// of the swap handles, which fail on a client without it.
    async fn is_unspent(
        &self,
        _address: &bitcoin::Address,
        _outpoint: bitcoin::OutPoint,
    ) -> Result<bool, Error> {
        Err(Error::Protocol(
            "This Bitcoin client cannot tell unconfirmed spends".to_string(),
        ))
    }

    /// Every output paying `address` that a transaction the client knows
    /// spends, with that transaction. Tells a lockup that was claimed or
    /// refunded from one the client does not list yet. Needed for
    /// `spent_outputs` of the swap handles, which fail on a client without
    /// it, and to report a spent lockup as [`Error::LockupSpent`]: without it
    /// the lockup checks keep reporting such a lockup as not visible.
    async fn get_spent_address_outputs(
        &self,
        _address: &bitcoin::Address,
    ) -> Result<Vec<SpentBitcoinOutput>, Error> {
        Err(Error::Protocol(
            "This Bitcoin client cannot list spent outputs".to_string(),
        ))
    }

    async fn get_tx(&self, txid: bitcoin::Txid) -> Result<bitcoin::Transaction, Error>;

    async fn broadcast_tx(&self, signed_tx: &bitcoin::Transaction) -> Result<bitcoin::Txid, Error>;

    fn network(&self) -> BitcoinChain;
}

/// An output that a transaction spends, as a chain client lists it. Returned
/// by `get_spent_address_outputs` of the chain clients; a client builds it
/// with [`Self::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpentUtxo<O, V, T> {
    /// The spent output.
    pub outpoint: O,
    /// What the spent output held.
    pub output: V,
    /// Id of the transaction that spends it.
    pub spending_txid: T,
    /// Where the spending transaction is.
    pub spend: Spend,
}

impl<O, V, T> SpentUtxo<O, V, T> {
    /// `outpoint`, holding `output`, spent by the transaction
    /// `spending_txid`, which is where `spend` says.
    pub fn new(outpoint: O, output: V, spending_txid: T, spend: Spend) -> Self {
        Self {
            outpoint,
            output,
            spending_txid,
            spend,
        }
    }
}

/// Where the transaction that spends an output is, as a chain client sees
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Spend {
    /// Known to the client and not in a block.
    Unconfirmed,
    /// In a block whose height the client does not tell.
    Confirmed,
    /// In the block at this height.
    InBlock(u32),
}

impl Spend {
    /// Whether the spending transaction is in a block.
    pub fn confirmed(&self) -> bool {
        !matches!(self, Self::Unconfirmed)
    }

    /// Height of the block the spending transaction is in, when the client
    /// tells it.
    pub fn height(&self) -> Option<u32> {
        match self {
            Self::InBlock(height) => Some(*height),
            Self::Confirmed | Self::Unconfirmed => None,
        }
    }
}

/// A spent Bitcoin output and the transaction that spends it.
pub type SpentBitcoinOutput = SpentUtxo<bitcoin::OutPoint, bitcoin::TxOut, bitcoin::Txid>;

/// A spent Liquid output and the transaction that spends it.
pub type SpentLiquidOutput = SpentUtxo<elements::OutPoint, elements::TxOut, elements::Txid>;

/// Pairs each of `outputs` with the transaction among `spends` that spends
/// it, one in a block taken over one that is not. An output that nothing
/// spends is left out, and an output listed twice is reported once.
pub(crate) fn pair_spenders<O, V, T>(
    outputs: impl IntoIterator<Item = (O, V)>,
    spends: impl IntoIterator<Item = (O, T, Spend)>,
) -> Vec<SpentUtxo<O, V, T>>
where
    O: Eq + std::hash::Hash + Clone,
{
    let mut spenders: std::collections::HashMap<O, (T, Spend)> = std::collections::HashMap::new();
    for (outpoint, txid, spend) in spends {
        match spenders.get(&outpoint) {
            Some((_, known)) if known.confirmed() => {}
            _ => {
                spenders.insert(outpoint, (txid, spend));
            }
        }
    }
    outputs
        .into_iter()
        .filter_map(|(outpoint, output)| {
            let (txid, spend) = spenders.remove(&outpoint)?;
            Some(SpentUtxo::new(outpoint, output, txid, spend))
        })
        .collect()
}

/// A lockup output as the chain client sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockupStatus {
    /// Unknown to the chain client, or not yet in a block.
    Unconfirmed,
    /// In a block, and no confirmed transaction spends it.
    Confirmed,
    /// In a block, and a confirmed transaction spends it.
    Spent,
}

#[macros::async_trait]
pub trait LiquidClient: Send + Sync {
    /// State of `outpoint`, an output paying `address`.
    async fn get_lockup_status(
        &self,
        _address: &elements::Address,
        _outpoint: elements::OutPoint,
    ) -> Result<LockupStatus, Error> {
        Err(Error::Protocol(
            "This Liquid client cannot tell confirmed outputs".into(),
        ))
    }

    /// The output paying `address` in the latest transaction the client knows
    /// for it. `Ok(None)` when it knows none: an error is for a failed lookup
    /// only.
    async fn get_address_utxo(
        &self,
        address: &elements::Address,
    ) -> Result<Option<(elements::OutPoint, elements::TxOut)>, Error>;

    /// Every unspent output paying `address`, confirmed or not. Empty when
    /// the client knows none: an error is for a failed lookup only.
    ///
    /// The lockup of a swap is chosen among these, so that an output someone
    /// else sends to the swap address afterwards cannot take its place. The
    /// default returns what [`Self::get_address_utxo`] returns, which is one
    /// output of the latest transaction only: a client has to override it to
    /// give that protection.
    async fn get_address_utxos(
        &self,
        address: &elements::Address,
    ) -> Result<Vec<(elements::OutPoint, elements::TxOut)>, Error> {
        Ok(self.get_address_utxo(address).await?.into_iter().collect())
    }

    async fn get_genesis_hash(&self) -> Result<elements::BlockHash, Error>;

    /// Height of the chain tip.
    async fn get_tip_height(&self) -> Result<u32, Error> {
        Err(Error::Protocol(
            "This Liquid client cannot tell the tip height".to_string(),
        ))
    }

    /// Whether no transaction the client knows spends `outpoint`, an output
    /// paying `address`, counting unconfirmed ones. Needed for a zero-conf
    /// claim and for a claim at or after the timeout, which fail on a client
    /// without it.
    async fn is_unspent(
        &self,
        _address: &elements::Address,
        _outpoint: elements::OutPoint,
    ) -> Result<bool, Error> {
        Err(Error::Protocol(
            "This Liquid client cannot tell unconfirmed spends".to_string(),
        ))
    }

    /// Every output paying `address` that a transaction the client knows
    /// spends, with that transaction. Tells a lockup that was claimed or
    /// refunded from one the client does not list yet. Needed for
    /// `spent_outputs` of the swap handles, which fail on a client without
    /// it, and to report a spent lockup as [`Error::LockupSpent`]: without it
    /// the lockup checks keep reporting such a lockup as not visible. A
    /// client that implements it has to implement
    /// [`Self::get_address_utxos`] as well: a lockup is reported spent only
    /// when that lists no unspent output, and its default sees the latest
    /// transaction alone.
    async fn get_spent_address_outputs(
        &self,
        _address: &elements::Address,
    ) -> Result<Vec<SpentLiquidOutput>, Error> {
        Err(Error::Protocol(
            "This Liquid client cannot list spent outputs".to_string(),
        ))
    }

    async fn get_tx(&self, txid: elements::Txid) -> Result<elements::Transaction, Error>;

    async fn broadcast_tx(&self, signed_tx: &elements::Transaction) -> Result<String, Error>;

    fn network(&self) -> LiquidChain;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spenders_are_paired_with_the_outputs_they_spend() {
        let spent = pair_spenders(
            [
                (1, "claimed"),
                (2, "left"),
                (3, "replaced"),
                (1, "claimed"),
                (4, "pending"),
            ],
            [
                (1, "claim", Spend::InBlock(7)),
                (3, "first", Spend::Unconfirmed),
                (3, "second", Spend::Confirmed),
                (3, "third", Spend::Unconfirmed),
                (4, "pending", Spend::Unconfirmed),
                (9, "other", Spend::InBlock(8)),
            ],
        );

        assert_eq!(
            spent,
            vec![
                SpentUtxo::new(1, "claimed", "claim", Spend::InBlock(7)),
                SpentUtxo::new(3, "replaced", "second", Spend::Confirmed),
                SpentUtxo::new(4, "pending", "pending", Spend::Unconfirmed),
            ]
        );
        assert_eq!(
            spent
                .iter()
                .map(|output| (output.spend.confirmed(), output.spend.height()))
                .collect::<Vec<_>>(),
            [(true, Some(7)), (true, None), (false, None)]
        );
        assert!(pair_spenders([(1, ())], Vec::<(i32, &str, Spend)>::new()).is_empty());
    }

    #[test]
    fn chain_preserves_network() {
        assert_eq!(
            Network::from(Chain::Bitcoin(BitcoinChain::BitcoinTestnet)),
            Network::Testnet
        );
        assert_eq!(
            Network::from(Chain::Bitcoin(BitcoinChain::BitcoinRegtest)),
            Network::Regtest
        );
        assert_eq!(
            Network::from(Chain::Liquid(LiquidChain::LiquidTestnet)),
            Network::Testnet
        );
        assert_eq!(
            Network::from(Chain::Liquid(LiquidChain::LiquidRegtest)),
            Network::Regtest
        );
    }
}
