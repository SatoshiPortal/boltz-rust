# boltz-rust

## Script

This requires building a `one-time use and dispose wallet` for the following bitcoin script:

BOLTZ NORMAL SWAP: p2shwsh

```
    HASH160 <hash of the preimage> 
    EQUAL
    IF <receiver public key>
    ELSE <timeout block height> 
    CHECKLOCKTIMEVERIFY
    DROP <sender public key> 
    ENDIF
    CHECKSIG
```

BOLTZ REVERSE SWAP: p2sh

```
    SIZE
    [32]
    EQUAL
    IF
    HASH160 <hash of the preimage>
    EQUALVERIFY <receiver public key>
    ELSE
    DROP <timeout block height>
    CLTV
    DROP <sender public key> 
    ENDIF
    CHECKSIG
```

This script captures the following spending conditions:

```
Either; a preimage and the receiver's signature is required // happy case (claimTx)
Or; after a timeout the senders signature is required. // dispute (refundTx)
```

The `receiver` will be able to claim the funds on-chain,
We are the receiver in case of a reverse swap and this would be boltz in case of a normal swap.

The `sender` will be able to claim funds on LN, once the receiver claims the on-chain funds and reveals the preimage.
We are the sender in the case of a normal swap, and boltz in the case of a reverse swap.

## Procedure

There is no requirement for a database as we will not persist and data.

We simply create keys, build a script, generate a single address corresponding to this key, watch the address for
payment and spend the utxo by building a transaction, solving the spending conditions and broadcasting.
We do not need to store transaction history or address indexes etc. This has to be handled by the client.

The client must ensure that they are rotating the keys and preimages being used. There are helper structs and methods
for this.

`SwapMasterKey::derive_swapkey(index)` (and `derive_liquid_swapkey`) derives the key of a swap, and
`Preimage::from_swap_key` its preimage. Use a fresh index for every swap key (two for a chain swap), from one counter
shared by Bitcoin and Liquid, persisted before the swap is requested. A reused index repeats the preimage, and anyone who
learned it from the earlier swap can take the new one. Without a counter of its own, after a restore or on a new device,
a client continues from `SwapMasterKey::next_index(&boltz)`: the highest index Boltz's scan finds plus one. It trusts
Boltz not to answer too low, and Boltz scans with a gap limit of 100, so a run of 100 or more unused indices can hide
the indices after it.

In the case of `normal swaps`; In the happy case, everything goes well, boltz pays our invoice and claims the on-chain
funds.
The client (us) will ONLY be required to create the swap script and spend it in case boltz cheats and we need to claim
back funds onchain from the script after a timeout.
We would be the `sender`; and can only spend after a timeout in case of a dispute.

In the case of `reverse` swaps`; In the happy case, the client (us) will ALWAYS be required to build and spend from the script to claim on-chain funds.
We would be the `receiver`, and the solution we have to create for the reverse swap is the `preimage` of a hash `and a `
signature from our key.

A cooperative claim (the default) sends the preimage to Boltz with its request for Boltz's signature. If the claim fails
after that, the error is `Error::PreimageSent`: Boltz may hold the preimage, so claim before the lockup timeout. A
claim with `TransactionOptions::with_cooperative(false)` spends the script path without Boltz. The library does not
retry on its own.

A lockup that holds less than the amount passed to `verify_server_lockup` fails with `Error::LockupUnderfunded` before
anything is signed. The error names the swap, the output and both amounts, so it can be passed on to Boltz as it is. A
restored swap trusts Boltz for the amount, so `server_lockup` refuses none. A claim spends one output; `unspent_outputs`
on a swap lists every output the chain client sees at its address.

For the most part, normal swaps only require interaction with the `boltz.exchange` API, making it quite straightforward.
In case of a dispute, we need to claim back funds from the on-chain script we funded, for which, we will need to build
the script and spend it (refund tx).

For the sake of unifying the implementation challenge, we will look at the standard procedure when doing a
`reverse swap` happy case.

- [x] Create a `keypair.{seckey,pubkey}`
- [x] Create a random secret (preimage)
- [x] Create `hash`=sha256(preimage)
- [x] Share `keypair.pubkey` and `hash` with `boltz.exchange`
- [x] Boltz will use use this to create the script on their end and send it back to us as a `redeem_script` along with
  an LN `invoice` for us to pay and an onchain `address` that they will fund for us to claim
- [x] Boltz will also return their `pubkey` and the `timeout` used
- [x] verify the response from Boltz and the preimage used in the invoice (boltz cannot claim the invoice until the
  preimage is known)
- [x] build the script on our end using: `our_pubkey, hash, boltz_pubkey and timeout`
- [x] generate the address from the script and check for a match against the `address` provided by boltz
- [x] ensure our script matches the `redeemScript` provided by boltz
- [x] pay the `invoice` (use local clightning)
- [x] Boltz will confirm `invoice` paid and send funds to the `address` creating a utxo that we can spend
- [x] construct a transaction/psbt to spend this utxo
- [x] solve spending conditions: hashlock + signature
- [x] sweep the utxo to your existing bitcoin wallet
- [x] once the utxo is spent, the preimage is publically revealed and boltz can now claim the `invoice`

### Liquid

The procedure for liquid is the same as Bitcoin, with the addition of blinding logic associated with `Asset` and `Value`

## Core Libraries/API

- [boltz](https://docs.boltz.exchange/v/api/api)
- [bitcoin](https://docs.rs/bitcoin/0.30.0/bitcoin/index.html)
- [elements](https://docs.rs/elements/0.22.0/elements/index.html)
- [lightning-invoice](https://docs.rs/lightning-invoice/latest/lightning_invoice/)
- Chain data access
    - [electrum-client](https://docs.rs/electrum-client/latest/electrum_client/)
    - [esplora](https://github.com/blockstream/esplora/blob/master/API.md)

## Resources

- [teleport](https://github.com/utxo-teleport/teleport-transactions)
  A Proof of Concept on-chain utxo swap protocol.

- [bitcoin-wallet](https://github.com/rust-bitcoin/rust-wallet)
  A simple rust bitcoin wallet

- [rust-bitcoin-wallet](https://github.com/stevenroose/rust-bitcoin-wallet)
  Another old simple rust bitcoin wallet - only upto Psbt building

- [boltz](https://github.com/BoltzExchange/boltz-core/blob/master/lib/swap/Claim.ts)
  Boltz-core - solving the claim script

- [tdryja-ct](https://www.youtube.com/watch?v=UySc4jxbqi4)
  Tadge Dryja's MIT Opencourseware presentation on Confidential Transactions

- [elements](https://github.com/ElementsProject/elements/blob/master/doc/elements-confidential-transactions.md)
  Docs from main elements repo on confidential transactions

## WASM

This crate supports WASM.

When building for WASM, only `esplora` can be used for chain data access (`electrum` isn't compatible).

### Prerequisites

#### Building WASM

* Install [wasm-pack](https://rustwasm.github.io/docs/wasm-pack/): `cargo install wasm-pack`
* (Mac Only) Install [llvm](https://llvm.org/): `brew install llvm`

#### Testing WASM

* Install the default testing browser [Firefox](https://www.mozilla.org/en-US/firefox/)
* When testing on Safari:
    * Enable safaridriver (might need sudo): `safaridriver --enable`
* When testing on Chrome:
    * Install chromedriver: `brew install chromedriver`

    + (Mac Only) Allow use of chromeriver if the first run fails:
      ` Settings > Privacy & Security > Allow use of chromedriver`

## test

The best place to start diving into this repo is `tests` directory. This contains integration tests for bitcoin and
liquid.

They contain the entire example of usage of the library.

Run all tests, except the ones that require running a local docker regtest environment

```bash
make cargo-test
```

### Regtest tests

To run the complete regtest integration tests you first need to start the regtest environment (requires initializing git
submodules):

```bash
./regtest/start.sh
make cargo-regtest-test
./regtest/stop.sh
```

### Testing WASM

Tests can be run on the browser using WASM. By default Firefox is used, but there are alternative make targets for
Chrome and Safari.

```bash
make wasm-test # runs tests that don't require regtest environemnt

make wasm-regtest-test # runs regtest tests (requires having the regtest environment set up)
```

## Milestones

- [x] NormalSwap  (BTC): Claim (Invoice paid)
- [ ] NormalSwap  (BTC): Refund
- [x] ReverseSwap (BTC): Claim
- [x] ReverseSwap (BTC): Refund (Invoice expires)
- [x] NormalSwap  (L-BTC): Claim (Invoice paid)
- [ ] NormalSwap  (L-BTC): Refund
- [x] ReverseSwap (L-BTC): Claim
- [x] ReverseSwap (L-BTC): Refund (Invoice expires)

## Assumptions

This library makes the following assumptions:

- Reverse swaps spend only 1 utxo

In bitcoin, we use `listunspent` and take the first utxo only (array 0 index). The only case where something could go
wrong here is if the script at any point has more than one utxo, which is unlikely. Boltz will always fund the script
address with the entire amount.

When we fetch utxos now, we expect a single utxo funded with the exact amount of the swap. If the amount does not match
or if there is more than one utxo, we do not claim the transaction.

An improvement on this is to make the utxos field in SwapTx use a Vec and make sweeps always use all available/spendable
utxos. We should also ensure that the amount is equal to or more than the value of the swap and accordingly notify the
user of the unexpected amount.

- Bitcoin reverse swap sweep/drain is 1 output

- Liquid reverse swap sweep/drain is 1 confidential output and 1 explicit fee output

- Liquid reverse swap utxo is always confidential
  If boltz funds the swap script with Explicit values, the library will error. It currently only handles Confidential
  transactions.

# Acknowledgment

This library is developed and maintained by Bull Bitcoin (www.bullbitcoin.com).

Special thanks to:

- [michael1011](https://github.com/michael1011) for guidance on implementation and swaps
- [stratospher](https://github.com/stratospher) for contributions and pairing with us through understanding liquid
  confidential transactions
- [RCasatta](https://github.com/RCasatta) for guidance on liquid
