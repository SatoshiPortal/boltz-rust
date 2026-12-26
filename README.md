# boltz-rust

A Rust client for [Boltz](https://boltz.exchange) swaps between bitcoin, Lightning and Liquid, published as the
`boltz-client` crate, with Python bindings in [`bindings/`](bindings/python/README.md).

| Swap      | The user                                       | Handle          |
|-----------|------------------------------------------------|-----------------|
| Submarine | locks on chain, Boltz pays a Lightning invoice | `SubmarineSwap` |
| Reverse   | pays a Lightning invoice, claims on chain      | `ReverseSwap`   |
| Chain     | locks on one chain, claims on the other        | `ChainSwap`     |

Boltz is treated as untrusted. Everything it returns is checked, and everything it claims about a chain is read again
through the caller's own chain client (Electrum or Esplora), before a handle or a transaction is returned. The one
exception is a swap rebuilt from Boltz's restore endpoint, which trusts Boltz for the amount.

## Using it

The worked examples are in the documentation of the
[`swaps::swap`](https://docs.rs/boltz-client/latest/boltz_client/swaps/swap/index.html) module, and are compiled by the
test suite: setup, a chain swap, a reverse swap, a submarine swap, and restoring swaps from the seed. In outline:

1. Fetch the pair from Boltz and show the user its fees. These are the fees the response is checked against.
2. `create` the swap. It posts the request and returns only a response that passed every check: script, address, keys
   and hashlock, amounts against the request and the approved fees, BIP21, and timeouts against the chain tip.
3. Store the creation response and the key indices **before** anything is paid.
4. For a reverse or chain swap, `verify_server_lockup` reads Boltz's lockup through your chain client and returns a
   `VerifiedLockup`. This is the one place an amount is passed. `claim` takes that proof and returns the transaction to
   broadcast.
5. For a submarine or chain swap that fails, `refund` returns the transaction that takes the user's lockup back.

Feature flags: `esplora` (default) and `electrum` provide the chain clients, `ws` the status websocket, `lnurl` LNURL
resolution. Boltz's own API is documented at [docs.boltz.exchange](https://docs.boltz.exchange).

`BtcSwapTx`, `LBtcSwapTx` and `SwapScript::construct_claim` / `construct_refund` are low-level entry points kept for
existing callers. They are deprecated and will become private; each deprecation warning names the handle method to use
instead.

## Things to know

**Persistence.** The library stores nothing. A wallet has to store the creation response and the key indices of a swap
before it pays, and rebuilds the handle from them with `from_script`. `from_restore` rebuilds a swap from Boltz's
restore endpoint when that storage is lost, for swaps whose keys come from a `SwapMasterKey`.

**Keys.** `SwapMasterKey::new` derives a 12-word swap mnemonic from the wallet mnemonic (BIP85, index 26589), and swap
keys from that mnemonic at `m/44/0/0/0/{index}`. `SwapMasterKey::derive_swapkey(index)` (and `derive_liquid_swapkey`)
derives the key of a swap, and `Preimage::from_swap_key` its preimage. Use a fresh index for every swap key (two for a
chain swap), from one counter shared by bitcoin and Liquid, persisted before the swap is requested. A reused index
repeats the preimage, and anyone who learned it from the earlier swap can take the new one. Without a counter of its
own, after a restore or on a new device, a client continues from `SwapMasterKey::next_index(&boltz)`: the highest index
Boltz's scan finds plus one. It trusts Boltz not to answer too low, and Boltz scans with a gap limit of 100, so a run of
100 or more unused indices can hide the indices after it.

**Confirmations.** A lockup has to be confirmed before it verifies or claims, unless the zero-conf option of its chain
is set with `TransactionOptions::with_zero_conf`. The option is per chain and off by default; an unconfirmed lockup can
be replaced by Boltz.

**Cooperative claims.** A cooperative claim (the default) sends the preimage to Boltz with its request for Boltz's
signature. If the claim fails after that, the error is `Error::PreimageSent`: Boltz may hold the preimage, so claim
before the lockup timeout. A claim with `TransactionOptions::with_cooperative(false)` spends the script path without
Boltz. The library does not retry on its own; the one exception is a chain swap restored without its refund side,
which falls back to the script path itself.

**Timeouts.** Within a few blocks of the lockup timeout (three by default, `TransactionOptions::with_timeout_margin`)
claims and refunds stop asking Boltz for a signature and take the script path. A claim at or after the timeout fails
unless `TransactionOptions::with_claim_after_timeout` is set, because Boltz can refund from that block on.

**Amounts.** A lockup that holds less than the amount passed to `verify_server_lockup` fails with
`Error::LockupUnderfunded` before anything is signed. The error names the swap, the output and both amounts, so it can
be passed on to Boltz as it is. A restored swap trusts Boltz for the amount, so `server_lockup` refuses none.

**One output.** A claim spends one output, and lockup amounts are never summed: a lockup split over several outputs
does not verify. `unspent_outputs` on a swap (`unspent_claim_outputs` and `unspent_lockup_outputs` on a `ChainSwap`)
lists every output the chain client sees at its address. A refund takes
every output at the lockup script on bitcoin, and the largest L-BTC output on Liquid.

**Retrying.** `Error::LockupNotVisible` and `Error::LockupNotConfirmed` mean the chain source has not caught up yet:
wait and call again. Errors of the chain source itself are returned as they come and are the caller's to retry.

**A spent lockup.** `Error::LockupSpent` means a confirmed transaction already spends the lockup, so retrying will not
bring it back. `spent_outputs` on a swap (`spent_claim_outputs` and `spent_lockup_outputs` on a `ChainSwap`) lists what
was spent at its address with the id of the spending transaction, whether it is in a block and at which height:
compare that id with the claim or refund you signed to tell your own spend from Boltz's. At or after the timeout the
timeout is reported first, as `Error::LockupTimeoutReached`, unless the claim is made with `with_claim_after_timeout`.

**Errors and statuses grow.** `Error`, the swap status enums and the websocket messages are `#[non_exhaustive]`: keep
a wildcard arm when matching on them, since a minor release can add a variant.

**Liquid.** Lockups on Liquid are confidential. An output the swap's blinding key does not unblind, or that is not
L-BTC, is never claimed or refunded.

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

## Tests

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

### Mainnet tests

[`mainnet-tests/`](mainnet-tests/README.md) runs real swaps against Boltz on mainnet. It is a separate crate outside the
workspace, run by hand and never in CI.

# Acknowledgment

This library is developed and maintained by Bull Bitcoin (www.bullbitcoin.com).

Special thanks to:

- [michael1011](https://github.com/michael1011) for guidance on implementation and swaps
- [stratospher](https://github.com/stratospher) for contributions and pairing with us through understanding liquid
  confidential transactions
- [RCasatta](https://github.com/RCasatta) for guidance on liquid
