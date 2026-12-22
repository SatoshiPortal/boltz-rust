# Boltz Client Python Bindings

Python bindings for the Boltz Rust library, enabling atomic swaps between Bitcoin, Lightning Network, and Liquid.

## Installation

```bash
pip install boltz_client
```

## Quick Start

> **⚠️ WARNING: All examples are only to be used in REGTEST.**

```python
import boltz_client
import asyncio

async def main():
    # Initialize for regtest (do NOT use this example in production)
    network = boltz_client.Network.REGTEST
    boltz_api = boltz_client.BoltzApiClientV2.default(network)
    chain_client = boltz_client.ChainClient(
        boltz_client.ClientConfig(
            network=network,
            bitcoin=boltz_client.ClientConnection.ELECTRUM(
                boltz_client.ElectrumBuilder(url="localhost:19001", tls=False)
            ),
        )
    )

    # Example: Create a submarine swap (Bitcoin → Lightning)
    key_pair = boltz_client.KeyPair()
    btc_chain = boltz_client.btc_chain_from_network(network)

    invoice = "lightning-invoice-to-pay"

    request = boltz_client.CreateSubmarineRequest(
        _from=btc_chain,
        to=btc_chain,
        invoice=invoice,
        refund_public_key=key_pair.public(),
    )

    pairs = await boltz_api.get_submarine_pairs()
    swap = await boltz_client.SubmarineSwap.create(
        boltz_api, chain_client, request, pairs.btc["BTC"].fees
    )
    print(f"Send {swap.expected_amount()} sats to {swap.address()}")

asyncio.run(main())
```

## Swap Types

- **Submarine swaps** (`SubmarineSwap`) - On-chain Bitcoin/Liquid → Lightning
- **Reverse swaps** (`ReverseSwap`) - Lightning → On-chain Bitcoin/Liquid
- **Chain swaps** (`ChainSwap`) - Bitcoin ↔ Liquid atomic swaps

## Swap handles

Every swap goes through its handle, which runs the library's checks itself.

- `create(boltz_api, chain_client, request, fees)` posts the request and
  validates the response before returning: scripts, addresses, keys and
  hashlock, amounts against the request and the pair's `fees`, BIP21, and
  timeouts against the tip read through `chain_client`. `ReverseSwap.create`
  also takes the preimage. The request's chains have to be on the network of
  `chain_client`.
- `from_script(...)` rebuilds a swap from scripts built with
  `SwapScript.from_submarine` / `from_reverse` / `from_chain` out of the
  creation response you stored.
- `verify_server_lockup(chain_client, expected_amount_sat, options=None)`
  (`ReverseSwap`, `ChainSwap`) checks Boltz's lockup through your chain client
  and returns a `VerifiedLockup`. It is the one place an amount is passed: the
  lockup has to hold at least that amount. Unconfirmed lockups are accepted
  only with `TransactionOptions(zero_conf=ZeroConfGuard(...))`.
- `claim(lockup, params, chain_client, boltz_api)` takes the `VerifiedLockup`
  and `ClaimParams` (`ChainClaimParams` for a chain swap, which also takes the
  refund keys) and returns the transaction to broadcast with
  `chain_client.broadcast_tx`. Claim with the same zero-conf option the lockup
  was verified with.
- `refund(RefundParams(...), chain_client, boltz_api)` (`SubmarineSwap`,
  `ChainSwap`) and `SubmarineSwap.cooperative_claim(keys, invoice, boltz_api)`.
- `ChainSwap.accept_quote(boltz_api, chain_client, fees)` agrees the amount of
  a chain swap created without amounts and returns what
  `verify_server_lockup` takes.

## Errors

Calls raise subclasses of `boltz_client.Error`:

- Retry later: `LockupNotConfirmed`, `LockupNotVisible`, and usually `Http`
  (transport) and `ChainClient` (Electrum / Esplora).
- Refusals, do not retry unchanged: `Protocol` (a check failed, or a value
  that was passed in or returned by Boltz is invalid), `LockupSpent`,
  `LockupTimeoutReached`, `Json`.
- `PreimageSent`: a cooperative claim failed after the preimage was sent to
  Boltz, which can now use it. Claim again with
  `TransactionOptions(cooperative=False)` before the lockup timeout.
- `HttpStatus` (non-success answer, with `status` and `body`): a 429 or 5xx
  can be retried later, any other status is a refusal.
- From `BoltzWsUpdates.next()`: `UpdatesLagged` (with `skipped`) when updates
  were dropped because the reader fell behind, after which reading goes on,
  and `UpdatesClosed` when there are no more.
- `Generic` for anything else.

## Swap updates

```python
ws = boltz_api.ws()
asyncio.create_task(ws.run_ws_loop())
updates = ws.updates()          # before subscribing: Boltz sends the status at once
await ws.subscribe_swap(swap.id())
update = await updates.next()   # update.status, e.g. "transaction.mempool"
...
await ws.shutdown()
```

`run_ws_loop` runs until `shutdown()` is called; dropping the client does not
stop it. After `shutdown()`, `next()` returns the updates already received
and then raises `UpdatesClosed`.

## Examples

Complete working examples are available in the `examples/` directory:

- [`reverse.py`](https://github.com/SatoshiPortal/boltz-rust/blob/trunk/bindings/python/examples/reverse.py) - Lightning to Bitcoin
- [`submarine.py`](https://github.com/SatoshiPortal/boltz-rust/blob/trunk/bindings/python/examples/submarine.py) - Bitcoin to Lightning
- [`chain.py`](https://github.com/SatoshiPortal/boltz-rust/blob/trunk/bindings/python/examples/chain.py) - Bitcoin to Liquid (and vice versa)
