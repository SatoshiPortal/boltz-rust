# Mainnet swap tests

Real swaps against Boltz on mainnet, with real funds, driven through the
`SubmarineSwap`, `ReverseSwap` and `ChainSwap` handles of `boltz-client`.

This crate is not part of the workspace: it has its own lockfile, and its
wallet dependencies (BDK, LWK) never reach the library. It is run by hand,
supervised, and never in CI.

## Rules

- The seed lives in the directory named by `BOLTZ_MAINNET_WALLET_DIR`. The
  directory has to be outside any git repository and readable by its owner
  only; the tool refuses to run otherwise. The seed is never printed.
- `run` only prints a plan. Nothing is created or paid without `--execute`.
- Every swap is recorded in the wallet directory before it is paid, so a
  stopped run is continued with `resume`.

## Use

```sh
export BOLTZ_MAINNET_WALLET_DIR="$HOME/.boltz-mainnet-tests"
cargo run -- init                      # create the seed, show addresses
cargo run -- balance
cargo run -- run claim:btc-lbtc:30000 refund:btc-lbtc:30000            # plan
cargo run -- run claim:btc-lbtc:30000 refund:btc-lbtc:30000 --execute  # run
cargo run -- resume [swap-id]...
cargo run -- report
```

A spec is `scenario:direction[:amount]`; the amount is the agreed lockup of
the user in satoshis and defaults to the pair minimum.

| Scenario | What it proves |
|---|---|
| `claim` | cooperative claim of a confirmed lockup |
| `claim-zeroconf` | cooperative claim of an unconfirmed lockup under the zero-conf option |
| `claim-script` | script-path claim without Boltz and without the refund keys |
| `refund` | cooperative refund of a lockup Boltz rejected |
| `refund-script` | script-path refund once the timeout has passed |
| `restore-claim` | claim of a swap rebuilt from the seed and Boltz's restore endpoint |
| `restore-refund` | refund of a swap rebuilt the same way |
| `quote` | a lockup above the agreed amount, renegotiated through a checked quote |
| `amountless` | a swap created without amounts, agreed through a checked quote |
| `send-max` | the whole wallet into one swap, the amount worked out before creation |

Directions are `btc-lbtc` and `lbtc-btc`. Several specs in one `run` are paid
in one transaction per chain and driven concurrently.

`report` prints, per swap: the amount predicted from the pair's fees before
creation, the amount Boltz agreed to, the amount found on chain, the fees of
the lockup and of the claim or refund, whether the wallet received exactly
the lockup minus the fee, and how long each step took.
