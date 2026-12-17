# Mainnet swap tests

Real swaps against Boltz on mainnet, with real funds, driven through the
handles of `boltz-client`:

- `run`: chain swaps between bitcoin and Liquid, through `ChainSwap`.
- `ln run`: Lightning to bitcoin or Liquid through `ReverseSwap`, and bitcoin
  or Liquid to Lightning through `SubmarineSwap`. The other end is our own
  Core Lightning node.

Not covered: reverse swaps for a BOLT12 offer, LNURL, magic routing hints on
bitcoin, webhooks, and a script-path refund of a submarine swap as a scenario
of its own.

This crate is not part of the workspace: it has its own lockfile, and its
wallet dependencies (BDK, LWK) never reach the library. It is run by hand,
supervised, and never in CI.

## Rules

- The seed lives in the directory named by `BOLTZ_MAINNET_WALLET_DIR`. The
  directory has to be outside any git repository and readable by its owner
  only; the tool refuses to run otherwise. The seed is never printed.
- `run`, `ln run`, `bump` and `send` only print a plan. Nothing is created or
  paid without `--execute`. `resume` and `ln resume` take no `--execute`: they
  claim, refund, and send a lockup transaction that was already signed, and
  never pay anything new.
- Every swap is recorded in the wallet directory before it is paid, with the
  signed lockup transaction before that is sent.
- One process per swap. While one is driving a swap, give `resume` the ids of
  the others instead of running it bare.

## Use

```sh
export BOLTZ_MAINNET_WALLET_DIR="$HOME/.boltz-mainnet-tests"
cargo run -- init                      # create the seed, show addresses
cargo run -- balance
cargo run -- run claim:btc-lbtc:30000 refund:btc-lbtc:30000            # plan
cargo run -- run claim:btc-lbtc:30000 refund:btc-lbtc:30000 --execute  # run
cargo run -- resume [swap-id]...
cargo run -- report
cargo run -- bump 5                    # plan; add --execute to send
cargo run -- send <address> <sat> --btc-fee-rate 3

cargo run -- ln run submarine-refund:liquid reverse:liquid             # plan
cargo run -- ln run submarine-refund:liquid reverse:liquid --execute   # run
cargo run -- ln resume [swap-id]...
cargo run -- ln report
```

`--btc-fee-rate <sat/vB>` sets the bitcoin fee rate, up to 1000. Without it
the rate is Boltz's estimate, then the Electrum server's, both held to 50,
and 10 if neither answers.

The wallet is scanned from its seed on every run with a gap of 20 addresses,
and each run hands out new ones.

A spec is `scenario:direction[:amount]`; the amount is the agreed lockup of
the user in satoshis and defaults to the pair minimum.

| Scenario | What it proves |
|---|---|
| `claim` | cooperative claim of a confirmed lockup |
| `claim-zeroconf` | cooperative claim of an unconfirmed lockup under the zero-conf option |
| `claim-script` | script-path claim without Boltz and without the refund keys |
| `refund` | cooperative refund of a lockup Boltz rejected |
| `refund-overpaid` | cooperative refund of a lockup above the agreed amount |
| `refund-script` | script-path refund once the timeout has passed |
| `restore-claim` | claim of a swap rebuilt from the seed and Boltz's restore endpoint |
| `restore-refund` | refund of a swap rebuilt the same way |
| `quote` | a lockup above the agreed amount, renegotiated through a checked quote |
| `quote-underpaid` | the same for a lockup 3,000 sat below the agreed amount; the default is 5,000 sat above the pair minimum, as Boltz makes no quote for less than the minimum |
| `restore-quote` | the quote of an overpaid lockup accepted, and Boltz's lockup claimed, by a swap rebuilt from the seed and Boltz's restore endpoint; the fees the quote is held to and the claim address come from the record |
| `refund-quoted-late` | a quote fetched and not accepted, the lockup refunded, and Boltz then refusing that quote because it signed the refund |
| `amountless` | a swap created without amounts, agreed through a checked quote |
| `send-max` | the whole wallet into one swap, the amount worked out before creation |

Directions are `btc-lbtc` and `lbtc-btc`. Several specs in one `run` are paid
in one transaction per chain and driven concurrently.

`report` prints, per swap: the amount predicted from the pair's fees before
creation, the amount Boltz agreed to, the amount found on chain, the fees of
the lockup and of the claim or refund, whether the wallet received exactly
the lockup minus the fee, and how long each step took.

## Lightning

The node is reached through `lightning-cli`, or the program named by
`BOLTZ_MAINNET_LIGHTNING_CLI`. A plan is refused if the node cannot send or
receive the amounts, counting connected channels in normal state only.

A spec is `scenario:chain[:amount]`; the chain is `liquid` or `bitcoin`, the
amount is the one of the invoice and defaults to the pair minimum.

| Scenario | What it proves |
|---|---|
| `reverse` | cooperative claim of a confirmed lockup |
| `reverse-zeroconf` | claim of an unconfirmed lockup, with the zero-conf option of that chain only |
| `reverse-script` | script-path claim without Boltz |
| `reverse-restore` | claim of a swap rebuilt from the seed and Boltz's restore endpoint |
| `reverse-mrh` | the address of a magic routing hint paid directly by the test wallet, verified to the satoshi; the Lightning invoice is never paid. Liquid only, as the library verifies direct payments there alone |
| `submarine` | our node's invoice paid by Boltz, its claim co-signed after the node shows it paid |
| `submarine-bolt12` | the same with a BOLT12 invoice, fetched by Boltz for a new single-use offer of our node and checked against that offer |
| `submarine-refund` | cooperative refund of a lockup of half the amount |
| `submarine-overpaid` | cooperative refund of a lockup more than twice the expected amount and at least 3,000 sat above it |
| `submarine-restore-refund` | the same refund by a swap rebuilt from the restore endpoint |

Boltz keeps the excess of an overpaid submarine swap when it is within a
tolerance its operator sets, by default 10,000 sat or 2%. It rejects more than
twice the amount in any case, so that is what `submarine-overpaid` pays.

Boltz can refuse the cooperative refund of a submarine swap with "lightning
payment still in progress". The swap then stays open: `ln resume` asks again,
and refunds without Boltz from the lockup timeout on.

A BOLT12 invoice of the node expires after two hours. A bitcoin lockup that
is not confirmed by then is refunded.

The invoice of a reverse swap is a hold invoice: the payment stays pending
until the claim. Routing fees are limited to 0.5% or 50 sat, whichever is
more.

`ln report` prints every amount as EXACT or MISMATCH, the routing fee, the
total cost, whether Boltz acted on our lockup unconfirmed, and how long each
step took. A zero-conf scenario whose lockup confirmed before the claim is
reported as NOT PROVEN and fails.

## What `resume` does

| State of the record | What happens |
|---|---|
| created, no lockup signed | listed as NOT FUNDED, nothing to do |
| lockup signed, not known to be sent | the same transaction is sent again; if its inputs are spent, this is reported and nothing is paid |
| lockup paid | driven to its claim or refund |
| claim or refund signed, not known to be sent | looked up in the wallet, otherwise made again |
| refunded, declined quote not tried yet | Boltz is asked to accept it, which it has to refuse; nothing is paid |
| direct payment out | verified on our own chain source; the invoice is not paid |
| reverse swap | the payment is looked up at the node and never started again |

Boltz's status only speeds this up. A lockup our own chain source shows as
claimable is claimed, and one whose timeout has passed is refunded, whatever
Boltz reports and also when it does not answer.
