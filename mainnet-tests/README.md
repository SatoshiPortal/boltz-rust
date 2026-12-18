# Mainnet swap tests

Real swaps against Boltz on mainnet, with real funds, driven through the
handles of `boltz-client`:

- `run`: chain swaps between bitcoin and Liquid, through `ChainSwap`.
- `ln run`: Lightning to bitcoin or Liquid through `ReverseSwap`, and bitcoin
  or Liquid to Lightning through `SubmarineSwap`. The other end is our own
  Core Lightning node.
- `lnurl`: real Lightning addresses and LNURL-pay codes against the LUD-06
  checks of `fetch_invoice_for_network`. Read-only.
- `--ws-check` on `run` and `ln run`: the swaps of the run watched on Boltz's
  websocket through `BoltzWsApi`, next to the status requests.

Not covered: reverse swaps for a BOLT12 offer, paying through LNURL, LNURL
withdrawals, magic routing hints on bitcoin, webhooks, an expired BOLT12
invoice, and a script-path refund of a submarine swap as a scenario of its
own.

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
  never pay anything new. `lnurl` takes no `--execute` and pays nothing; it
  does contact the services it is given.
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

cargo run -- ln run reverse:liquid --ws-check --execute   # and watch the websocket
cargo run -- lnurl <lightning-address-or-lnurl>...        # no wallet needed, pays nothing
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
| `reverse-dust-first` | a confirmed output too small to be the lockup does not hide Boltz's lockup while it confirms. See below. Costs the dust: 1,000 sat on bitcoin, 300 sat on Liquid, plus its share of a transaction fee |
| `submarine-expired` | `SubmarineSwap::create` refuses an expired invoice of our node before Boltz is contacted. Costs nothing |

`reverse-dust-first` has the test wallet pay the dust to the lockup address
and waits until our own chain source has it confirmed; only then does the node
pay the invoice. Without an amount the invoice is the pair minimum, or four
times the dust if that is more, and Boltz's lockup has to be at least twice
the dust. As soon as our own chain source lists Boltz's lockup unconfirmed
next to the confirmed dust, holding at least the agreed amount, the scenario
asserts:

- `verify_server_lockup` with the default options fails with
  `Error::LockupNotConfirmed`. Before #181 this failed with an amount error,
  `Error::Protocol`, which a caller does not retry;
- under the zero-conf option of that chain the same call returns Boltz's
  unconfirmed output, not the dust;
- both outputs are unspent and in the same state after the calls as before.
  If either changed meanwhile, the look is taken again.

Nothing is claimed then. Once Boltz's lockup confirms it is claimed as in
`reverse`, and the claim has to spend Boltz's verified lockup and nothing
else, the dust least of all. A lockup that was already confirmed when our
chain source first listed it is reported NOT PROVEN and fails the scenario.

The dust is a known loss: it stays at the lockup address, where the preimage
and our claim key can spend it on the script path until the timeout, and
Boltz's refund key after. The harness does not sweep it. `ln report` names
its outpoint and the timeout height.

`submarine-expired` has the node make an invoice that expires after 5
seconds and offers it to `SubmarineSwap::create` 3 seconds after its expiry.
The error has to be `Error::Protocol("Invoice is expired")`. The library
checks the response for the same thing, so the error alone does not show that
Boltz was never asked: Boltz's restore endpoint then has to return swaps of
the seed, none of which carries the invoice or the key index used. Boltz scans
the keys in blocks of 100 and stops at the first block without a swap, and
each run takes a key no swap uses, so the run is NOT PROVEN when no returned
swap sits within 100 keys below the one used. The node's
invoice has to be unpaid. It leaves no record, as no swap exists; its verdict
is in the output of the run.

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
reported as NOT PROVEN and fails. The total cost of `reverse-dust-first`
includes the dust and its fee.

## LNURL

`lnurl <address>...` takes Lightning addresses or LNURL-pay codes on the
command line; none is kept in this repository. For each it fetches the pay
request with a client of its own, asks the library for an invoice of 1,000
sat (or the least the service takes) with
`fetch_invoice_for_network(.., Network::Mainnet)`, and decodes that invoice
itself. PASS needs:

- the amount is the one asked for, to the millisatoshi;
- the description hash is the SHA-256 of the metadata the service served;
- the invoice is for mainnet and not expired;
- the same request with `Network::Testnet` fails with
  `Error::Lnurl(LnurlError::WrongNetwork { expected: testnet, invoice: mainnet })`.

When the library refuses the mainnet invoice, the invoice is fetched again
without the library and the FAIL line tells which rule the service breaks, or
that it breaks none. A service that answers with a plain description fails:
since #184 its users cannot pay it. The services generate up to two
invoices each, which expire unpaid. The wallet and the seed are not used.

## Websocket check

With `--ws-check`, `run` and `ln run` open the library's `BoltzWsApi`, run its
loop, and subscribe to every swap of the run right after it is created, before
anything is paid. It only listens. At the end of the run:

- every final status the status requests saw during the run
  (`transaction.claimed`, `invoice.settled`, `invoice.expired`,
  `swap.expired`, `transaction.refunded`, `transaction.failed`,
  `invoice.failedToPay`, `transaction.lockupFailed`) has to have arrived on
  the websocket for that swap, allowing it 30 seconds to catch up; a swap
  that has no final status, such as `reverse-mrh`, is held to the last status
  the requests saw instead, and a swap they saw no status of is NOT PROVEN;
- no update may arrive for a swap that was not subscribed to, and none may be
  lost to lag;
- the client has to be connected before `shutdown()`; `shutdown()` has to
  return and the loop has to end, each within 30 seconds; `is_connected()`
  has to be false and a subscription has to fail, each within a second
  afterwards, and a new loop has to return at once.

A failure is noted as a problem of each swap it concerns and fails the run;
`ln report` and `report` show it. A status that passed while the connection
was being reopened is not sent again by Boltz, so such a gap fails the check
too.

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
| `reverse-dust-first`, invoice not paid yet | not paid now; closed as not paid, the dust stays where it is |
| `reverse-dust-first`, Boltz locked, not checked yet | checked as above; a lockup confirmed by then is NOT PROVEN |

Boltz's status only speeds this up. A lockup our own chain source shows as
claimable is claimed, and one whose timeout has passed is refunded, whatever
Boltz reports and also when it does not answer.
