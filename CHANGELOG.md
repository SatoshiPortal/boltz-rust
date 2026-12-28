# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [1.0.0] - 2026-12-26

`0.5.0` was never tagged or published. Coming from `0.4.1`, read the
`0.5.0` section below as well.

### Changed
- The `lnurl` feature re-exports `lnurl-rs` 0.11. Its withdrawal response is
  now `Response<()>`; `process_withdrawal` still returns `Result<(), Error>`.
  The supplied HTTP client remains on `reqwest` 0.12.
- `Error`, `LnurlError`, `SwapRestoreType`, the swap status enums
  `SubSwapStates`, `RevSwapStates` and `ChainSwapStates`, and the websocket
  enums `SubscriptionChannel`, `SubscribeRequest`, `WsRequest` and
  `WsResponse` are `#[non_exhaustive]`: a `match` on one of them outside this
  crate needs a wildcard arm. New error kinds, and swap types, statuses and
  messages Boltz adds, can then arrive in a minor release.
- Items that were public without being part of the interface are private:
  the Esplora response structs `network::esplora::{Transaction, Input,
  Output, Status, Outspend, Utxo}`, `network::esplora::async_sleep`,
  `swaps::SwapScriptImpl`, `swaps::SwapScriptCommon` with
  `SwapScript::common`, `BtcSwapScript::musig_keyagg_cache`,
  `LBtcSwapScript::musig_keyagg_cache` and the empty module `util::ec`.
- `util::setup_logger` is no longer part of the crate, and `env_logger` is no
  longer a dependency of it: a caller sets up its own logger.
- Removed, unused by this crate and its tests:
  `BtcSwapScript::fetch_lockup_utxo_boltz` and
  `LBtcSwapScript::fetch_lockup_utxo_boltz`, which returned a lockup output on
  Boltz's word alone, `LBtcSwapScript::genesis_hash` (use
  `LiquidClient::get_genesis_hash`), and the types `boltz::OrderSide`,
  `boltz::SwapUpdateTxDetails` and `boltz::RespError`.
- `examples/multiout_battletest.rs` is removed. It exercised the deprecated
  low-level multi-output path; the worked examples of the swap handles are in
  the `swaps::swap` module docs.
- `WsResponse::Unknown` takes a websocket event this version does not know,
  where parsing the frame used to fail; the status stream ignores it.
- `SwapRestoreType::Unknown` takes a restore entry of a swap type this version
  does not know, where one such entry used to fail the whole restore; the
  restore constructors refuse to build a handle from it.
- `RevSwapStates::TransactionDirect` (`transaction.direct`), the status of a
  reverse swap the payer settled by paying the address directly.
- The `lightning` crate is re-exported as `boltz_client::lightning`: the
  BOLT12 helpers in `util::bolt12` and `util::invoice` return its types.
- Python bindings: the unused `SubSwapStates` enum is no longer exported, and
  an error kind the bindings do not know yet maps to `Error.Generic`.
- Fees are calculated the way the Boltz backend calculates them, operation
  for operation, so amounts are known to the satoshi before a swap is
  created: `ceil((percentage / 100) * amount)` in double precision. That is
  not always the mathematically exact fee (0.45% of 2,000 is 10, not 9),
  and Boltz charges it. The create-response validation uses the same
  calculation and allows Boltz's percentage fee one satoshi above it, so a
  change of rounding on Boltz's side does not fail every swap. Amounts above
  2^53 satoshis are refused.
- `SubmarineSwap`, `ReverseSwap` and `ChainSwap` (see Added) are now the
  supported entry point. `BtcSwapTx` and `LBtcSwapTx` stay public and keep
  every check they had, but are hidden from the docs. The low-level claim and
  refund API is deprecated; see Deprecated.
- Claims built with `SwapScript::construct_claim` now require a confirmed,
  unspent lockup by default. Mempool claims are opted into per chain:
  `TransactionOptions::with_zero_conf(ZeroConfGuard { bitcoin, liquid })`
  (UniFFI: `zero_conf = ZeroConfGuard(bitcoin, liquid)`). Both default to
  false and neither enables the other
  chain. Refunds are unchanged.
- The default covers `construct_claim` only. `BtcSwapTx::new_claim` and
  `LBtcSwapTx::new_claim` still take a lockup from the mempool; callers of
  those use `new_claim_confirmed` for a confirmed one.
- `construct_claim` contacts Boltz only after the lockup passes the
  confirmation check. A chain swap claim used to fetch Boltz's claim
  details first.
- `verify_server_lockup`, `server_lockup` and the other lockup checks fail
  with `Error::LockupSpent` when the lockup is no longer listed because a
  confirmed transaction spends it, the caller's own claim or Boltz's refund.
  They used to answer `Error::LockupNotVisible` or
  `Error::LockupNotConfirmed`, the errors a caller retries on, for a lockup
  that would never come back. The spent output has to hold at least the
  expected amount (any amount for a restored swap without one), and no
  unconfirmed output that could still become the lockup may be listed. A
  Bitcoin claim of a lockup that was spent in a block after it was verified
  fails with `Error::LockupSpent` too, where it answered
  `Error::LockupNotConfirmed`. The timeout is still checked first: at or
  after it the answer is `Error::LockupTimeoutReached` unless
  `with_claim_after_timeout` is set. With a chain client that does not
  implement `get_spent_address_outputs` every answer is unchanged.
- On Liquid, `construct_claim` fails with `Error::LockupSpent` when a
  confirmed transaction already spends the lockup, where it used to go on
  and reveal the preimage.
- A `LiquidClient` has to implement `get_lockup_status` for confirmed
  claims: the default body returns an error, so a client without it fails
  every Liquid claim that is not opted into zero-conf.
- Claims and refunds are no longer signed together with Boltz within a
  timeout margin of the lockup timeout (`tip + margin >= timeout`): the
  preimage is not sent to Boltz, no refund signature is requested, and the
  transaction is built on the script path instead. The margin defaults to 3
  blocks and takes 1 to 255; 0 is rejected with an error.
- A claim at or after the lockup timeout fails with the new
  `Error::LockupTimeoutReached` (UniFFI: `Error.LockupTimeoutReached`)
  unless `with_claim_after_timeout(true)` is set, which is only for when the
  preimage is already public.
- `get_tip_height` is now required of chain clients used for claims and
  refunds (the trait default returns an error): `construct_claim`,
  `construct_refund` and the `BtcSwapTx` / `LBtcSwapTx` constructors that
  take a chain client fail when it does. The Bitcoin `new_claim_with_utxo`
  and `new_refund_with_utxo` do not query it: without
  `BtcSwapTx::with_tip_height`, `sign_claim` / `sign_refund` refuse a
  `Cooperative` with an error and sign on the script path unchecked.
- `BtcSwapTx` and `LBtcSwapTx` have a new public field `timeout_guard`.
- **Breaking:** create-response validation now binds amounts to what the
  client requested and to the fees of the pair the user approved, so the
  `validate` methods take new required arguments:
  - `CreateSubmarineResponse::validate(invoice, our_pubkey, chain, fees: &SubmarineFees)`
    rejects an `expected_amount` above the invoice amount plus fees, and an
    invoice without an amount.
  - `CreateReverseResponse::validate(preimage, our_pubkey, chain, request: &CreateReverseRequest, fees: &ReverseFees)`
    rejects an invoice whose amount is not the requested one and an
    `onchain_amount` below the requested amount minus the Boltz fee and the
    lockup miner fee.
  - `CreateChainResponse::validate(claim_pubkey, refund_pubkey, from_chain, to_chain, request: &CreateChainRequest, fees: &ChainFees)`
    (the request replaces the `preimage_hash` argument) rejects a lockup or
    claim amount that differs from a requested `user_lock_amount` /
    `server_lock_amount`, a server lockup below the user lockup minus the
    Boltz fee and the server miner fee, and any non-zero amount when none was
    requested.
  UniFFI: the handles' `create` take the pair's `fees` (see UniFFI below).
- `CreateSubmarineResponse::validate` and `CreateChainResponse::validate`
  check the `bip21` Boltz returns: its address has to be the validated
  lockup address, an `amount` has to equal the validated amount, an
  `assetid` has to be L-BTC, and neither may appear twice. A caller paying
  the URI could otherwise be sent to another address or amount than the
  ones checked. For a submarine swap the URI scheme has to be the one of
  the lockup chain as well. For a chain swap only the BIP21 of the user's
  lockup is checked, its scheme included.
- **Breaking:** `SwapScript::construct_claim` refuses, before anything is sent
  to Boltz, to claim with a script that has no expected lockup amount: one
  built with `SwapScript::from_bitcoin` / `from_liquid`, or for a chain swap
  created without amounts. Supply it with the new
  `SwapScript::with_expected_lockup_amount`, e.g. the amount of the accepted
  quote. The lockup has to hold at least that amount. UniFFI passes the amount
  to `verify_server_lockup` instead.
- `BtcSwapTx::sign_claim` and `LBtcSwapTx::sign_claim` take the expected
  lockup amount in satoshis and fail, before anything is signed or sent to
  Boltz, unless the lockup holds exactly that. Callers that built a claim
  with `new_claim` and signed it directly had no amount check unless they
  called `validate_lockup_amount` themselves.
- Liquid claims and refunds reject a lockup whose asset is not the L-BTC of
  the output address's network, on every path: `LBtcSwapTx::sign_claim`,
  `sign_refund` and `size`, and `SwapScript::construct_claim` regardless of
  the expected amount. Previously the asset was checked only when a claim
  went through `construct_claim` with an expected amount.
- `SwapScript::construct_claim` takes only lockup outputs whose script is the
  swap's, so an output a chain client reports for another script fails as a
  missing lockup instead of producing an invalid claim.
- A lockup taken under the zero-conf option of its chain, by
  `verify_server_lockup`, `server_lockup` or `construct_claim`, has to be
  listed by the chain client among the outputs at the swap address, and no
  transaction the client knows may spend it, unconfirmed ones included. This
  holds for a lockup given with `TransactionOptions::with_lockup_tx` too,
  whose output was taken from the transaction without asking the chain
  client. Right after the broadcast the client may not list it yet: that
  fails with the retryable `Error::LockupNotVisible`, a known spend with
  `Error::LockupSpent`.
- `claim` reads the lockup again whatever the zero-conf option of the claim
  says. A lockup verified confirmed has to be confirmed and unspent still,
  also when the claim sets the zero-conf option; a lockup verified under the
  zero-conf option has to be listed and unspent still, as above. That read
  narrows the time in which an unconfirmed lockup can be replaced before the
  preimage is revealed, and does not close it: only a confirmation does. A
  zero-conf claim of a lockup that an earlier claim already spends in the
  mempool now fails with `Error::LockupSpent`.
- Zero-conf claims need `BitcoinClient::is_unspent` / `LiquidClient::is_unspent`,
  which the Electrum and Esplora clients implement; the trait defaults
  return an error, so a custom client without them fails every zero-conf
  claim.
- The script-path fallback of a chain swap restored without its refund side
  fetches the chain tip and reads the lockup again before it signs: at or
  after the timeout it fails with `Error::LockupTimeoutReached` unless
  `with_claim_after_timeout(true)` is set, and with that set it fails with
  `Error::LockupSpent` while a transaction spends the lockup, inside
  `Error::PreimageSent` when the cooperative request had gone out. It used
  the tip read before the cooperative request.
- `ReverseSwap::claim` and `ChainSwap::claim` check that the preimage opens
  the swap's hashlock and that the destination is an address of the chain
  client's network before anything else, so a claim with wrong inputs
  neither contacts Boltz nor falls back to the script path.
- `BtcSwapTx::new_claim_confirmed` fails with `Error::LockupNotConfirmed`
  while no output at the script is confirmed, as
  `LBtcSwapTx::new_claim_confirmed` does. It failed with
  `Error::Protocol("Bitcoin lockup not yet confirmed for this script")`.

- Every request to Boltz and Esplora goes through one path. Redirects are
  not followed: the clients the crate builds stop at a redirect, and a
  response that comes from one is an error even when a caller's own client
  (`with_client`) followed it. A response body over 32 MiB is refused while
  it is read. Esplora errors from that path are `Error::Esplora`.
- `BoltzApiClientV2::new(url, None)`, `default` and `with_client(.., None)`
  now give every request a deadline of `DEFAULT_BOLTZ_TIMEOUT` (30 s), body
  included, instead of none. Pass `Some(duration)` for another one; it is set
  per request and takes precedence over a timeout on a caller's client.
- A 2xx answer from Boltz whose body is not the expected JSON is
  `Error::JSON`; it was `Error::HTTPStatusNotSuccess` with the 2xx status.
  `get_chain_claim_tx_details` returns `Error::HTTPStatusNotSuccess` with
  Boltz's error for a non-2xx answer other than "server claim succeeded
  already" (still `Ok(None)`), instead of a JSON error about a missing
  field (#101).
- UniFFI (Python bindings): swaps are created, claimed and refunded through
  `SubmarineSwap`, `ReverseSwap` and `ChainSwap`, and the bindings no longer
  call the deprecated claim and refund API. Creating a swap through the
  bindings ran only the response validation: the timeouts were not checked
  against the chain tip, the magic routing hint of a reverse swap was not
  checked, and the invoice's network and expiry and the preimage were not
  checked before Boltz was contacted. `create` now runs every check of the
  library's `create`, and refuses a request whose chain is not on the chain
  client's network. Errors that came back as `Error.Generic` are distinct
  variants where they apply (see Added), so a caller can tell a state to
  retry from a refusal. Old → new under Breaking.

### Added
- `spent_outputs(chain_client)` on `SubmarineSwap` and `ReverseSwap`, and
  `ChainSwap::spent_claim_outputs` / `ChainSwap::spent_lockup_outputs`: every
  output at the address of the swap that a transaction the chain client knows
  spends, as `SpentOutput` (`txid`, `vout`, `amount_sat`, `spending_txid`,
  `spend_confirmed`, `spend_height`). It tells a lockup that was claimed or
  refunded from one that is not visible yet, and whose transaction spent it:
  compare `spending_txid` with the claim or refund the caller signed.
  `spend_height` with the tip height gives the confirmations of the spend.
  They call the new `BitcoinClient::get_spent_address_outputs` /
  `LiquidClient::get_spent_address_outputs`, which return
  `network::SpentUtxo` (built with `SpentUtxo::new` and a `network::Spend`)
  and are implemented for the Electrum and Esplora clients from the address
  history; the default body returns an error, so a custom client has to
  implement it for these methods. The Esplora clients read the first page of
  the address history, like their output listing.
- `unspent_outputs(chain_client)` on `SubmarineSwap` and `ReverseSwap`, and
  `ChainSwap::unspent_claim_outputs` / `ChainSwap::unspent_lockup_outputs`:
  every unspent output the chain client lists at the address of the swap, as
  `UnspentOutput` (`txid`, `vout`, `amount_sat`, `confirmed`). A claim spends
  one output; this shows what else was sent to the address. An output a
  transaction in the mempool spends is left out, which on Bitcoin calls
  `BitcoinClient::is_unspent`. On Liquid `amount_sat` is `None` for an output
  the swap's blinding key does not unblind to L-BTC.
- `SwapMasterKey::next_index(boltz)`: the swap key index to continue from
  after a restore or on a new device, the highest index Boltz has seen for
  the master xpub plus one (0 for none). It asks `swap/restore/index` with
  derivation path `"m"` and a gap limit of 100, so a run of 100 or more
  unused indices can hide later ones from Boltz. It is for a client without a
  counter of its own, and trusts Boltz not to answer too low. An index of
  2^31 - 1 or more is refused. The docs of `derive_swapkey` and
  `derive_liquid_swapkey` now say a fresh index is used for every swap key
  (two for a chain swap), from one counter for Bitcoin and Liquid, and why:
  with `Preimage::from_swap_key` a reused index repeats the preimage, so
  anyone who learned it can take the new swap.
- `swaps::boltz::DEFAULT_BOLTZ_TIMEOUT`.
- `util::lnurl::fetch_invoice_for_network(address, amount_msats, network)`:
  `fetch_invoice` that also refuses an invoice for another network.
- `swaps::validate_bolt12_invoice` checks that a BOLT12 invoice answers an
  offer: same offer, signed by its key, the exact amount, the network, and not
  expired. `util::bolt12::parse_bolt12_offer`.
- `BitcoinClient::is_unspent` and `LiquidClient::is_unspent`, implemented by
  the Electrum and Esplora clients. The default fails, so a late claim, a
  zero-conf claim and, on Bitcoin, `unspent_outputs` need a custom client to
  implement it.
- The amounts of a swap before it is created:
  `SubmarineFees::expected_amount`, `ReverseFees::onchain_amount` and
  `invoice_amount`, `ChainFees::server_lock_amount` and `user_lock_amount`,
  backed by the functions in `swaps::fees`. They are calculated as Boltz
  calculates them; Boltz's own figure can still differ by a satoshi, which
  the response validation allows, and the amount to act on is the one in the
  validated response.
- `SubmarineSwap`, `ReverseSwap` and `ChainSwap` (`swaps::swap`, re-exported
  from `swaps` and the crate root): one handle per swap that runs every
  check itself.
  - `create` posts the request and validates the response before returning
    it: script, address, key and hashlock binding, amounts against the
    request and the approved fees, BIP21, timeouts against the chain tip
    read through the caller's chain client, and for a reverse swap requested
    with an address signature the magic routing hint.
  - An amount is passed in one place only:
    `verify_server_lockup(chain_client, expected_amount_sat, options)`. It
    checks, through the caller's chain client, that Boltz's lockup pays the
    swap's script, is confirmed and unspent (unless that chain's zero-conf
    option is set), is L-BTC on Liquid, holds at least the expected amount
    and has not reached its timeout, and returns a `VerifiedLockup`.
  - `claim` takes the `VerifiedLockup` and no amount. It fetches the tip
    again and applies the timeout margin. The lockup is read once more
    through the chain client before anything is signed or sent to Boltz: one
    verified confirmed has to be confirmed and unspent still, and the claim
    fails with `Error::LockupNotConfirmed` / `Error::LockupSpent` otherwise;
    one verified under that chain's zero-conf option has to be listed and
    unspent still (see Changed). `ChainSwap::claim` takes the claim keys and, optionally, the
    refund keys and sets up the cooperative exchange itself, in place of
    `TransactionOptions::with_chain_claim`; a cooperative claim needs the
    refund keys whenever the swap has its lockup side.
  - `refund` (`SubmarineSwap`, `ChainSwap`) takes no amount.
    `SubmarineSwap::cooperative_claim` wraps `submarine_cooperative_claim`.
  - `from_script` rebuilds a swap from the caller's storage; the amount then
    comes from that storage, through `verify_server_lockup`.
  - `from_restore` rebuilds a swap from an entry of Boltz's restore endpoint.
    Such a swap trusts Boltz for the amount: `server_lockup` runs the same
    checks without an expected amount, and fails on any other swap. The
    amount the entry states, if any, is available
    (`restored_amount_sat`, `ChainSwap::restored_claim_amount_sat` /
    `restored_lockup_amount_sat`) and is not compared with the chain:
    `server_lockup` only uses it to pick the lockup among several outputs.
    `ChainSwap::from_restore` takes each side's public key as an `Option`
    and accepts an entry with only the claim or only the refund details;
    operations on the missing side fail with a clear error. A chain swap
    restored without its refund side claims without signing Boltz's claim,
    and falls back to the script path when Boltz does not co-sign, after
    reading the tip and the lockup again.
  - The amount rule is at-least, on a single output: the claim spends one
    lockup output, the largest qualifying one: on Liquid the largest L-BTC
    output the swap's blinding key unblinds. Outputs are not summed, so a lockup
    split over several outputs fails unless one of them alone holds the
    expected amount.
- A crate-private `validations` module holds every safety rule of a swap,
  one implementation each, in the order a swap meets them (creation,
  lockup, signing). It is not part of the public API: the swap handles and
  the builders call it. `TimeoutGuard` and `ZeroConfGuard` are exported
  from it as `swaps::TimeoutGuard` and `swaps::ZeroConfGuard`, and the
  functions that were public before keep their paths:
  `swaps::timeout::{validate_claim_timeout, validate_refund_timeout}`,
  `swaps::magic_routing::{validate_magic_routing_hint, verify_mrh_signature}`
  and `swaps::verify_submarine_preimage`.
- `ChainSwap::accept_quote(boltz_client, chain_client, fees)` accepts the
  quote Boltz offers for a chain swap created without amounts, or one whose
  lockup differs from the agreed amount, after checking it: the user's
  lockup is read through the caller's chain client (the user's own
  transaction, so it need not be confirmed), and the quote has to be at
  least what the pair's fees leave of the locked amount, less one satoshi
  of rounding allowance, and above zero. It returns the accepted amount,
  which is what `verify_server_lockup` takes. Nothing is posted for a quote
  that fails. `BoltzApiClientV2::accept_quote`, which posts whatever amount
  it is given, stays but is hidden from the docs.
- `ReverseSwap::verify_direct_payment(chain_client, txid, claim_address,
  blinding_key, expected_amount_sat, options)` verifies a payment made
  directly to the receiver's Liquid address under a magic routing hint,
  from the chain client's own copy of the transaction rather than the
  `transaction.direct` status or a transaction from Boltz: an output pays
  the address (the address of the swap request, for a swap made with
  `create`), in L-BTC, at least the expected amount, confirmed unless the
  Liquid zero-conf option is set. Returns a `DirectPayment` (txid, vout,
  amount, confirmed). The address has to come from a dedicated wallet that
  does not reuse addresses.
- `Error::LockupNotVisible` (UniFFI: `Error.LockupNotVisible`): a claim
  whose lockup the chain client does not see yet, for the caller to retry
  like `Error::LockupNotConfirmed`.
- `LBtcSwapTx::new_claim_confirmed`, the Liquid counterpart of
  `BtcSwapTx::new_claim_confirmed`. Backed by the new
  `LiquidClient::get_lockup_status`, which the Electrum and Esplora clients
  implement.
- `TransactionOptions::with_timeout_margin` and
  `TransactionOptions::with_claim_after_timeout` (UniFFI: `timeout_margin =
  3`, `claim_after_timeout = false`), with the same setters and
  `with_tip_height` on `BtcSwapTx` and `LBtcSwapTx`, backed by
  `swaps::timeout::TimeoutGuard`.
- `BtcSwapScript::timeout_height` and `LBtcSwapScript::timeout_height`.
- `BtcSwapTx::new_claim_confirmed` builds a claim from a confirmed lockup
  only, so Boltz cannot double-spend its lockup after the claim reveals the
  preimage. It fails, for the caller to retry, until the chain client sees
  the lockup confirmed. Backed by the new
  `BitcoinClient::get_confirmed_address_utxos`.
- `CreateReverseResponse::validate_magic_routing_hint` checks that the
  invoice carries the magic routing hint with our claim key, as the Boltz
  docs require of a receiver that sent an address signature. Without it,
  Boltz could put its own key in the hint and a payer would pay Boltz's
  address directly.
- Timeout bounds against the current tip:
  `CreateSubmarineResponse::validate_timeout`,
  `CreateReverseResponse::validate_timeout` and
  `CreateChainResponse::validate_timeouts`. A lockup Boltz funds must leave
  at least six hours to claim; a lockup the user funds must be refundable
  within fourteen days and not already. Backed by the new
  `BitcoinClient::get_tip_height` and `LiquidClient::get_tip_height`.
- The new client methods have default bodies that return an error, so
  existing client implementations keep compiling.
- `BoltzWsApi::shutdown` stops `run_ws_loop`, also while it waits to
  reconnect, and returns once the connection is closed. Requests made
  afterwards fail at once. (#170)
- UniFFI (Python bindings):
  - `SubmarineSwap`, `ReverseSwap` and `ChainSwap`, each with an async
    `create` and `from_script`. `ReverseSwap` and `ChainSwap` have
    `verify_server_lockup(chain_client, expected_amount_sat, options=None)`,
    which returns a `VerifiedLockup` (`swap_id`, `amount_sat`, `txid`,
    `vout`, `confirmed`, `tip_height`), and `claim`; `SubmarineSwap` and
    `ChainSwap` have `refund`; `SubmarineSwap.cooperative_claim`,
    `ChainSwap.accept_quote` and `ReverseSwap.verify_direct_payment`, which
    returns a `DirectPayment`. Accessors: `id`, `response`, `script` /
    `lockup_script` / `claim_script`, `SubmarineSwap.address`,
    `expected_amount`, `bip21`, `ReverseSwap.invoice`.
  - The records `ClaimParams`, `ChainClaimParams` and `RefundParams`.
  - `BoltzWsApi.shutdown()`.
  - `Error.Protocol`, `Error.PreimageSent` (`message`), `Error.HttpStatus`
    (`status`, `body`), `Error.Json`, `Error.ChainClient` (Electrum or
    Esplora), `Error.UpdatesLagged` (`skipped`) and `Error.UpdatesClosed`.
    `Error.Generic` is left for the rest.
  - `ClientConfig.bitcoin` and `ClientConfig.liquid` default to `None`, so a
    chain client for one chain is built without naming the other.

### Deprecated
- `util::lnurl::fetch_invoice(address, amount_msats)`: it does not check the
  invoice's network, so a service can return an invoice for another network.
  Use `fetch_invoice_for_network` with the network the payment is made on.
  Calls still work and now raise a deprecation warning.

### Deprecated
- The low-level claim and refund API, in favour of `SubmarineSwap`,
  `ReverseSwap` and `ChainSwap`. Calls still compile and behave as before,
  with a deprecation warning; the items become private in a later release.
  - `SwapScript::construct_claim` → `ReverseSwap::claim` / `ChainSwap::claim`.
  - `SwapScript::construct_refund` → `SubmarineSwap::refund` /
    `ChainSwap::refund`.
  - `SwapScript::submarine_cooperative_claim` →
    `SubmarineSwap::cooperative_claim`.
  - `SwapScript::cooperative_chain_claim` → `ChainSwap::claim` with
    `ChainClaimParams::refund_keys`, which signs Boltz's claim of the user's
    lockup in the same exchange.
  - `SwapScript::parse_lockup_transaction` →
    `ReverseSwap::verify_server_lockup` / `ChainSwap::verify_server_lockup`,
    which read Boltz's lockup through the caller's chain client.
  - `SwapScript::check_direct_transaction` →
    `ReverseSwap::verify_direct_payment`.
  - `BtcSwapTx` and `LBtcSwapTx`: `new_claim`, `new_claim_confirmed`,
    `new_claim_with_utxo` and `sign_claim` → `ReverseSwap::claim` /
    `ChainSwap::claim`; `new_refund`, `new_refund_with_utxo` and
    `sign_refund` → `SubmarineSwap::refund` / `ChainSwap::refund`;
    `partial_sign` → `SubmarineSwap::cooperative_claim` / `ChainSwap::claim`;
    `validate_lockup_amount` → `ReverseSwap::verify_server_lockup` /
    `ChainSwap::verify_server_lockup`; `broadcast` →
    `ChainClient::broadcast_tx`. `size` is not deprecated: it stays until the
    handles offer a size estimate. The `with_*` setters are not deprecated
    either; they only configure a value built with a deprecated constructor.
  - `BoltzApiClientV2::accept_quote`, which posts any amount unchecked →
    `ChainSwap::accept_quote`.

### Fixed
- `GetSwapResponse` no longer fails when Boltz gives a transaction without
  `hex`, as it does for a refund it cannot look up or a transaction on
  another kind of chain: `TransactionResponse::hex` is then empty.
- The Esplora Bitcoin client no longer fails to read the transactions of an
  address when one of them has an output without an address, such as
  `OP_RETURN`: `esplora::Output::scriptpubkey_address` is then empty.
- `BoltzApiClientV2::get_ws_url` changes only the scheme (`https` to `wss`,
  `http` to `ws`); it replaced every "http" in the URL.
- Websocket client (`BoltzWsApi`), so a status update is not missed while the
  connection looks fine:
  - `send_invoice_created`, `send_invoice_error`, `subscribe_swap` and
    `subscribe_offer` return the error when the request could not be sent.
    They returned `Ok(())`.
  - A failed resubscription after a reconnect no longer ends `run_ws_loop`
    for good; the loop reconnects. `is_connected` is true only while a
    connection is open and every tracked subscription was sent on it. It
    stayed true after the loop had stopped, and was true while connecting.
  - Dropping the last handle to the client stops `run_ws_loop` and closes the
    connection. The loop held the client alive, so it ran forever. (#170)
  - `run_ws_loop` returns at once when a loop already runs for the client or
    it was shut down.
  - Every reconnect after a failure (close frame, stream error, end of
    stream, failed connect, failed send, missing pong) waits
    `reconnect_delay`, doubled after each failed attempt up to 60 seconds (or
    `reconnect_delay` if longer), with random jitter. A close frame or a
    stream error reconnected at once. A pong resets the delay.
  - When nothing arrives between two keep-alive pings, the connection is
    treated as lost and reopened. A half-open connection looked alive.
  - An `unsubscribe` message from Boltz no longer removes tracked ids. It
    lists the ids still subscribed, and the client never asks to unsubscribe.
  - `updates()` carries only the swaps the client subscribed to, and holds
    1024 updates instead of 16, so updates of other swaps cannot push ours
    out.
- The BIP21 of a lockup may only hold what Boltz sends: the address, the
  amount (required unless the swap has none), a label or message, and on
  Liquid the L-BTC asset (required), under the scheme of the chain. Boltz
  could add `lightning=` or `pj=`, or a second spelling of `amount`, and have
  a wallet that pays the URI pay it outside the swap. Chain swaps did not
  check the scheme at all.
- LNURL requests need `https`, or `http` to an onion address, for the LNURL,
  its callback and every redirect. Over plain `http` anyone on the network
  path could answer with their own invoice. They also time out after 30
  seconds.
- `process_withdrawal` fails when the service refuses the withdrawal. It
  returned `Ok(())`.
- `fetch_invoice` checks the invoice as LUD-06 asks: its description hash
  has to be the SHA-256 of the service's metadata, and it must not be
  expired. An invoice with a plain description is refused
  (`LnurlError::DescriptionHashMissing`).
- LNURL requests are refused when the URL, the callback or a redirect names
  `localhost` or a loopback, private, link-local, shared or unspecified IP
  address. Onion addresses stay allowed. Only the URL is checked, not what a
  name resolves to.
- An invoice has to be for the network of the chain the coins are locked on.
  On a submarine swap Boltz could otherwise pay a testnet invoice with
  worthless coins and take the real ones locked for it. Checked for BOLT11
  and BOLT12, on submarine and reverse swaps.
- The invoice of a reverse swap must not be expired, and has to carry the
  description hash, or else the description, the swap was requested with.
- `SubmarineSwap::create` refuses an expired invoice, BOLT11 or BOLT12:
  before the request is sent and again on the response. Coins locked for
  an expired invoice stayed locked until the refund timeout.
  `CreateSubmarineResponse::validate` does not check the expiry, so a
  stored response stays valid after its invoice expired.
- A reverse swap requested without an invoice is rejected when the response
  carries none (`ReverseSwap::create` and `CreateReverseResponse::validate`).
  Every check of the invoice was skipped, and the swap had nothing to pay.
- `magic_routing::check_for_mrh` checks that the invoice is for the network
  of the chain passed and not expired, before asking Boltz for the BIP21.
- `SubmarineSwap::create`, `ReverseSwap::create` and `ChainSwap::create`
  check the request before contacting Boltz: the invoice's network and
  expiry, the preimage against the requested hash, both public keys of a
  chain swap. Boltz was sent the request first.
- BOLT12 invoices work in `SubmarineSwap::create`, which refused them:
  `Preimage::from_invoice_str` reads BOLT11 and BOLT12.
- An unconfirmed L-BTC output at the swap address no longer hides the
  confirmed lockup. Boltz knows the address and the blinding key, and could
  block a claim with a larger output that never confirms. Under zero-conf a
  confirmed output that holds the expected amount is claimed before a larger
  unconfirmed one, on Bitcoin too.
- A claim at or after the timeout (`with_claim_after_timeout`) fails with
  `Error::LockupSpent` when any transaction the chain client knows spends the
  lockup, an unconfirmed one included. Until now only a confirmed spend
  counted, so the claim could reveal the preimage while Boltz's refund was
  already in the mempool.
- The lockup of a swap on Liquid is chosen among every unspent output at
  the swap address: the largest that unblinds with the swap's blinding key to
  L-BTC. Until now the one output of the latest transaction was taken, so an
  output sent to the address afterwards took the place of the lockup. Boltz
  knows the address and the blinding key, and could have a quote measured
  against a small output of its own instead of the user's lockup
  (`ChainSwap::accept_quote`), or have a refund spend that output and leave
  the lockup behind; anyone could block a refund or a claim with an output
  the swap cannot unblind. `LiquidClient` gains `get_address_utxos`, which
  the Electrum and Esplora clients implement. Its default returns what
  `get_address_utxo` returns, so a custom client has to implement it to get
  this protection.
- A reverse swap requested without an address signature is rejected when its
  invoice carries a magic routing hint. Boltz could add a hint with its own
  key, and a payer following it would pay an address Boltz signed instead of
  the invoice. With an address signature, every magic routing hint of the
  invoice has to carry the claim key, not only the first.
- Cooperative submarine claims check that the preimage Boltz presents opens
  the hashlock of the swap script, in addition to the payment hash of the
  invoice. A swap rebuilt with `from_script` carries no invoice of its own,
  so until now the proof of payment was bound only to the invoice the caller
  passed. Applies to `SubmarineSwap::cooperative_claim` and
  `SwapScript::submarine_cooperative_claim`.
- `SwapScript::reverse_from_swap_resp` returns an error instead of panicking
  when a Liquid `onchain_amount` is below the estimated claim fee.
- The Esplora clients no longer parse the body of a failed response as
  data. A 404 for a transaction the server has not indexed yet was decoded
  as a transaction and surfaced as a decode error
  (`LiquidEncode(UnexpectedEof)`). Every call that reads a body now fails
  on a non-success status with `Error::Esplora` carrying the status and the
  first 200 characters of the body; 429 and 503 are retried as before.
  `EsploraBitcoinClient::broadcast_tx` reports a rejection the same way as
  the Liquid client.
- `LiquidClient::get_address_utxo` returns `Ok(None)` when the client knows
  no output for the address, as its contract says: the Electrum client
  returned `Err("No Transaction History")` and the Esplora client
  `Err("Esplora could not find a Liquid UTXO for script")`. A claim whose
  lockup is not visible yet now fails with `Error::LockupNotVisible` on
  both chains, where it failed with one of several `Error::Protocol`
  messages; a refund falls back to the chain-confirmed copy of Boltz's
  lockup transaction as before.
- `magic_routing::parse_bip21` no longer panics on a URI without a query or
  a parameter without a value. Malformed input and an `amount` or `assetid`
  given twice are `Error::Protocol`; an absent amount is still returned as
  zero.
- `magic_routing::check_for_mrh` checks what the BIP21 asks the payer for,
  not only the signature over its address: the amount has to be present,
  above zero and not above the invoice amount, the asset has to be the
  network's L-BTC on every Liquid network (it was unchecked on regtest),
  and the address has to be an address of the network. There is no lower
  bound on the amount: it is the receiver's figure and the payer pays
  exactly that.
- `SwapScript::check_direct_transaction` fails for a script that has no
  amount to compare with, where it returned `Ok(())` without checking
  anything, and broadcasts the transaction only after it passed the checks.
  `ReverseSwap::verify_direct_payment` is the supported way to verify a
  direct payment.
- `EsploraLiquidClient::broadcast_tx` no longer reports a rejected
  transaction as broadcast. It returned the response body as the txid
  without looking at the status, so a claim the node refused came back as
  `Ok` holding the error text. A non-success status is now an error that
  carries the body, and a success must parse as a txid.
- Claims no longer take their lockup UTXO from the Boltz API. `new_claim`
  on Bitcoin and Liquid used Boltz's copy of the lockup transaction when the
  chain client errored (and, on Liquid, when it saw no UTXO), checked only
  against Boltz's own txid; a cooperative claim then revealed the preimage
  for a lockup that may never have existed. A claim now fails, for the
  caller to retry, until its own chain client sees the lockup. Refunds keep
  the fallback: refunding our own lockup reveals no secret.
- Refunds no longer trust the Boltz API's copy of the lockup transaction.
  When the chain client errored (and, on Liquid, saw no UTXO), `new_refund`
  built the refund from the lockup transaction Boltz served. That
  transaction is now accepted only once the chain client returns it by
  txid, and the refunded output is read from the chain client's copy;
  otherwise the refund fails for the caller to retry.

- A confirmed output too small to be the lockup no longer hides a lockup
  that is still confirming. Anyone can send such an output to the swap
  address; when it confirmed first, verifying the lockup failed with an
  amount error (`Error::Protocol`) instead of the retryable
  `Error::LockupNotConfirmed`, on both chains. It now fails with
  `Error::LockupNotConfirmed` while an unconfirmed output holds the expected
  amount.
- The same for a swap restored through Boltz, which has no amount to check:
  `ReverseSwap::server_lockup` and `ChainSwap::server_lockup` took the
  largest confirmed output, so a small confirmed output sent to the address
  passed for Boltz's lockup while that was still confirming, and a claim
  revealed the preimage for it. Without zero-conf they now fail with
  `Error::LockupNotConfirmed` while an output larger than the largest
  confirmed one is unconfirmed, on both chains; see the next entry for a
  restore entry that states an amount. The deprecated
  `LBtcSwapTx::new_claim_confirmed` follows the same rule.
- A swap restored through Boltz could be held back until its timeout by a
  larger output that never confirms, which anyone can send to its address:
  `ReverseSwap::server_lockup` and `ChainSwap::server_lockup` waited for it.
  They now use the amount Boltz's restore entry states (`restored_amount_sat`,
  `ChainSwap::restored_claim_amount_sat`) to pick the output: the largest
  confirmed output is taken once it holds that amount, whatever else is at
  the address. The amount refuses nothing: while no confirmed output holds
  it, or the entry states none, they behave as before.
- `BtcSwapTx::new_claim_confirmed` takes the largest confirmed output at the
  script, not the first one the chain client lists.
- UniFFI (Python bindings): `ChainClient.broadcast_tx` ran outside the Tokio
  runtime, so broadcasting through an Esplora client aborted the process
  ("there is no reactor running"). Electrum was not affected.
- UniFFI (Python bindings): `BoltzWsUpdates.next()` never returned after
  `BoltzWsApi.shutdown()` while the client object was alive. It now returns
  the updates already received and then raises `Error.UpdatesClosed`.

### Dependencies
- The `lnurl` feature enables `lnurl-rs` with `async-https-rustls` instead of
  `async-https`, and its client asks for rustls. `async-https` turned on
  reqwest's `default-tls`, which made native-tls (OpenSSL on Linux and
  Android) the default of every reqwest client in the build, including the
  Boltz and Esplora clients.

### Breaking
- `BoltzApiClientV2::get_bolt12_invoice(req)` →
  `get_bolt12_invoice(req, network)`. It returned whatever Boltz sent; it now
  fails unless the invoice comes from the owner of the offer (see
  `validate_bolt12_invoice`). `magic_routing_hint` is `None` unless the key of
  the invoice signed its address.
- `SwapScript::construct_claim` accepts a lockup of at least the expected
  amount instead of exactly that amount, and takes the largest output. An
  exact amount let anyone block a claim by sending a larger output.
Source-breaking changes since `0.5.0`, old form first.

Options
- Mempool claims are opted into with
  `TransactionOptions::with_zero_conf(ZeroConfGuard { bitcoin, liquid })`.
  The forms that existed on trunk after `0.5.0` are removed:
  `with_zero_conf(bool)`, `with_zero_conf_bitcoin(bool)` and
  `with_zero_conf_liquid(bool)`.
- `SwapScript::construct_claim` requires a confirmed, unspent lockup unless
  the lockup's chain is opted into zero-conf, and fails with
  `Error::LockupNotConfirmed` / `Error::LockupSpent` otherwise.

Validation of create responses
- `CreateSubmarineResponse::validate(invoice, our_pubkey, chain)` →
  `validate(invoice, our_pubkey, chain, fees: &SubmarineFees)`.
- `CreateReverseResponse::validate(preimage, our_pubkey, chain)` →
  `validate(preimage, our_pubkey, chain, request: &CreateReverseRequest,
  fees: &ReverseFees)`.
- `CreateChainResponse::validate(claim_pubkey, refund_pubkey, from_chain,
  to_chain, preimage_hash)` → `validate(claim_pubkey, refund_pubkey,
  from_chain, to_chain, request: &CreateChainRequest, fees: &ChainFees)`.
- All three now fail on amounts outside the request and fees, and the
  submarine and chain ones on a `bip21` that does not match.

Claims and refunds
- `BtcSwapTx::sign_claim(keys, preimage, fee, is_cooperative)` →
  `sign_claim(keys, preimage, expected_amount: u64, fee, is_cooperative)`.
- `LBtcSwapTx::sign_claim(keys, preimage, fee, is_cooperative,
  is_discount_ct)` → `sign_claim(keys, preimage, expected_amount: u64, fee,
  is_cooperative, is_discount_ct)`.
- `BtcSwapTx` and `LBtcSwapTx` gained a public `timeout_guard` field;
  struct-literal construction must be updated.
- `SwapScript::construct_claim` fails without an expected lockup amount. A
  script from `SwapScript::from_bitcoin` / `from_liquid`, or of a chain swap
  created without amounts, needs
  `SwapScript::with_expected_lockup_amount(Amount)` first.
- Within the timeout margin of the lockup timeout a cooperative claim or
  refund is built on the script path. A claim at or after the timeout fails
  with `Error::LockupTimeoutReached` unless
  `TransactionOptions::with_claim_after_timeout(true)` is set. Cooperative
  signing without a known chain tip is refused.
- Liquid claims, refunds and `size` fail on a lockup that is not L-BTC.

Chain clients
- Claims and refunds call `BitcoinClient::get_tip_height` /
  `LiquidClient::get_tip_height`; the default bodies return an error.
- Confirmed Liquid claims call `LiquidClient::get_lockup_status(address,
  outpoint)`; the default body returns an error. The interim
  `LiquidClient::is_lockup_confirmed(address, txid)` is removed.

Errors
- `Error` gained `LockupNotConfirmed`, `LockupNotVisible`, `LockupSpent`
  and `LockupTimeoutReached`; exhaustive matches must be updated.
- `Error` gained `Lnurl(LnurlError)` (`error::LnurlError`): `InsecureUrl`,
  `LocalAddress`, `DescriptionHashMissing`, `DescriptionHashMismatch`,
  `AmountMismatch { requested_msats, invoice_msats }`,
  `WrongNetwork { expected, invoice }` and `InvoiceExpired`, each with a short
  English message. The LNURL URL and invoice checks return it where they
  returned `Error::Generic`; code matching on those messages must match the
  variant. Exhaustive matches must be updated.
- A claim whose lockup the chain client does not see fails with
  `Error::LockupNotVisible` instead of `Error::Protocol("Lockup UTXO not
  yet visible to the chain client")` (Liquid) or `Error::Protocol("No
  Bitcoin UTXO detected for this script")` (Bitcoin); code matching on
  those messages must match the variant.
- `Error` gained `PreimageSent(Box<Error>)`. A cooperative claim
  (`ReverseSwap::claim`, `ChainSwap::claim`, and the deprecated
  `SwapScript::construct_claim`, `BtcSwapTx::sign_claim` and
  `LBtcSwapTx::sign_claim`) that fails after its request with the preimage
  went to Boltz, a transport error included, returns it with the cause inside,
  where it returned the cause itself (`Error::HTTP`,
  `Error::HTTPStatusNotSuccess`, a refused partial signature). When the
  script-path fallback of a chain swap restored without its refund side fails
  after that, its error is returned inside `PreimageSent` too. Boltz may hold
  the preimage, so the claim has to go through before the lockup timeout; a
  claim with `TransactionOptions::with_cooperative(false)` spends the script
  path without Boltz. The library does not retry. Exhaustive matches must be
  updated.
- `Error` gained `LockupUnderfunded { swap_id, txid, vout, amount_sat,
  expected_sat }`. `verify_server_lockup` and the deprecated
  `SwapScript::construct_claim` return it for a lockup that holds less than
  expected, where they returned `Error::Protocol("Lockup amount is below the
  expected amount: ...")`. It names the swap and the output that was read, so
  it can be passed on to Boltz as it is. The message keeps its beginning and
  now reads `Lockup amount is below the expected amount: swap <id>, output
  <txid>:<vout> holds <n> sat, expected at least <m> sat`. Exhaustive matches
  must be updated.

Magic routing hints
- `magic_routing::parse_bip21` returns `Error::Protocol` where it returned
  `Error::Generic`, and fails on a repeated `amount` or `assetid`.
- `SwapScript::check_direct_transaction` fails for a script without an
  expected amount instead of returning `Ok(())`.

UniFFI (Python bindings)
- `BoltzApiClientV2.create_swap(request)`, `create_reverse_swap(request)` and
  `create_chain_swap(request)` → `await SubmarineSwap.create(boltz_api,
  chain_client, request, fees)`, `await ReverseSwap.create(boltz_api,
  chain_client, request, fees, preimage)` and `await
  ChainSwap.create(boltz_api, chain_client, request, fees)`. They return the
  swap handle; the validated response is `swap.response()`. The chains of the
  request have to be on the chain client's network.
- `SwapScript.construct_claim(preimage, SwapTransactionParams(...))` →
  `lockup = await swap.verify_server_lockup(chain_client,
  expected_amount_sat, options)`, then `await swap.claim(lockup,
  ClaimParams(keys, preimage, destination, fee, options), chain_client,
  boltz_api)` on a `ReverseSwap`, or with `ChainClaimParams(claim_keys,
  refund_keys, preimage, destination, fee, options)` on a `ChainSwap`. The
  expected amount is the response's `onchain_amount` / `claim_details.amount`
  or what `ChainSwap.accept_quote` returned, and the lockup has to hold at
  least that amount. A lockup verified under a chain's zero-conf option is
  claimed with that option set.
- `SwapScript.construct_refund(SwapTransactionParams(...))` →
  `swap.refund(RefundParams(keys, destination, fee, options), chain_client,
  boltz_api)` on a `SubmarineSwap` or `ChainSwap`.
- `SwapScript.submarine_cooperative_claim(swap_id, keys, invoice, boltz_api)`
  → `SubmarineSwap.cooperative_claim(keys, invoice, boltz_api)`.
- `SwapTransactionParams`, `ChainClaim` and `TransactionOptions.chain_claim`
  are removed. `output_address` is now `destination`; the swap id, chain
  client and Boltz client come from the handle and the call; `ChainSwap.claim`
  sets up the cooperative chain claim from `ChainClaimParams.refund_keys`.
- A stored swap is rebuilt with `SubmarineSwap.from_script(script, swap_id)`,
  `ReverseSwap.from_script(script, swap_id)` or
  `ChainSwap.from_script(lockup_script, claim_script, swap_id)`, from scripts
  built with `SwapScript.from_submarine` / `from_reverse` / `from_chain`.
- `SwapScript.with_expected_lockup_amount(amount_sat)`, which existed on
  trunk after `0.5.0`, is removed: the amount goes to `verify_server_lockup`.
- `TransactionOptions` gained `zero_conf: ZeroConfGuard?`
  (`ZeroConfGuard(bitcoin, liquid)`, replacing the `zero_conf`,
  `zero_conf_bitcoin` and `zero_conf_liquid` fields that existed on trunk
  after `0.5.0`), `timeout_margin` (default 3, zero is an error) and
  `claim_after_timeout`, and lost `chain_claim`.
- `Error` gained `Protocol`, `PreimageSent`, `LockupNotConfirmed`,
  `LockupNotVisible`, `LockupSpent`, `LockupTimeoutReached`, `HttpStatus`,
  `Json`, `ChainClient`, `UpdatesLagged` and `UpdatesClosed`. Errors that
  were `Error.Generic` are raised as these where they apply; code catching
  `Error.Generic` for them has to catch the variant:
  - `Protocol`: a failed check, among them a lockup that holds less than
    expected (`Error::LockupUnderfunded` of the library), and an address,
    invoice, key, hash, signature, locktime, transaction or blinding value
    that is refused.
  - `PreimageSent`: a cooperative claim that failed after the preimage went
    to Boltz. Claim again with `TransactionOptions(cooperative=False)`
    before the lockup timeout.
  - `HttpStatus`: a non-success answer from Boltz.
  - `ChainClient`: an Electrum or Esplora failure, including an Electrum
    server that cannot be reached when `ChainClient(...)` is built.
  - `UpdatesLagged` and `UpdatesClosed`: from `BoltzWsUpdates.next()`, when
    updates were dropped because the reader fell behind, and when there are
    no more.

## [0.5.0] - 2026-11-17

Must ship as `0.5.0`: this release is source-breaking and must not be
published on the `0.4.x` compatibility line.

### Added
- Boltz-free claim and refund constructors. `BtcSwapTx::new_claim_with_utxo`
  and `LBtcSwapTx::new_claim_with_utxo` are now public, and
  `BtcSwapTx::new_refund_with_utxo` / `LBtcSwapTx::new_refund_with_utxo` are
  new. They build the transaction from a caller-provided lockup UTXO with no
  `BoltzApiClientV2` in scope, so a script-path claim or refund can run
  without any Boltz API call; fetch the UTXO with
  `BtcSwapScript::fetch_utxos` / `LBtcSwapScript::fetch_utxo`.
- Multi-output claim and refund transactions. `BtcSwapTx` and `LBtcSwapTx`
  gained a `with_additional_outputs` builder taking `(address, satoshis)`
  pairs; `TransactionOptions::with_additional_outputs` forwards
  `(String, u64)` pairs through `construct_claim` / `construct_refund`. The
  primary output receives the remainder (input - fee - sum of additional
  outputs); additional outputs pay their fixed amounts in the given order.
  Output ordering: Bitcoin keeps the primary at index 0; Liquid claims order
  outputs [primary, additions.., fee] and refunds [fee, primary, additions..].
  Cooperative signing commits to every output.

### Changed
- Bitcoin transaction construction enforces balance (overflow, overspend)
  and rejects any output — the computed primary remainder included — below
  the dust threshold for its script type: an unrelayable swap transaction
  cannot confirm before the swap timeout, and for cooperative claims the
  preimage has already been shared by broadcast time.
- Liquid transaction construction now rejects a zero-valued primary output
  up front with a clear protocol error (previously it failed deep inside
  blinding); confidential outputs cannot carry less than 1 satoshi.
- The wrapper conversions of additional-output address strings validate the
  address network on Bitcoin and require confidential addresses on Liquid.
- Fixed `BtcSwapTx::new_claim_with_utxo` silently discarding the result of
  its claim-address network check; an address for the wrong network is now
  rejected.
- MuSig nonce generation and key conversions adapted to the `secp256k1`
  0.33 API, and the code to the `elements` 0.27 API; no behaviour change.
- Native, lint, test and WASM CI jobs are pinned to Rust 1.100.0, and the
  library and tests pass its strict Clippy.

### Dependencies
- Replaced the yanked `secp256k1` `0.32.0-beta.0` (MuSig) with `0.33.1`.
- Bumped `elements` from `0.26.2` to `0.27.0`, the version `lwk_wollet` 0.20
  uses, so crates depending on both no longer carry two `elements` versions.
- Bumped `electrum-client` from `0.25.0` to `0.25.2` (RUSTSEC-2026-0381);
  this moves `webpki-roots` to 1.0.11, which drops the compromised
  `emSign ECC Root CA - G3` from the bundled roots.
- Refreshed the compatible entries of `Cargo.lock`.

### Breaking
- `BtcSwapTx` and `LBtcSwapTx` gained a public `additional_outputs` field;
  struct-literal construction of these types must be updated (the
  constructors initialize it to an empty vector).
- `elements` types in the public API are now from `elements` 0.27; callers
  passing or receiving them must use `elements` 0.27.

## [0.4.1]

### Added
- `derivation_path` and `gap_limit` parameters on `post_swap_restore` and
  `post_swap_restore_index`. Pass `derivation_path = Some("m")` when the supplied
  xpub is already the swap-account key (`m/44/0/0/0`) so boltz derives
  `xpub/{index}` directly; omitting the path makes boltz apply its own default
  and match nothing.
- `invoice: Option<String>` field on `SwapRestoreResponse` (boltz returns it for
  submarine and reverse swaps).
- Tests for the swap-restore endpoints.

### Changed
- Boltz `regtest` submodule bumped to latest main.

### Dependencies
- Bumped `elements` from `0.25.0` to `0.26.2`.
- Bumped `lightning-invoice` from `0.32.0` to `0.34.0`.
- Bumped `electrum-client` from `0.21.0` to `0.25.0`.

### Removed
- The automated publish workflow.

### Breaking
- `post_swap_restore` and `post_swap_restore_index` gained `derivation_path` and
  `gap_limit` parameters; existing callers must pass them (`None, None` reproduces
  the previous behaviour).
- `SwapRestoreResponse` gained an `invoice` field; struct-literal construction of
  this type must be updated.

## [0.4.0]

### Added
- BOLT12 invoice support in `submarine_cooperative_claim`. New `LightningInvoice` enum (`Bolt11` / `Bolt12`) in `util::invoice`, plus a `util::bolt12::parse_bolt12_invoice` helper.
- `get_tx(txid)` on the `BitcoinClient` and `LiquidClient` traits, implemented for both Electrum and Esplora backends.
- Optional `transaction: Option<TransactionOut>` field on `ClaimDetails` and `RefundDetails`, plus a new `TransactionOut { id, vout }` struct, to support the extended swap-restore API response.
- Python bindings: `BtcLikeTransaction.hex()` and `BtcLikeTransaction.txid()`.

### Changed
- HTTP error reporting in `BoltzApiClientV2` unified across GET / POST / PATCH. Non-success responses now surface as `Error::HTTPStatusNotSuccess(StatusCode, Value)` carrying both status and the server-returned body (JSON or text), instead of `Error::HTTP(String)` with only the `error` field.
- `201 Created` responses are now treated as success.
- `macros` is published as `boltz-client-macros = "1.0.0"` on crates.io; the workspace no longer depends on it by path.
- Boltz `regtest` submodule bumped; submarine integration tests updated to cooperatively claim mainchain swaps (the new backend defers claims).
- CI now builds the language bindings.
- Removed the "early alpha" warning from the crate docs.

### Dependencies
- Added `lightning = "0.2.2"` (for BOLT12 parsing).
- Bumped `env_logger` from `0.7` to `0.11.8`.
- Locked `wasm-pack` version in tooling.

### Breaking
- `ClaimDetails` and `RefundDetails` gained a new field; struct-literal construction of these types must be updated.
- Boltz HTTP failures previously returned `Error::HTTP(String)`; they now return `Error::HTTPStatusNotSuccess(StatusCode, Value)`. The `Error::HTTP` variant still exists for other call sites, so callers that pattern-matched it for Boltz errors will silently stop matching.

## [0.3.1]

Baseline for this changelog. See git history for prior releases.
