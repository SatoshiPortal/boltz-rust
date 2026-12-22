import boltz_client
import asyncio
from common import *


async def swap(
    to_chain: boltz_client.Chain,
    chain_client: boltz_client.ChainClient = chain_client,
    rebuild: bool = False,
):
    ws_client = boltz_api.ws()

    key_pair = boltz_client.KeyPair()
    amount = 1000000
    preimage = boltz_client.Preimage()

    request = boltz_client.CreateReverseRequest(
        invoice_amount=amount,
        _from=btc_chain,
        to=to_chain,
        preimage_hash=preimage.sha256(),
        claim_public_key=key_pair.public(),
    )

    pairs = await boltz_api.get_reverse_pairs()
    swap = await boltz_client.ReverseSwap.create(
        boltz_api,
        chain_client,
        request,
        pairs.btc[pair_key(to_chain)].fees,
        preimage,
    )
    swap_id = swap.id()
    response = swap.response()
    invoice = swap.invoice()
    if rebuild:
        script = boltz_client.SwapScript.from_reverse(
            to_chain, response, key_pair.public()
        )
        swap = boltz_client.ReverseSwap.from_script(script, swap_id)
        assert swap.id() == swap_id
        assert swap.response() is None

    asyncio.create_task(ws_client.run_ws_loop())

    # The receiver must exist BEFORE subscribing: the broadcast channel only
    # delivers events sent after the receiver was created, and boltz pushes
    # swap.created immediately on subscription.
    updates = ws_client.updates()
    await ws_client.subscribe_swap(swap_id)

    await next_status(updates, "swap.created")

    asyncio.create_task(pay_invoice(invoice))

    await next_status(updates, "transaction.mempool")

    options = boltz_client.TransactionOptions(
        zero_conf=boltz_client.ZeroConfGuard(bitcoin=True, liquid=True)
    )
    lockup = await verify_lockup(
        lambda: swap.verify_server_lockup(
            chain_client, response.onchain_amount, options
        )
    )
    assert lockup.swap_id() == swap_id
    assert not lockup.confirmed()

    await expect_error(
        swap.verify_server_lockup(chain_client, response.onchain_amount),
        boltz_client.Error.LockupNotConfirmed,
    )
    await expect_error(
        swap.verify_server_lockup(chain_client, response.onchain_amount + 1, options),
        boltz_client.Error.Protocol,
    )

    claim_address = await getnewaddress(to_chain)
    await expect_error(
        swap.claim(
            lockup,
            boltz_client.ClaimParams(
                keys=key_pair,
                preimage=preimage,
                destination="not an address",
                fee=boltz_client.Fee.ABSOLUTE(200),
                options=options,
            ),
            chain_client,
            boltz_api,
        ),
        boltz_client.Error.Protocol,
    )
    await expect_error(
        swap.claim(
            lockup,
            boltz_client.ClaimParams(
                keys=key_pair,
                preimage=boltz_client.Preimage(),
                destination=claim_address,
                fee=boltz_client.Fee.ABSOLUTE(200),
                options=options,
            ),
            chain_client,
            boltz_api,
        ),
        boltz_client.Error.Protocol,
    )
    tx = await swap.claim(
        lockup,
        boltz_client.ClaimParams(
            keys=key_pair,
            preimage=preimage,
            destination=claim_address,
            fee=boltz_client.Fee.ABSOLUTE(200),
            options=options,
        ),
        chain_client,
        boltz_api,
    )

    await chain_client.broadcast_tx(tx)

    await next_status(updates, "invoice.settled")
    await shutdown_wakes_reader(ws_client, updates)
    await expect_closed(updates)


def chain_client_config():
    one_chain = boltz_client.ChainClient(
        boltz_client.ClientConfig(network=network, bitcoin=electrum_btc)
    )
    assert one_chain is not None

    unreachable = boltz_client.ClientConnection.ELECTRUM(
        boltz_client.ElectrumBuilder(url="localhost:1", tls=False, timeout=2)
    )
    try:
        boltz_client.ChainClient(
            boltz_client.ClientConfig(network=network, bitcoin=unreachable)
        )
    except boltz_client.Error.ChainClient:
        return
    raise AssertionError("expected ChainClient")


async def main():
    chain_client_config()
    await swap(btc_chain)
    await swap(lbtc_chain)
    await swap(btc_chain, esplora_client)
    await swap(lbtc_chain, esplora_client, rebuild=True)


if __name__ == "__main__":
    asyncio.run(main())
