import asyncio

from common import *


async def swap(from_chain: boltz_client.Chain, refund: bool, rebuild: bool = False):
    ws_client = boltz_api.ws()

    key_pair = boltz_client.KeyPair()

    invoice = await new_invoice(50000)

    request = boltz_client.CreateSubmarineRequest(
        _from=from_chain,
        to=btc_chain,
        invoice=invoice,
        refund_public_key=key_pair.public(),
    )

    pairs = await boltz_api.get_submarine_pairs()
    pair = (pairs.lbtc if from_chain.is_liquid() else pairs.btc)["BTC"]
    swap = await boltz_client.SubmarineSwap.create(
        boltz_api, chain_client, request, pair.fees
    )
    swap_id = swap.id()
    address = swap.address()
    expected_amount = swap.expected_amount()
    if rebuild:
        script = boltz_client.SwapScript.from_submarine(
            from_chain, swap.response(), key_pair.public()
        )
        swap = boltz_client.SubmarineSwap.from_script(script, swap_id)
        assert swap.id() == swap_id
        assert swap.response() is None

    asyncio.create_task(ws_client.run_ws_loop())

    # The receiver must exist BEFORE subscribing: the broadcast channel only
    # delivers events sent after the receiver was created, and boltz pushes
    # swap.created immediately on subscription.
    updates = ws_client.updates()
    await ws_client.subscribe_swap(swap_id)

    await next_status(updates, "invoice.set")

    await sendtoaddress(
        from_chain,
        address,
        expected_amount // 2 if refund else expected_amount,
    )

    if refund:
        await next_status(updates, "transaction.lockupFailed")
        await delay()

        refund_address = await getnewaddress(from_chain)

        tx = await swap.refund(
            boltz_client.RefundParams(
                keys=key_pair,
                destination=refund_address,
                fee=boltz_client.Fee.ABSOLUTE(200),
            ),
            chain_client,
            boltz_api,
        )

        txid = await chain_client.broadcast_tx(tx)
        assert txid is not None
    else:
        await next_status(updates, "transaction.mempool")
        await mine_block()

        await next_status(updates, "transaction.claim.pending")
        await swap.cooperative_claim(key_pair, invoice, boltz_api)

        await next_status(updates, "transaction.claimed")
        await delay()

    await ws_client.shutdown()


async def refused_before_boltz():
    key_pair = boltz_client.KeyPair()
    pairs = await boltz_api.get_submarine_pairs()
    fees = pairs.btc["BTC"].fees

    expired = await new_invoice(50000, expiry_secs=1)
    await asyncio.sleep(3)
    await expect_error(
        boltz_client.SubmarineSwap.create(
            boltz_api,
            chain_client,
            boltz_client.CreateSubmarineRequest(
                _from=btc_chain,
                to=btc_chain,
                invoice=expired,
                refund_public_key=key_pair.public(),
            ),
            fees,
        ),
        boltz_client.Error.Protocol,
    )

    mainnet = boltz_client.btc_chain_from_network(boltz_client.Network.MAINNET)
    await expect_error(
        boltz_client.SubmarineSwap.create(
            boltz_api,
            chain_client,
            boltz_client.CreateSubmarineRequest(
                _from=mainnet,
                to=mainnet,
                invoice=await new_invoice(50000),
                refund_public_key=key_pair.public(),
            ),
            fees,
        ),
        boltz_client.Error.Protocol,
    )


async def main():
    await refused_before_boltz()
    await swap(btc_chain, False)
    await swap(lbtc_chain, False)
    await swap(btc_chain, True, rebuild=True)
    await swap(lbtc_chain, True)


if __name__ == "__main__":
    asyncio.run(main())
