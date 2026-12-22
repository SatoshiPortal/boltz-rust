import asyncio
import boltz_client
from common import *


async def swap(
    from_chain: boltz_client.Chain,
    to_chain: boltz_client.Chain,
    refund: bool = False,
    cooperative: bool = True,
    rebuild: bool = False,
):
    claim_address = await getnewaddress(to_chain)

    ws_client = boltz_api.ws()
    claim_keys = boltz_client.KeyPair()
    refund_keys = boltz_client.KeyPair()
    amount = 1000000
    preimage = boltz_client.Preimage()
    request = boltz_client.CreateChainRequest(
        _from=from_chain,
        to=to_chain,
        preimage_hash=preimage.sha256(),
        claim_public_key=claim_keys.public(),
        refund_public_key=refund_keys.public(),
        user_lock_amount=amount,
    )

    pairs = await boltz_api.get_chain_pairs()
    pair = (pairs.lbtc if from_chain.is_liquid() else pairs.btc)[pair_key(to_chain)]
    swap = await boltz_client.ChainSwap.create(
        boltz_api, chain_client, request, pair.fees
    )
    response = swap.response()
    swap_id = swap.id()
    if rebuild:
        lockup_script = boltz_client.SwapScript.from_chain(
            from_chain,
            boltz_client.Side.LOCKUP,
            response.lockup_details,
            refund_keys.public(),
        )
        claim_script = boltz_client.SwapScript.from_chain(
            to_chain,
            boltz_client.Side.CLAIM,
            response.claim_details,
            claim_keys.public(),
        )
        swap = boltz_client.ChainSwap.from_script(lockup_script, claim_script, swap_id)
        assert swap.id() == swap_id
        assert swap.response() is None

    asyncio.create_task(ws_client.run_ws_loop())

    # The receiver must exist BEFORE subscribing: the broadcast channel only
    # delivers events sent after the receiver was created, and boltz pushes
    # swap.created immediately on subscription.
    updates = ws_client.updates()
    await ws_client.subscribe_swap(swap_id)

    await next_status(updates, "swap.created")

    send_amount = amount // 2 if refund else amount
    await sendtoaddress(from_chain, response.lockup_details.lockup_address, send_amount)

    if refund:
        await next_status(updates, "transaction.lockupFailed")

        await delay()

        refund_address = await getnewaddress(from_chain)

        refund_tx = await swap.refund(
            boltz_client.RefundParams(
                keys=refund_keys,
                destination=refund_address,
                fee=boltz_client.Fee.ABSOLUTE(200),
            ),
            chain_client,
            boltz_api,
        )
        txid = await chain_client.broadcast_tx(refund_tx)
        print(f"Refund Transaction ID: {txid}")
        assert txid is not None
    else:
        await next_status(updates, "transaction.mempool")
        await mine_block()

        await next_status(updates, "transaction.confirmed")

        await next_status(updates, "transaction.server.mempool")
        await mine_block()

        await next_status(updates, "transaction.server.confirmed")

        lockup = await verify_lockup(
            lambda: swap.verify_server_lockup(
                chain_client, response.claim_details.amount
            )
        )
        assert lockup.confirmed()

        await expect_error(
            swap.claim(
                lockup,
                boltz_client.ChainClaimParams(
                    claim_keys=claim_keys,
                    refund_keys=None,
                    preimage=preimage,
                    destination=claim_address,
                    fee=boltz_client.Fee.ABSOLUTE(200),
                ),
                chain_client,
                boltz_api,
            ),
            boltz_client.Error.Protocol,
        )
        claim_tx = await swap.claim(
            lockup,
            boltz_client.ChainClaimParams(
                claim_keys=claim_keys,
                refund_keys=refund_keys if cooperative else None,
                preimage=preimage,
                destination=claim_address,
                fee=boltz_client.Fee.ABSOLUTE(200),
                options=boltz_client.TransactionOptions(cooperative=cooperative),
            ),
            chain_client,
            boltz_api,
        )
        txid = await chain_client.broadcast_tx(claim_tx)
        print(f"Claim Transaction ID: {txid}")

    await ws_client.shutdown()


async def main():
    await swap(btc_chain, lbtc_chain, False)
    await swap(lbtc_chain, btc_chain, False)
    await swap(btc_chain, lbtc_chain, False, cooperative=False)
    await swap(lbtc_chain, btc_chain, False, rebuild=True)
    await swap(btc_chain, lbtc_chain, True)
    await swap(lbtc_chain, btc_chain, True, rebuild=True)


if __name__ == "__main__":
    asyncio.run(main())
