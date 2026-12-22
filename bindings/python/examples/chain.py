import boltz_client
import asyncio
from datetime import datetime

electrum_btc = boltz_client.ClientConnection.ELECTRUM(
    boltz_client.ElectrumBuilder(url="localhost:19001", tls=False)
)
electrum_lbtc = boltz_client.ClientConnection.ELECTRUM(
    boltz_client.ElectrumBuilder(url="localhost:19002", tls=False)
)
network = boltz_client.Network.REGTEST
chain_client = boltz_client.ChainClient(
    boltz_client.ClientConfig(
        network=network, bitcoin=electrum_btc, liquid=electrum_lbtc
    )
)


async def verify_lockup(verify, attempts: int = 12):
    # The chain client can see the lockup later than Boltz reports it.
    for _ in range(attempts - 1):
        try:
            return await verify()
        except (
            boltz_client.Error.LockupNotConfirmed,
            boltz_client.Error.LockupNotVisible,
        ):
            await asyncio.sleep(5)
    return await verify()


async def main():
    # Initialize the Boltz API client
    boltz_api = boltz_client.BoltzApiClientV2.default(network)

    btc_chain = boltz_client.btc_chain_from_network(network)
    lbtc_chain = boltz_client.lbtc_chain_from_network(network)

    from_chain = btc_chain
    to_chain = lbtc_chain

    # Initialize WebSocket client
    ws_client = boltz_api.ws()

    # Generate a new key pair for the swap
    claim_keys = boltz_client.KeyPair()
    refund_keys = boltz_client.KeyPair()

    # Get the amount to swap from user
    amount = int(input("Enter amount in sats to swap: "))
    claim_address = input(
        f"Enter claim address for {'liquid' if to_chain.is_liquid() else 'bitcoin'}: "
    )

    # Generate a preimage for the swap
    preimage = boltz_client.Preimage()

    # Create a chain swap request
    request = boltz_client.CreateChainRequest(
        _from=from_chain,
        to=to_chain,
        preimage_hash=preimage.sha256(),
        claim_public_key=claim_keys.public(),
        refund_public_key=refund_keys.public(),
        user_lock_amount=amount,
    )

    print("\n=== Creating Chain Swap ===")
    pairs = await boltz_api.get_chain_pairs()
    pair = (pairs.lbtc if from_chain.is_liquid() else pairs.btc)[
        "L-BTC" if to_chain.is_liquid() else "BTC"
    ]
    swap = await boltz_client.ChainSwap.create(
        boltz_api, chain_client, request, pair.fees
    )
    response = swap.response()
    swap_id = swap.id()
    print(f"Swap ID: {swap_id}")
    print(f"Lockup Address: {response.lockup_details.lockup_address}")
    print(f"Claim Address: {claim_address}")

    print("\n=== Instructions ===")
    print(
        f"1. Send {amount} sats to the lockup address: {response.lockup_details.lockup_address}"
    )
    print("2. Wait for the swap to be confirmed")
    print("3. The funds will be sent to the claim address automatically")
    print("\nMonitoring swap status via WebSocket...")

    asyncio.create_task(ws_client.run_ws_loop())

    # Monitor the swap status via WebSocket. Take the updates before
    # subscribing: Boltz sends the current status at once.
    updates = ws_client.updates()
    await ws_client.subscribe_swap(swap_id)
    while True:
        update = await updates.next()
        status = update.status

        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] Swap Status: {status}")

        if status == "swap.created":
            print("\n=== Action Required ===")
            print(
                f"Please send {amount} sats to: {response.lockup_details.lockup_address}"
            )
            print("Waiting for your transaction...")

        elif status == "transaction.mempool":
            print("Transaction detected in mempool!")

        elif status == "transaction.confirmed":
            print("Transaction confirmed!")

        elif status == "transaction.server.mempool":
            print("Server transaction detected in mempool!")

        elif status == "transaction.server.confirmed":
            print("Server transaction confirmed!")

            # Construct and broadcast claim transaction
            print("\n=== Constructing Claim Transaction ===")

            lockup = await verify_lockup(
                lambda: swap.verify_server_lockup(
                    chain_client, response.claim_details.amount
                )
            )

            def claim_params(cooperative: bool):
                return boltz_client.ChainClaimParams(
                    claim_keys=claim_keys,
                    refund_keys=refund_keys,
                    preimage=preimage,
                    destination=claim_address,
                    fee=boltz_client.Fee.ABSOLUTE(200),
                    options=boltz_client.TransactionOptions(cooperative=cooperative),
                )

            try:
                claim_tx = await swap.claim(
                    lockup, claim_params(True), chain_client, boltz_api
                )
            except boltz_client.Error.PreimageSent:
                # Boltz may hold the preimage now: claim without it, before
                # the lockup timeout.
                claim_tx = await swap.claim(
                    lockup, claim_params(False), chain_client, boltz_api
                )
            print("Claim transaction constructed, broadcasting...")
            await chain_client.broadcast_tx(claim_tx)
            print("Claim transaction broadcast!")

        elif status == "transaction.claimed":
            print("\n=== Success! ===")
            print("Swap completed successfully!")
            print(f"Funds have been sent to {claim_address}")
            break

        elif status in [
            "transaction.lockupFailed",
            "transaction.failed",
            "transaction.refunded",
        ]:
            print("\n=== Swap Failed ===")
            print("The swap could not be completed")

            # Construct and broadcast refund transaction
            print("\n=== Constructing Refund Transaction ===")

            refund_address = input("Enter refund address: ")

            refund_tx = await swap.refund(
                boltz_client.RefundParams(
                    keys=refund_keys,
                    destination=refund_address,
                    fee=boltz_client.Fee.ABSOLUTE(200),
                ),
                chain_client,
                boltz_api,
            )
            print("Refund transaction constructed, broadcasting...")
            await chain_client.broadcast_tx(refund_tx)
            print("Refund transaction broadcast!")
            break

        elif status == "swap.expired":
            print("\n=== Swap Expired ===")
            print("The swap has expired")
            print(
                "If you sent funds to the lockup address, refund them with swap.refund"
            )
            break

    await ws_client.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
