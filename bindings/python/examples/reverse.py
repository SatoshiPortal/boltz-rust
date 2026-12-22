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

    to_chain = boltz_client.btc_chain_from_network(network)

    # Initialize WebSocket client
    ws_client = boltz_api.ws()

    # Generate a new key pair for the swap
    key_pair = boltz_client.KeyPair()

    # Get the amount to swap from user
    amount = int(input("Enter amount in sats to swap: "))

    claim_address = input(
        f"Enter claim address for {'liquid' if to_chain.is_liquid() else 'bitcoin'}: "
    )

    preimage = boltz_client.Preimage()

    # Create a reverse swap request
    request = boltz_client.CreateReverseRequest(
        invoice_amount=amount,
        _from=boltz_client.btc_chain_from_network(network),
        to=to_chain,
        preimage_hash=preimage.sha256(),
        claim_public_key=key_pair.public(),
    )

    print("\n=== Creating Reverse Swap ===")
    pairs = await boltz_api.get_reverse_pairs()
    pair = pairs.btc["L-BTC" if to_chain.is_liquid() else "BTC"]
    swap = await boltz_client.ReverseSwap.create(
        boltz_api, chain_client, request, pair.fees, preimage
    )
    response = swap.response()
    swap_id = swap.id()
    print(f"Swap ID: {swap_id}")
    print(f"Lockup Address: {response.lockup_address}")
    print(f"Lightning Invoice: {swap.invoice()}")

    print("\n=== Instructions ===")
    print("1. Pay the Lightning invoice above")
    print("2. Wait for the swap to be confirmed")
    print("3. The funds will be sent to your lockup address automatically")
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
            print(f"Please pay the Lightning invoice: {swap.invoice()}")
            print("Waiting for your payment...")

        elif status == "transaction.mempool":
            print("Transaction detected in mempool!")
            print("Waiting for transaction to be confirmed... (mine a block)")

        elif status == "transaction.confirmed":
            print("Lockup transaction confirmed!")

            lockup = await verify_lockup(
                lambda: swap.verify_server_lockup(chain_client, response.onchain_amount)
            )

            def claim_params(cooperative: bool):
                return boltz_client.ClaimParams(
                    keys=key_pair,
                    preimage=preimage,
                    destination=claim_address,
                    fee=boltz_client.Fee.ABSOLUTE(200),
                    options=boltz_client.TransactionOptions(cooperative=cooperative),
                )

            try:
                tx = await swap.claim(
                    lockup, claim_params(True), chain_client, boltz_api
                )
            except boltz_client.Error.PreimageSent:
                # Boltz may hold the preimage now: claim without it, before
                # the lockup timeout.
                tx = await swap.claim(
                    lockup, claim_params(False), chain_client, boltz_api
                )

            print("Transaction signed, broadcasting...")
            tx_id = await chain_client.broadcast_tx(tx)
            print(f"Transaction ID: {tx_id}")

        elif status == "invoice.settled":
            print("\n=== Success! ===")
            print("Swap completed successfully!")
            print(f"Funds have been sent to {claim_address}")
            break

        elif status in [
            "invoice.expired",
            "transaction.failed",
            "transaction.refunded",
        ]:
            print("\n=== Swap Failed ===")
            print("The swap could not be completed")
            break

        elif status == "swap.expired":
            print("\n=== Swap Expired ===")
            print("The swap has expired; the invoice was not settled")
            break

    await ws_client.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
