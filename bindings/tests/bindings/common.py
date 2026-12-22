import boltz_client
import asyncio

network = boltz_client.Network.REGTEST
boltz_api = boltz_client.BoltzApiClientV2.default(network)
btc_chain = boltz_client.btc_chain_from_network(network)
lbtc_chain = boltz_client.lbtc_chain_from_network(network)

electrum_btc = boltz_client.ClientConnection.ELECTRUM(
    boltz_client.ElectrumBuilder(url="localhost:19001", tls=False)
)
electrum_lbtc = boltz_client.ClientConnection.ELECTRUM(
    boltz_client.ElectrumBuilder(url="localhost:19002", tls=False)
)
chain_client = boltz_client.ChainClient(
    boltz_client.ClientConfig(
        network=network, bitcoin=electrum_btc, liquid=electrum_lbtc
    )
)
esplora_client = boltz_client.ChainClient(
    boltz_client.ClientConfig(
        network=network,
        bitcoin=boltz_client.ClientConnection.ESPLORA(
            boltz_client.EsploraBuilder(url="http://localhost:4002/api")
        ),
        liquid=boltz_client.ClientConnection.ESPLORA(
            boltz_client.EsploraBuilder(url="http://localhost:4003/api")
        ),
    )
)


def pair_key(chain: boltz_client.Chain):
    return "L-BTC" if chain.is_liquid() else "BTC"


async def cli_docker(cmd: str):
    process = await asyncio.create_subprocess_shell(
        f'docker exec -i boltz-scripts bash -c "source /etc/profile.d/utils.sh && {cmd}"',
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    await process.wait()
    return (await process.stdout.read()).decode().strip("\n")


async def new_invoice(sats: int, expiry_secs: int = 3600):
    return await cli_docker(
        f"lncli-sim 1 addinvoice --expiry {expiry_secs} {sats} | jq -r '.payment_request'"
    )


async def pay_invoice(invoice: str):
    await cli_docker(f"lncli-sim 1 payinvoice --force {invoice}")


async def chain_cli(chain: boltz_client.Chain, cmd: str):
    return await cli_docker(
        f"{'bitcoin' if chain.is_bitcoin() else 'elements'}-cli-sim-client {cmd}"
    )


async def getnewaddress(chain: boltz_client.Chain):
    return await chain_cli(chain, "getnewaddress")


async def sendtoaddress(chain: boltz_client.Chain, address: str, amount: int):
    btc_amount = f"{amount / 100_000_000:.8f}"
    return await chain_cli(chain, f"sendtoaddress {address} {btc_amount}")


async def mine_block():
    await cli_docker("bitcoin-cli-sim-client -generate 1")
    await cli_docker("elements-cli-sim-client -generate 1")


async def delay():
    await asyncio.sleep(5)


async def verify_lockup(verify, attempts: int = 12):
    for _ in range(attempts - 1):
        try:
            return await verify()
        except (
            boltz_client.Error.LockupNotConfirmed,
            boltz_client.Error.LockupNotVisible,
        ) as e:
            print("Lockup not ready, retrying:", e)
            await delay()
    return await verify()


async def expect_error(call, error):
    try:
        await call
    except error:
        return
    raise AssertionError(f"expected {error.__name__}")


async def expect_closed(updates: boltz_client.BoltzWsUpdates):
    # After shutdown the updates already received are still returned.
    while True:
        try:
            await asyncio.wait_for(updates.next(), timeout=10)
        except boltz_client.Error.UpdatesClosed:
            return


async def shutdown_wakes_reader(
    ws_client: boltz_client.BoltzWsApi, updates: boltz_client.BoltzWsUpdates
):
    # A reader already waiting in next() has to return once the client is
    # shut down.
    reader = asyncio.create_task(expect_closed(updates))
    await asyncio.sleep(1)
    await ws_client.shutdown()
    await asyncio.wait_for(reader, timeout=30)


async def next_status(updates: boltz_client.BoltzWsUpdates, status: str):
    # 5s per event flakes on loaded CI runners (the first event regularly
    # takes longer than that right after subscribing); 60s still fails fast
    # when an event genuinely never comes.
    while True:
        try:
            update = await asyncio.wait_for(updates.next(), timeout=60)
        except asyncio.TimeoutError:
            raise TimeoutError(f"Timeout waiting for status '{status}'")
        print("Waiting for status", update.status)
        if update.status == status:
            return update
