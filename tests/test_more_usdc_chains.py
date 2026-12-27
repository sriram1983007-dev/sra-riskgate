"""Native USDC on Arbitrum, OP Mainnet, Polygon PoS and Avalanche C-Chain (2.2.0)."""
import pytest

from sra_riskgate import check_payment
from sra_riskgate.chains import USDC_ADDRESSES, chain_id_from_network, is_usdc, stablecoin

CIRCLE = {  # https://developers.circle.com/stablecoins/usdc-contract-addresses
    42161: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
    10: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
    137: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
    43114: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E",
}
REAL = "0x" + "ab12" + "c" * 32 + "9f3e"
FAKE = "0x" + "ab12" + "d" * 32 + "9f3e"
SENDER = "0x" + "1" * 40


@pytest.mark.parametrize("cid", sorted(CIRCLE))
def test_native_usdc_listed(cid):
    assert USDC_ADDRESSES[cid] == CIRCLE[cid]
    assert stablecoin("USDC", cid) == (CIRCLE[cid], 6)
    assert is_usdc(cid, CIRCLE[cid].lower())


@pytest.mark.parametrize("cid", sorted(CIRCLE))
def test_checks_run_on_new_chains(cid):
    kw = dict(chain_id=cid, sender=SENDER, amount=500, token="USDC", known_recipients=[REAL])
    assert check_payment(recipient=REAL, **kw).decision.value == "approve"
    r = check_payment(recipient=FAKE, **kw)
    assert r.decision.value == "reject" and "LOOKALIKE_RECIPIENT" in r.flags


def test_bridged_usdc_e_is_not_usdc():
    assert not is_usdc(42161, "0xff970a61a04b1ca14834a43f5de4533ebddb5cc8")   # USDC.e on Arbitrum
    assert not is_usdc(137, "0x2791bca1f2de4661ed88a30c99a7a9449aa84174")     # USDC.e on Polygon


def test_network_names():
    assert [chain_id_from_network(n) for n in ("arbitrum", "optimism", "polygon", "avalanche")] == [42161, 10, 137, 43114]
