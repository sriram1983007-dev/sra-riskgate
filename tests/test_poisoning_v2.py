"""The version 2 poisoning measurement's labelling, cleaning and summaries (no BigQuery: hand-made rows)."""
import importlib.util
import json
import pathlib

spec = importlib.util.spec_from_file_location(
    "measure", pathlib.Path(__file__).resolve().parents[1] / "eval" / "poisoning_v2" / "measure.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

USDC = "0xaf88d065e77c8cc2239327c5edb3a432268e5831"   # Arbitrum native USDC
V = "0x" + "1" * 40
REAL = "0xab12" + "c" * 32 + "9f3e"
FAKE7 = "0xab12" + "d" * 32 + "9f3e"           # 4+4 shared: standard rule rejects
FAKE6 = "0xab1" + "e" * 34 + "f3e"             # 3+3 shared: only strict rejects
T = "2026-06-01T00:00:00+00:00"


def att(fake, tx, q="5000000000", dust=True, victim=V):
    return {"victim": victim, "real_payee": REAL, "fake": fake, "real_first_ts": T, "loss_ts": "2026-07-01T00:00:00",
            "loss_tx": tx, "token": USDC, "loss_q": q, "loss_payments": 1,
            "dust_ts": "2026-06-15T00:00:00" if dust else None, "dust_tx": "0xdust" if dust else None}


def raw():
    return {"attacks": [att(FAKE7, "0xa"), att(FAKE6, "0xb", q="250000000"), att(FAKE7, "0xc", dust=False)],
            "normal": [{"f": "0x" + "2" * 40, "r": REAL, "ts": T, "tx": "0xn1", "token": USDC, "q": "10000000",
                        "earlier_payees": [REAL]},
                       {"f": "0x" + "3" * 40, "r": "0x" + "4" * 40, "ts": T, "tx": "0xn2", "token": USDC, "q": "7000000",
                        "earlier_payees": [REAL]}]}


def test_label_check_and_summary():
    res = m.evaluate("arbitrum", raw())
    assert res["cleaning"]["unlabelled_no_poisoning_transfer"] == 1
    assert len(res["attacks"]) == 2
    s = m.summarise("arbitrum", res, 365)
    assert s["attacks"] == 2 and s["lost_usd_total"] == 5250.0
    assert s["rejected_as_lookalike"].startswith("1 of 2") and s["lost_usd_in_rejected_attacks"] == 5000.0
    assert s["rejected_as_lookalike_strict"].startswith("2 of 2") and s["lost_usd_in_rejected_attacks_strict"] == 5250.0
    assert s["approved"] == 0
    assert s["normal_wrongly_rejected_as_lookalike"].startswith("0 of 2")
    assert s["normal_repeat_payee_approved"].startswith("1 of 1")


def test_cleaning_rules():
    r = raw()
    r["attacks"].append(att(FAKE7, "0xa"))                                   # same loss twice: one row kept
    r["attacks"].append(att("0xab12" + "0" * 32 + "9f3e", "0xv", victim="0x" + "5" * 40))  # not vanity
    vanity_real = "0x0000" + "c" * 32 + "9f3e"
    v = att("0x0000" + "d" * 32 + "9f3e", "0xvan", victim="0x" + "6" * 40)
    v["real_payee"] = vanity_real
    r["attacks"].append(v)                                                   # vanity: dropped
    busy = "0x" + "9" * 40
    r["attacks"] += [att(FAKE7, f"0xbusy{i}", victim=busy) for i in range(6)]  # busy wallet: dropped
    res = m.evaluate("arbitrum", r)
    txs = {a["loss_tx"] for a in res["attacks"]}
    assert txs == {"0xa", "0xb", "0xv"}


def test_public_files_are_anonymised(tmp_path):
    res = m.evaluate("arbitrum", raw())
    s = m.summarise("arbitrum", res, 365)
    m.save("arbitrum", raw(), res, s, str(tmp_path / "priv"), str(tmp_path / "pub"))
    pub = (tmp_path / "pub" / "arbitrum" / "attacks.csv").read_text()
    assert "0x" not in pub and "addr_" in pub
    assert json.loads((tmp_path / "pub" / "arbitrum" / "summary.json").read_text())["attacks"] == 2
    assert m.two_sig(5234.0) == 5200.0 and m.two_sig(0.0) == 0.0


def test_combine():
    s = m.summarise("arbitrum", m.evaluate("arbitrum", raw()), 365)
    c = m.combine([s, s])
    assert c["attacks"] == 4 and c["rejected_as_lookalike"] == "2 of 4" and c["lost_usd_total"] == 10500.0


def test_sql_uses_the_chain_table():
    for name, cfg in m.CHAINS.items():
        assert cfg["table"] in m.attacks_sql(cfg["table"]) and "@tokens" in m.normal_sql(cfg["table"])
        assert all(t == t.lower() and len(t) == 42 for t in cfg["tokens"])


def test_logs_source_for_chains_without_token_transfers():
    sql = m.attacks_sql(m.CHAINS["arbitrum"]["table"])
    assert ".logs`" in sql and m.TRANSFER_TOPIC in sql and "topics[SAFE_OFFSET(2)]" in sql
    assert "from_address" in m.attacks_sql(m.CHAINS["ethereum"]["table"])


def test_staged_queries_read_the_staged_table():
    staged = "proj.sra_poisoning.transfers_arbitrum"
    a = m.attacks_sql(m.CHAINS["arbitrum"]["table"], staged)
    assert f"`{staged}`" in a and ".logs`" not in a
    s = m.stage_sql(m.CHAINS["arbitrum"]["table"])
    assert ".logs`" in s and m.TRANSFER_TOPIC in s
