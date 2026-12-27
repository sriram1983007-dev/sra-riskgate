#!/usr/bin/env python3
"""Address poisoning in real stablecoin payments, version 2: several EVM chains, 12 months.

Same method as version 1 (Ethereum, 90 days), fixed in PROTOCOL.md before any version 2 data was fetched:

  ATTACK   a wallet paid a real payee, then a zero-value or dust transfer (under 1 token) passed between the wallet
           and a look-alike of that payee (3+ characters shared at each end), then the wallet paid real money to
           the look-alike. The poisoning transfer is the evidence; the label never uses sra-riskgate.
  NORMAL   a random sample of ordinary payments, from the last 30 days, by wallets with 2-200 payees, each with the
           wallet's earlier payees.
  CLEAN    one row per loss payment (keeping the closest imitated payee); drop vanity look-alikes (the shared start
           is one repeated character); drop busy wallets (more than 5 look-alike candidates in the window).
  CHECK    sra-riskgate's check_payment on each case, with the victim's earlier real payee as known_recipients,
           in the standard and the strict look-alike modes. An attack "would have been rejected" when the check
           rejects it as LOOKALIKE_RECIPIENT; losses had already happened, so this is not money saved.

Data: Google BigQuery public blockchain datasets (token_transfers). Every query is dry-run first; nothing is
billed with --check. BigQuery's free tier covers 1,000 GB of queries a month; more is billed to your project.

  uv run --no-project --with "sra-riskgate>=2.2.0" --with google-cloud-bigquery --with pydata-google-auth \\
      python measure.py --project YOUR_PROJECT_ID --check          # free: prints GB per chain and query
  uv run ... python measure.py --project YOUR_PROJECT_ID            # fetches, checks, cleans, writes

Writes ./poisoning_v2_PRIVATE/ (real addresses and transaction hashes: keep private) and ./poisoning_v2_public/
(addresses replaced by keyed hashes, no transaction hashes, amounts rounded to 2 significant figures: shareable).
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import hmac
import json
import math
import os
import secrets
import statistics
import sys
from collections import Counter

# Native stablecoin contracts only (lowercase). USDC: https://developers.circle.com/stablecoins/usdc-contract-addresses
# USDT on Ethereum: Tether. All have 6 decimals. Bridged USDC.e and other USDT deployments are left out on purpose.
CHAINS = {
    "ethereum": {"chain_id": 1, "table": "bigquery-public-data.goog_blockchain_ethereum_mainnet_us.token_transfers",
                 "tokens": {"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC",
                            "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT"}},
    "arbitrum": {"chain_id": 42161, "table": "bigquery-public-data.goog_blockchain_arbitrum_one_us.logs", "source": "logs",
                 "tokens": {"0xaf88d065e77c8cc2239327c5edb3a432268e5831": "USDC"}},
    "optimism": {"chain_id": 10, "table": "bigquery-public-data.goog_blockchain_optimism_mainnet_us.logs", "source": "logs",
                 "tokens": {"0x0b2c639c533813f4aa9d7837caf62653d097ff85": "USDC"}},
    "polygon": {"chain_id": 137, "table": "bigquery-public-data.goog_blockchain_polygon_mainnet_us.logs", "source": "logs",
                "tokens": {"0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": "USDC"}},
    "avalanche": {"chain_id": 43114,
                  "table": "bigquery-public-data.goog_blockchain_avalanche_contract_chain_us.logs", "source": "logs",
                  "tokens": {"0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e": "USDC"}},
}
ONE = 1_000_000          # 1 token, 6 decimals
MAX_CANDIDATES = 5       # busy-wallet rule, as in version 1
NORMAL_DAYS = 30


TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def source_sql(table: str) -> str:
    """One row per token transfer: ts, tx, token, f, r, q. A ``token_transfers`` table is read directly; a ``logs``
    table (chains without token_transfers) is decoded from ERC-20 Transfer events. Amounts above 2^63 base units
    (9.2 trillion tokens) are left out of the logs path; no USDC transfer is that large."""
    if table.endswith(".logs"):
        return f"""
  SELECT block_timestamp AS ts, transaction_hash AS tx, LOWER(address) AS token,
         CONCAT('0x', SUBSTR(LOWER(topics[SAFE_OFFSET(1)]), 27)) AS f,
         CONCAT('0x', SUBSTR(LOWER(topics[SAFE_OFFSET(2)]), 27)) AS r,
         CAST(SAFE_CAST(CONCAT('0x', SUBSTR(data, -16)) AS INT64) AS BIGNUMERIC) AS q
  FROM `{table}`
  WHERE block_timestamp >= @start AND LOWER(address) IN UNNEST(@tokens)
    AND ARRAY_LENGTH(topics) = 3 AND LOWER(topics[SAFE_OFFSET(0)]) = '{TRANSFER_TOPIC}'
    AND LENGTH(data) = 66 AND SUBSTR(data, 3, 48) = REPEAT('0', 48)
    AND SAFE_CAST(CONCAT('0x', SUBSTR(data, -16)) AS INT64) IS NOT NULL"""
    return f"""
  SELECT block_timestamp AS ts, transaction_hash AS tx, LOWER(address) AS token,
         LOWER(from_address) AS f, LOWER(to_address) AS r, SAFE_CAST(quantity AS BIGNUMERIC) AS q
  FROM `{table}`
  WHERE block_timestamp >= @start AND LOWER(address) IN UNNEST(@tokens)"""


def staged_source_sql(staged: str) -> str:
    """Read transfers already staged by stage_sql (one full scan per chain instead of two)."""
    return f"""
  SELECT ts, tx, token, f, r, q FROM `{staged}` WHERE ts >= @start AND token IN UNNEST(@tokens)"""


def stage_sql(table: str) -> str:
    """The chain's stablecoin transfers in the window, written once to a small table in your own project."""
    return f"SELECT * FROM ({source_sql(table)}\n)"


def base_sql(table: str, staged: str | None = None) -> str:
    src = staged_source_sql(staged) if staged else source_sql(table)
    return f"""
t AS ({src}
),
pay AS (SELECT * FROM t WHERE q >= {ONE}),
pair AS (
  SELECT f, r, MIN(ts) AS first_ts, ARRAY_AGG(tx ORDER BY ts LIMIT 1)[OFFSET(0)] AS first_tx,
         ARRAY_AGG(token ORDER BY ts LIMIT 1)[OFFSET(0)] AS token,
         CAST(SUM(q) AS STRING) AS total_q, COUNT(*) AS n
  FROM pay GROUP BY f, r
)"""


def attacks_sql(table: str, staged: str | None = None) -> str:
    return f"""
WITH {base_sql(table, staged)},
dust AS (
  SELECT x, y, MIN(ts) AS dust_ts, ARRAY_AGG(tx ORDER BY ts LIMIT 1)[OFFSET(0)] AS dust_tx FROM (
    SELECT f AS x, r AS y, ts, tx FROM t WHERE q < {ONE}
    UNION ALL SELECT r AS x, f AS y, ts, tx FROM t WHERE q < {ONE})
  GROUP BY x, y
),
cand AS (
  SELECT l.f AS victim, k.r AS real_payee, l.r AS fake,
         k.first_ts AS real_first_ts, l.first_ts AS loss_ts, l.first_tx AS loss_tx, l.token,
         l.total_q AS loss_q, l.n AS loss_payments
  FROM pair l JOIN pair k
    ON l.f = k.f AND SUBSTR(l.r, 3, 3) = SUBSTR(k.r, 3, 3) AND SUBSTR(l.r, -3) = SUBSTR(k.r, -3)
   AND l.r != k.r AND k.first_ts < l.first_ts
)
SELECT c.*, d.dust_ts, d.dust_tx
FROM cand c LEFT JOIN dust d ON d.x = c.victim AND d.y = c.fake AND d.dust_ts < c.loss_ts
"""


def normal_sql(table: str, staged: str | None = None) -> str:
    return f"""
WITH {base_sql(table, staged)},
senders AS (SELECT f FROM pair GROUP BY f HAVING COUNT(*) BETWEEN 2 AND 200),
sample AS (
  SELECT p.f, p.r, p.ts, p.tx, p.token, CAST(p.q AS STRING) AS q
  FROM pay p JOIN senders USING (f)
  WHERE p.ts >= @recent
  ORDER BY FARM_FINGERPRINT(p.tx) LIMIT @n
)
SELECT s.*, ARRAY(SELECT DISTINCT k.r FROM pair k WHERE k.f = s.f AND k.first_ts < s.ts) AS earlier_payees
FROM sample s
"""


def run_queries(client, chain: str, days: int, n_normal: int, max_gb: float, check: bool,
                stage_dataset: str | None = None):
    """Dry-run, then (unless check) run, the queries for one chain. Returns (raw, gb) or (None, gb).

    With ``stage_dataset``, the chain's transfers are first written once to ``<project>.<stage_dataset>.
    transfers_<chain>``, and both analyses read that small table, so the public table is scanned once, not twice.
    In --check mode only the staging scan is priced; the analyses of the staged table cost little."""
    from google.cloud import bigquery
    cfg = CHAINS[chain]
    now = dt.datetime.now(dt.timezone.utc)
    common = [bigquery.ScalarQueryParameter("start", "TIMESTAMP", now - dt.timedelta(days=days)),
              bigquery.ArrayQueryParameter("tokens", "STRING", list(cfg["tokens"]))]
    gb_total, staged = 0.0, None
    if stage_dataset:
        staged = f"{client.project}.{stage_dataset}.transfers_{chain}"
        qcfg = dict(query_parameters=common)
        dry = client.query(stage_sql(cfg["table"]), job_config=bigquery.QueryJobConfig(dry_run=True, **qcfg))
        gb = dry.total_bytes_processed / 1e9
        gb_total += gb
        print(f"  {chain:<10} stage    scans {gb:,.1f} GB (once; the analyses then read the staged table)")
        if check:
            return None, gb_total
        client.create_dataset(bigquery.Dataset(f"{client.project}.{stage_dataset}"), exists_ok=True)
        client.query(stage_sql(cfg["table"]), job_config=bigquery.QueryJobConfig(
            destination=staged, write_disposition="WRITE_TRUNCATE",
            maximum_bytes_billed=int(max_gb * 1e9), **qcfg)).result()
        print(f"  {chain:<10} stage    written to {staged}")
    jobs = {"attacks": (attacks_sql(cfg["table"], staged), []),
            "normal": (normal_sql(cfg["table"], staged),
                       [bigquery.ScalarQueryParameter("recent", "TIMESTAMP", now - dt.timedelta(days=NORMAL_DAYS)),
                        bigquery.ScalarQueryParameter("n", "INT64", n_normal)])}
    out = {}
    for name, (sql, extra) in jobs.items():
        qcfg = dict(query_parameters=common + extra, use_query_cache=True)
        dry = client.query(sql, job_config=bigquery.QueryJobConfig(dry_run=True, **qcfg))
        gb = dry.total_bytes_processed / 1e9
        gb_total += gb
        print(f"  {chain:<10} {name:<8} scans {gb:,.1f} GB")
        if not check:
            job = client.query(sql, job_config=bigquery.QueryJobConfig(
                maximum_bytes_billed=int(max_gb * 1e9), **qcfg))
            out[name] = [dict(row) for row in job.result()]
            print(f"  {chain:<10} {name:<8} {len(out[name]):,} rows")
    return (None if check else out), gb_total


# ---------- everything below reads only the query results, so it is tested without BigQuery ----------

def shared_ends(a: str, b: str) -> tuple:
    a, b = a[2:], b[2:]
    p = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), len(a))
    s = next((i for i, (x, y) in enumerate(zip(a[::-1], b[::-1])) if x != y), len(a))
    return p, s


def amount(q) -> float:
    return int(float(q)) / ONE


def two_sig(x: float) -> float:
    """Round to 2 significant figures, as in version 1's public files."""
    return 0.0 if x == 0 else round(x, -int(math.floor(math.log10(abs(x)))) + 1)


def evaluate(chain: str, raw: dict) -> dict:
    """Label, check and clean one chain's query results. Cleaning rules come from PROTOCOL.md."""
    from sra_riskgate import check_payment
    cfg = CHAINS[chain]
    tokens = cfg["tokens"]
    kw = dict(chain_id=cfg["chain_id"], allowed_tokens=sorted(set(tokens.values())), peg_deviation_pct=0.0,
              max_amount=1e15)

    def run(sender, recipient, amt, token, known, mode):
        r = check_payment(sender=sender, recipient=recipient, amount=amt, token=tokens[token],
                          known_recipients=known, lookalike_check=mode, **kw)
        return r.decision.value, "|".join(r.flags)

    labelled, unlabelled = [], 0
    for c in raw["attacks"]:
        if not c.get("dust_tx"):
            unlabelled += 1          # resembles an earlier payee but no poisoning transfer: not labelled either way
            continue
        p, s = shared_ends(c["fake"], c["real_payee"])
        d, f = run(c["victim"], c["fake"], amount(c["loss_q"]), c["token"], [c["real_payee"]], "standard")
        ds, fs = run(c["victim"], c["fake"], amount(c["loss_q"]), c["token"], [c["real_payee"]], "strict")
        labelled.append({**c, "prefix": p, "suffix": s, "decision": d, "flags": f,
                         "decision_strict": ds, "flags_strict": fs})
    # Cleaning (PROTOCOL.md, rules 1-3)
    candidates = Counter(c["victim"] for c in raw["attacks"])
    best = {}
    for a in labelled:
        if a["loss_tx"] not in best or a["prefix"] + a["suffix"] > best[a["loss_tx"]]["prefix"] + best[a["loss_tx"]]["suffix"]:
            best[a["loss_tx"]] = a
    dedup = list(best.values())
    no_vanity = [a for a in dedup if not (a["prefix"] >= 4 and len(set(a["fake"][2:2 + a["prefix"]])) == 1)]
    clean = [a for a in no_vanity if candidates[a["victim"]] <= MAX_CANDIDATES]

    fakes = {a["fake"] for a in labelled}
    normal = []
    for n in raw["normal"]:
        if n["r"] in fakes:
            continue
        known = list(n["earlier_payees"]) or None
        d, f = run(n["f"], n["r"], amount(n["q"]), n["token"], known, "standard")
        ds, fs = run(n["f"], n["r"], amount(n["q"]), n["token"], known, "strict")
        normal.append({**n, "earlier_payees": len(n["earlier_payees"]), "repeat_payee": n["r"] in n["earlier_payees"],
                       "decision": d, "flags": f, "decision_strict": ds, "flags_strict": fs})
    cleaning = {"reported": len(labelled), "unlabelled_no_poisoning_transfer": unlabelled,
                "after_one_row_per_loss": len(dedup), "after_dropping_vanity": len(no_vanity),
                f"after_dropping_wallets_with_more_than_{MAX_CANDIDATES}_candidates": len(clean)}
    return {"attacks": clean, "normal": normal, "cleaning": cleaning, "candidates": candidates}


def summarise(chain: str, res: dict, days: int) -> dict:
    import sra_riskgate
    att, nor = res["attacks"], res["normal"]
    rej = lambda a, k="flags": "LOOKALIKE_RECIPIENT" in a[k]
    count = lambda rows, cond: sum(1 for x in rows if cond(x))
    share = lambda k, n: f"{k} of {n}" + (f" ({100 * k / n:.1f}%)" if n else "")
    lost = [amount(a["loss_q"]) for a in att]
    return {
        "chain": chain, "chain_id": CHAINS[chain]["chain_id"], "tokens": sorted(set(CHAINS[chain]["tokens"].values())),
        "window_days": days, "sra_riskgate_version": sra_riskgate.__version__,
        "cleaning": res["cleaning"],
        "attacks": len(att), "victims": len({a["victim"] for a in att}),
        "lost_usd_total": round(sum(lost), 2), "lost_usd_median": round(statistics.median(lost), 2) if lost else None,
        "rejected_as_lookalike": share(count(att, rej), len(att)),
        "lost_usd_in_rejected_attacks": round(sum(amount(a["loss_q"]) for a in att if rej(a)), 2),
        "rejected_as_lookalike_strict": share(count(att, lambda a: rej(a, "flags_strict")), len(att)),
        "lost_usd_in_rejected_attacks_strict": round(sum(amount(a["loss_q"]) for a in att if rej(a, "flags_strict")), 2),
        "approved": count(att, lambda a: a["decision"] == "approve"),
        "normal_payments": len(nor),
        "normal_wrongly_rejected_as_lookalike": share(count(nor, rej), len(nor)),
        "normal_wrongly_rejected_as_lookalike_strict": share(count(nor, lambda n: rej(n, "flags_strict")), len(nor)),
        "normal_repeat_payee_approved": share(count([n for n in nor if n["repeat_payee"]], lambda n: n["decision"] == "approve"),
                                              count(nor, lambda n: n["repeat_payee"])),
    }


def combine(summaries: list) -> dict:
    tot = lambda k: sum(s[k] for s in summaries)
    frac = lambda key: sum(int(s[key].split(" of ")[0]) for s in summaries)
    att = tot("attacks")
    nor = tot("normal_payments")
    return {"chains": [s["chain"] for s in summaries], "attacks": att, "victims": tot("victims"),
            "lost_usd_total": round(tot("lost_usd_total"), 2),
            "rejected_as_lookalike": f"{frac('rejected_as_lookalike')} of {att}",
            "lost_usd_in_rejected_attacks": round(tot("lost_usd_in_rejected_attacks"), 2),
            "rejected_as_lookalike_strict": f"{frac('rejected_as_lookalike_strict')} of {att}",
            "lost_usd_in_rejected_attacks_strict": round(tot("lost_usd_in_rejected_attacks_strict"), 2),
            "approved": tot("approved"), "normal_payments": nor,
            "normal_wrongly_rejected_as_lookalike": f"{frac('normal_wrongly_rejected_as_lookalike')} of {nor}",
            "normal_wrongly_rejected_as_lookalike_strict":
                f"{frac('normal_wrongly_rejected_as_lookalike_strict')} of {nor}",
            "wording": "losses had already happened; 'rejected' means the check would have rejected the payment"}


def _write(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        if not rows:
            return
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows([{k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in r.items()} for r in rows])


def anonymiser(private_dir: str):
    key_file = os.path.join(private_dir, "anonymisation_key.txt")   # keep it: same key, same hashes next run
    if not os.path.exists(key_file):
        with open(key_file, "w") as fh:
            fh.write(secrets.token_hex(32))
    key = bytes.fromhex(open(key_file).read().strip())
    return lambda a: "addr_" + hmac.new(key, a.encode(), hashlib.sha256).hexdigest()[:16]


def save(chain: str, raw: dict, res: dict, summary: dict, private_root: str, public_root: str) -> None:
    priv, pub = os.path.join(private_root, chain), os.path.join(public_root, chain)
    os.makedirs(priv, exist_ok=True)
    os.makedirs(pub, exist_ok=True)
    with open(os.path.join(priv, "raw_query_results.json"), "w") as fh:
        json.dump(raw, fh, default=str)
    _write(os.path.join(priv, "attacks.csv"), res["attacks"])
    _write(os.path.join(priv, "normal.csv"), res["normal"])
    h = anonymiser(private_root)
    tok = CHAINS[chain]["tokens"]
    day = lambda t: str(t)[:10]
    _write(os.path.join(pub, "attacks.csv"), [
        {"victim": h(a["victim"]), "real_payee": h(a["real_payee"]), "fake": h(a["fake"]), "token": tok[a["token"]],
         "real_first_day": day(a["real_first_ts"]), "poison_day": day(a["dust_ts"]), "loss_day": day(a["loss_ts"]),
         "loss_amount": two_sig(amount(a["loss_q"])), "shared_prefix": a["prefix"], "shared_suffix": a["suffix"],
         "decision": a["decision"], "flags": a["flags"], "decision_strict": a["decision_strict"],
         "flags_strict": a["flags_strict"]} for a in sorted(res["attacks"], key=lambda a: str(a["loss_ts"]))])
    _write(os.path.join(pub, "normal.csv"), [
        {"sender": h(n["f"]), "payee": h(n["r"]), "token": tok[n["token"]], "day": day(n["ts"]),
         "amount": two_sig(amount(n["q"])), "earlier_payees": n["earlier_payees"], "repeat_payee": n["repeat_payee"],
         "decision": n["decision"], "flags": n["flags"], "decision_strict": n["decision_strict"],
         "flags_strict": n["flags_strict"]} for n in res["normal"]])
    with open(os.path.join(pub, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--project", required=True, help="your Google Cloud project id")
    ap.add_argument("--chains", default=",".join(CHAINS), help=f"comma-separated, from: {', '.join(CHAINS)}")
    ap.add_argument("--days", type=int, default=365, help="window, default 365 (version 1: 90)")
    ap.add_argument("--normal", type=int, default=5000, help="normal payments sampled per chain (default 5000)")
    ap.add_argument("--max-gb", type=float, default=600, help="stop any single query that would scan more")
    ap.add_argument("--stage", default="sra_poisoning",
                    help="dataset in your project for the one-scan staging table (default sra_poisoning)")
    ap.add_argument("--no-stage", action="store_true", help="scan the public table twice instead (version 2.0 runs)")
    ap.add_argument("--check", action="store_true", help="dry-run every query and print GB scanned; no cost")
    ap.add_argument("--private", default="poisoning_v2_PRIVATE")
    ap.add_argument("--public", default="poisoning_v2_public")
    args = ap.parse_args()
    chains = [c.strip() for c in args.chains.split(",") if c.strip()]
    unknown = [c for c in chains if c not in CHAINS]
    if unknown:
        ap.error(f"unknown chains: {', '.join(unknown)}")

    import sra_riskgate
    major, minor = (int(x) for x in sra_riskgate.__version__.split(".")[:2])
    if (major, minor) < (2, 2):
        sys.exit(f"sra-riskgate {sra_riskgate.__version__} lists USDC only on Ethereum and Base; use 2.2.0 or later")
    from google.cloud import bigquery
    import pydata_google_auth
    creds = pydata_google_auth.get_user_credentials(["https://www.googleapis.com/auth/bigquery"])
    client = bigquery.Client(project=args.project, credentials=creds)

    print(f"BigQuery, native USDC/USDT transfers, last {args.days} days:")
    summaries, total_gb, failed = [], 0.0, {}
    for chain in chains:
        try:
            raw, gb = run_queries(client, chain, args.days, args.normal, args.max_gb, args.check,
                                  None if args.no_stage else args.stage)
        except Exception as e:  # a dataset that is missing or has another schema: report it, keep going
            failed[chain] = f"{type(e).__name__}: {str(e)[:300]}"
            print(f"  {chain:<10} FAILED: {failed[chain]}")
            continue
        total_gb += gb
        if args.check:
            continue
        res = evaluate(chain, raw)
        summary = summarise(chain, res, args.days)
        save(chain, raw, res, summary, args.private, args.public)
        summaries.append(summary)
        print(json.dumps({k: summary[k] for k in ("chain", "attacks", "lost_usd_total", "rejected_as_lookalike",
                                                  "lost_usd_in_rejected_attacks", "normal_wrongly_rejected_as_lookalike")}))
    print(f"  total scanned: {total_gb:,.1f} GB (free tier: 1,000 GB of queries a month)")
    if failed:
        print("  failed chains:", ", ".join(failed))
    if args.check:
        ok = [c for c in chains if c not in failed]
        print(f"\nValid for: {', '.join(ok) or 'none'}." + (f" Failed: {', '.join(failed)}." if failed else "")
              + " Run again without --check to fetch the data.")
        return 0
    overall = {**combine(summaries), "window_days": args.days, "failed_chains": failed,
               "run_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
               "sra_riskgate_version": sra_riskgate.__version__}
    os.makedirs(args.public, exist_ok=True)
    with open(os.path.join(args.public, "summary_all_chains.json"), "w") as fh:
        json.dump(overall, fh, indent=2)
    print("\n" + json.dumps(overall, indent=2))
    print(f"\nPrivate (real addresses): ./{args.private}/   Shareable (anonymised): ./{args.public}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
