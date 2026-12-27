#!/usr/bin/env python3
"""Post-hoc review of the version 2 attack set: two exclusions found by inspecting the results, reported beside
(never instead of) the protocol's figures. Reads poisoning_v2_PRIVATE/<chain>/attacks.csv; writes
poisoning_v2_public/<chain>/review.json.

  NEAR-IDENTICAL   the look-alike shares 20+ of 40 characters with the real payee. No address generator gets near
                   that; these are payments to a mistyped address (two swapped characters), usually after the
                   sender's own small test transfer, not poisoning.
  PAYEE ELSEWHERE  the "look-alike" is itself a real payee in another labelled case: a family of related addresses
                   that wallets pay interchangeably (for example contract deployments sharing a vanity pattern),
                   not an attacker's address.

    python review.py [--chains ethereum]
"""
import argparse
import csv
import hashlib
import hmac
import json
import os
import statistics

ONE = 1_000_000


def review(rows):
    amt = lambda r: int(float(r["loss_q"])) / ONE
    real = {r["real_payee"] for r in rows}
    near = [r for r in rows if int(r["prefix"]) + int(r["suffix"]) >= 20]
    near_ids = {id(r) for r in near}
    elsewhere = [r for r in rows if r["fake"] in real and id(r) not in near_ids]
    out_ids = near_ids | {id(r) for r in elsewhere}
    kept = [r for r in rows if id(r) not in out_ids]
    rej = lambda r: "LOOKALIKE_RECIPIENT" in r["flags"]
    xs = sorted((amt(r) for r in kept), reverse=True)
    total = sum(xs)
    reasons = {id(r): "near_identical" for r in near} | {id(r): "payee_elsewhere" for r in elsewhere}
    return reasons, {
        "excluded_near_identical": {"cases": len(near), "lost_usd": round(sum(map(amt, near)), 2)},
        "excluded_payee_elsewhere": {"cases": len(elsewhere), "lost_usd": round(sum(map(amt, elsewhere)), 2)},
        "attacks": len(kept), "victims": len({r["victim"] for r in kept}),
        "lost_usd_total": round(total, 2), "lost_usd_median": round(statistics.median(xs), 2) if xs else None,
        "rejected_as_lookalike": f"{sum(map(rej, kept))} of {len(kept)}",
        "lost_usd_in_rejected_attacks": round(sum(amt(r) for r in kept if rej(r)), 2),
        "approved": sum(r["decision"] == "approve" for r in kept),
        "largest_loss_share_pct": round(100 * xs[0] / total, 1) if xs else None,
        "note": "post-hoc exclusions after inspecting the results; the protocol's figures stand beside these",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--chains", default="ethereum")
    ap.add_argument("--private", default="poisoning_v2_PRIVATE")
    ap.add_argument("--public", default="poisoning_v2_public")
    a = ap.parse_args()
    for chain in a.chains.split(","):
        rows = list(csv.DictReader(open(os.path.join(a.private, chain, "attacks.csv"))))
        reasons, res = review(rows)
        os.makedirs(os.path.join(a.public, chain), exist_ok=True)
        json.dump(res, open(os.path.join(a.public, chain, "review.json"), "w"), indent=2)
        # Which published (anonymised) attacks the review excludes, by the same keyed hashes as attacks.csv
        key = bytes.fromhex(open(os.path.join(a.private, "anonymisation_key.txt")).read().strip())
        h = lambda x: "addr_" + hmac.new(key, x.encode(), hashlib.sha256).hexdigest()[:16]
        with open(os.path.join(a.public, chain, "review_exclusions.csv"), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["victim", "fake", "loss_day", "reason"])
            for r in rows:
                if id(r) in reasons:
                    w.writerow([h(r["victim"]), h(r["fake"]), r["loss_ts"][:10], reasons[id(r)]])
        print(chain, json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
