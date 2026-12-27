# Address poisoning in real stablecoin payments, version 2: protocol

Fixed on 27 December 2026, before any version 2 data was fetched. Version 1 (Ethereum, 90 days to
18 November 2026) is published as [sra-real-world-poisoning](https://huggingface.co/datasets/sriram1983007/sra-real-world-poisoning)
and [Zenodo 10.5281/zenodo.25560342](https://doi.org/10.5281/zenodo.25560342). Version 2 changes only the
scope; the labelling, cleaning and checking rules are version 1's, unchanged.

## Scope

| | Version 1 | Version 2 |
| --- | --- | --- |
| Chains | Ethereum | Ethereum, Arbitrum One, OP Mainnet, Polygon PoS, Avalanche C-Chain |
| Tokens | USDC, USDT | Native USDC on every chain; USDT on Ethereum |
| Window | 90 days | 365 days to the run date |
| Data | Google BigQuery public `token_transfers` | the same, one table per chain |
| sra-riskgate | 1.9.1 (strict mode: 1.10.0) | 2.2.0 or later, both modes in one run |

Bridged USDC.e and other USDT deployments are left out: only contracts the issuer lists as its own. A chain whose
public dataset is missing or fails is reported as failed, not dropped silently.

## Labels (independent of sra-riskgate)

- **Attack:** a wallet paid a real payee (1 token or more), then a zero-value or dust transfer (under 1 token)
  passed between the wallet and an address sharing 3+ characters at each end with that payee, then the wallet
  paid 1 token or more to that address. The poisoning transfer is the evidence.
- A look-alike payment with no poisoning transfer is **not labelled** either way and is counted separately.
- **Normal:** a random sample (5,000 per chain, by transaction hash fingerprint) of payments in the last 30 days
  by wallets with 2 to 200 payees, each with that wallet's earlier payees.

## Cleaning (applied before looking at decisions)

1. One row per loss payment, keeping the closest imitated payee.
2. Drop vanity look-alikes: a shared start of 4+ characters that is one repeated character.
3. Drop busy wallets: more than 5 look-alike candidates in the window.

## Check

`check_payment` with the victim's earlier real payee as `known_recipients`, `allowed_tokens` = the chain's tokens,
in `lookalike_check="standard"` and `"strict"`. Reported per chain and in total:

- attacks, victims, dollars lost (total, median);
- attacks rejected as `LOOKALIKE_RECIPIENT`, and the dollars in them, in each mode;
- attacks approved;
- normal payments wrongly rejected as look-alikes, in each mode; repeat-payee payments approved.

## Wording

Losses had already happened. Results are stated as payments the check **would have rejected**, never as money
saved or losses prevented. Dollar figures assume each token is worth one dollar.

## Known limits, stated in advance

- Only same-token dust counts as the poisoning transfer; attacks using a fake token or another token are missed,
  so the attack count is a lower bound.
- The busy-wallet cut is per window: over 365 days it removes more wallets than over 90.
- Tron and BNB Chain are not in this version: Tron needs base58 look-alike support in the library first, and BNB
  Chain has no Google BigQuery public dataset.

## Publication

Every cleaned attack and every sampled normal payment is published, anonymised (keyed address hashes, no
transaction hashes, amounts to 2 significant figures), whatever the results. Real addresses stay private.
