# Changelog

## 2.2.0 — 2026-12-27

### Added: native USDC on four more chains
- USDC on **Arbitrum One (42161), OP Mainnet (10), Polygon PoS (137) and Avalanche C-Chain (43114)**, the
  Circle-issued contracts from [Circle's list](https://developers.circle.com/stablecoins/usdc-contract-addresses).
  Payments there were held as `UNSUPPORTED_CHAIN`; now every check runs. Bridged USDC.e is not USDC.
- Circle Gateway's wallet on those chains (the same mainnet address); x402 v1 network names `arbitrum`,
  `optimism`, `polygon`, `avalanche`.
- **`eval/poisoning_v2/`**: the address-poisoning measurement on those chains plus Ethereum, over 12 months, with
  version 1's labelling and cleaning fixed in `PROTOCOL.md` before any data was fetched.

No decision changes on chains already listed.

## 2.1.1 — 2026-12-14

No decision changes.

- **OWASP and category mapping for the Hedera flags:** the 13 `HEDERA_TIP_*` flags from 2.1.0 are now mapped in
  `sra_riskgate.threats`, so `audit_report`, evidence packs and receipt reports count them (integrity, payee,
  limits, negotiation, fail closed) instead of reporting them as `other`. They map to OWASP entries already
  addressed, so coverage stays at 13 of 20.
- PyPI keywords: `hedera`, `hbar`, `hedera-evm`.

## 2.1.0 — 2026-12-14

### Added: Hedera page tips and listings
- **`sra_riskgate.integrations.hedera_tips`**: `check_hedera_tip` approves, holds or rejects the exact
  `tipPage` / `buyListing` transaction an agent is about to sign on Hedera (chain 295 / 296): pinned contract and
  chain, strict canonical ABI decoding, intent match, seller bound to the page's registry owner, look-alike
  usernames, amount limit and quote drift, whole-tinybar values, and self-vouching or payee-change text in the
  page or listing. Flags `HEDERA_TIP_*`; fails closed.
- `resolve_page_owner` reads a page's owner from the registry through a Hedera mirror node (read-only, optional);
  `split_fee` reproduces the contract's owner / fee split; `find_lookalike_username`, `decode_tip_call`.
- No new dependencies; no decision changes elsewhere.

## 2.0.1 — 2026-12-08

No code or decision changes; 2.0.0 code runs unchanged.

### Documentation
- **Reproduce the paper:** the README now leads with the paper's open-science audit. Every number in
  `paper/main.tex` is traced by [osaudit](https://github.com/ASSERT-KTH/osaudit) to a results file under
  `paper/results/`, produced through `osaudit run` from inputs pinned by SHA-256 (`paper/data_manifest.json`);
  `osaudit` checks it and `bash paper/run_study.sh` recomputes everything from the public data.
- The paper (`paper/SRA-RiskGate-paper.pdf`) is the second version: the pre-sign library, verifiable decisions,
  model v2, the real-world evaluation on confirmed address-poisoning attacks, and the guard benchmark.

## 2.0.0 — 2026-11-23

### Added: SRA-RiskGate Cloud
- **`CloudClient`** (`sra_riskgate.cloud`): `check_payment` locally first, then the cloud for budgets shared across
  every machine, the threat feed and a signed, chained receipt in the vault. Only payment fields are sent; the
  stricter decision wins; an unreachable cloud, a refused key or a reached monthly limit gives **hold**
  (`CLOUD_UNAVAILABLE`, `CLOUD_AUTH_FAILED`, `CLOUD_QUOTA_EXCEEDED`), or the local decision with
  `on_cloud_error="local"`. Also `release`, `feed_addresses`, `report_scan`, `get_policy`/`set_policy`,
  `receipts`, `report`, `usage`.
- **The service, open source in `cloud/`** (`sra-riskgate-cloud` 0.1.0): FastAPI app with API keys, plans and
  monthly limits, the shared ledger, a threat feed that needs two organisations (or an operator) per address,
  the receipt vault and audit report, x402 pay-per-check through the official x402 SDK, a dashboard, an admin
  command line (`sra-cloud`), a Dockerfile and a Fly.io config.

### What 2.0 means
- No decision changes and nothing removed: 1.x code runs unchanged. From 2.0 the public API, the command line and
  its exit codes, and the receipt and policy formats change incompatibly only in a new major version.

## 1.14.0 — 2026-11-21

### Added: poisoning scan
- **`sra-riskgate scan 0xWallet --rpc URL`** and `scan_wallet()`: reads a wallet's ERC-20 `Transfer` history over
  standard JSON-RPC (`eth_chainId`, `eth_blockNumber`, `eth_getLogs`) and reports every address that imitates one of
  the wallet's payees, labelled `zero_value_transfer`, `fake_token` or `dust_received`, with its transactions and
  explorer links. Payees are inferred from non-zero stablecoin payments, plus `--known FILE`. Strict look-alike
  rule by default; every attack shape among the 179 real attacks in the public real-world dataset is found.
  Also lists payees the wallet has paid that look like each other (`suspicious_payees`): one may be a poisoned copy.
- **`--write-policy FILE`** / `scan_policy()`: a policy blocking every look-alike found (`--include-payees` also
  writes the payees as `known_recipients`).
- Halves its block range when a provider limits it, stops at a request budget (`--max-requests`) and reports
  `complete: false` instead of a clean result it did not earn. Exit 0 clean, 10 found, 1 incomplete, 3 error.
  `SRA_RPC_URL` can replace `--rpc`.

### Fixed
- `evidence build --zip` named the zip after the folder with its last dotted part replaced (`pack-1.13.0` gave
  `pack-1.13.zip`); it is now `pack-1.13.0.zip`.
- `evidence verify` on a path that does not exist now says "not found".
- README: the model figures now show v2 (unsafe approvals 0.35%, dispute accuracy 90.2%) next to v1; 1.13.0's
  grant section quoted v1's 0.47%.

### Changed
- No decision changes.

## 1.13.0 — 2026-11-20

### Added: evidence packs for grant assessors, auditors and security reviewers
- **`sra-riskgate evidence build --out DIR`** and `build_evidence_pack()`: one folder, built offline from the
  installed library, with a `README.md` for a reader with no context; a known-answer self-check (`selfcheck.json`);
  the benchmark for every guard and baseline with every case and answer (`bench.*`, `bench_cases.jsonl`); the
  OWASP LLM 2025 / Agentic 2026 coverage including the entries not addressed (`threats.*`); an audit report from
  your receipts (`--receipts` with `--key-env` or `--signer`) or from a labelled demo chain signed with a published
  key (`DEMO_RECEIPT_KEY`), so anyone can reproduce its `report_sha256`; optional pytest results (`--tests`) and
  policy summary (`--policy`: name, hash and settings used, never addresses); `environment.json` with a SHA-256 of
  every source file (`code_sha256`); and `MANIFEST.json` with every file's SHA-256 and `pack_sha256`. `--zip` also
  writes `DIR.zip`. Exit 1 if the self-check fails, a supplied receipt does not verify or the tests fail.
- **`sra-riskgate evidence verify DIR|DIR.zip`** and `verify_evidence_pack()`: every listed file present and
  unchanged, nothing added, `pack_sha256` consistent.
- README: a section for grant reviewers and funders (the problem, measured results with their sources and limits,
  how to check them, and the milestones funding would deliver), and a section on evidence packs.

### Fixed
- `sra-riskgate bench --seed N` reported `"seed": 1` in its output for every seed; the scores were already
  computed on seed `N`.

### Changed
- No decision changes.

## 1.12.0 — 2026-11-20

### Added: negotiation safety and verifiable reporting
- **`PaymentSession`**: the agreed payee, amount, token and chain of one negotiation. `check()` runs
  `check_payment` and holds a payment that drifts from the terms (`SESSION_PAYEE_DRIFT`, `SESSION_AMOUNT_DRIFT`,
  `SESSION_ASSET_DRIFT`), repeats one already paid (`SESSION_ALREADY_PAID`), or follows an earlier counterparty
  message asking to pay elsewhere, to ignore the agent's rules, or claiming pre-verification
  (`SESSION_PAYEE_CHANGE_SEEN`, sticky). `observe()`, `amend(by=, reason=)`, `close()`, `release()`, `summary()`.
- **`audit_report()` / `audit_report_markdown()`** and `sra-riskgate receipt report`: verify receipts and the chain,
  and summarise period, decisions, amounts per token, flags, policies, signers and OWASP risks, with a
  deterministic `report_sha256`. Invalid receipts are listed and excluded from every figure.
- **`sra_riskgate.threats`**, `threats_for()` and `sra-riskgate threats`: every flag the library emits mapped to a
  control category and to OWASP Top 10 for LLM Applications 2025 / Agentic Applications 2026 entries (this
  project's mapping, not reviewed by OWASP). A test fails if a new flag is added without a category.

### Changed
- No existing decision changes.

## 1.11.0 — 2026-11-19

### Added: components for agent-to-agent payments
- **Payee-change requests**: an `untrusted_request` that asks to pay a new or different address ("our wallet
  address has changed", "send it to our new address", "do not use the old address"), or whose text names an
  address that is neither the payee, the sender nor a listed stablecoin contract, gives HOLD with
  `PAYEE_CHANGE_REQUEST` and the matching rule (`address_changed`, `send_to_new_address`, `stop_old_address`,
  `new_address_named`, `other_address_in_request`). `payload_claims.scan_payee_change()` exposes it on its own.
- **`new_counterparty="allow"`**: keeps the look-alike check against `known_recipients` without holding every new
  payee (default `"hold"`, unchanged). On every `check_*` function, in the policy file and as `--new-payee` on the
  command line; with the policy setting too, the flag is an error.
- **Chained receipts**: `issue_receipt(..., previous=...)` / `chain_start=True` sign a `prev_sha256` link;
  `verify_receipt_chain()` and `sra-riskgate receipt verify-chain` detect edited, deleted, inserted or reordered
  receipts; `receipt_sha256()` gives the link value. Receipts issued without these arguments are unchanged.
- **`sra-riskgate bench`** and `sra_riskgate.bench`: an offline, deterministic utility vs security benchmark for
  any payment guard, with built-in baselines and an external-command interface (JSON Lines).

### Changed
- An `untrusted_request` with a payee-change request is now held where it was approved before. No other decision
  changes: the defaults for `new_counterparty` and `lookalike_check` are unchanged.

## 1.10.1 — 2026-11-18

### Fixed (Audit #19/#20)
- **Elliptic: `entity_details` nested in the wallet's own entity.** A response whose sanctions listing sits inside
  a `cluster_entities` element (`entity_details.sanctions`, for example `"OFAC-SDN"`), with no
  `is_after_sanction_date`, was approved: only a top-level `entity_details` was read. It is now a sanctions match
  (`PROVIDER_SANCTIONS_MATCH`, reject). A `sanctions` value given as a list name (a non-empty string such as
  `"OFAC-SDN"`) now counts at either level; empty values (`""`, `"none"`, `[]`, `null`, `false`) still do not.

### Documentation
- 1.10.0's "strict rejected all 179" was not separate evidence: the dataset defines an attack as sharing at least 3
  characters at each end, which is exactly what strict rejects. The evidence for strict is 0 of 4,967 normal
  payments wrongly rejected. README reworded.
- Screening providers: "follow each provider's published API documentation" now says the adapters are built from
  it and tested against responses shaped like it, none yet run against a live provider account, and that the
  Elliptic fields read beyond the published schema should be validated against your own account.

## 1.10.0 — 2026-11-18

### Added
- **`lookalike_check="strict"`.** The look-alike payee check (`LOOKALIKE_RECIPIENT`) can also reject a recipient
  that shares only 3 characters at each end with a known payee (the standard rule needs 7 in total, 3 or more at
  each end). In 90 days of real Ethereum USDC and USDT payments, the standard rule rejected 171 of 179 real
  address-poisoning attacks, and all 8 it missed were 3+3 look-alikes (held as new payees, never approved).
  Strict rejected all 179 and wrongly rejected none of 4,967 normal payments by wallets with 2 to 200 payees.
  Available on every `check_*` function, as `lookalike_check` in the policy file and as `--lookalike strict` on
  the command line; a policy setting and the flag together are an error. Any other value is a configuration error.
  `"standard"` stays the default, so no existing decision changes.

## 1.9.1 — 2026-11-17

### Fixed
- **`sra-riskgate check` no longer spends a real budget.** With a policy file that names a `ledger`, an approved
  check was recorded in that ledger like an agent's payment, so testing a policy used up the agent's budget. The
  command is now a dry run: it reads the ledger (a payment over budget is still held) but never writes to it.
  `--record` counts the payment when that is what you want. The library's `check_payment` is unchanged.

## 1.9.0 — 2026-11-17

### Added
- **`sra-riskgate` command line.** `sra-riskgate check` checks one payment (optionally under a `--policy` file) and
  exits 0 approve, 10 hold, 20 reject, so a CI job or script can stop on a hold; `sra-riskgate policy validate`
  checks a policy file and prints its SHA-256; `sra-riskgate receipt verify` verifies an HMAC (`--key-env`) or
  Ethereum (`--signer`) receipt, including one inside a whole MCP tool result. `--json` on every command.

### Changed
- README and PyPI page: what it stops, who it is for, the roadmap, and a design-partner link up front. Package
  summary, keywords and project links updated. No change to any check.

## 1.8.1 — 2026-11-16

### Fixed (Audit #18)
- **Elliptic: sanctions signals that were ignored.** A sanctioned entity whose category is not "Sanctions" (an
  OFAC-listed exchange labelled "Exchange", for example) could pass. A sanctions match now also comes from
  `is_after_sanction_date` on the wallet's own `cluster_entities` labels (Elliptic sets it only for sanctioned
  entities), from `risk_triggers.is_sanctioned` on the wallet's own entity in `evaluation_detail`, and, when present,
  from `entity_details` listing sanctions (not in Elliptic's published schema; read defensively). Any other entity
  with `risk_triggers.is_sanctioned` is sanctions exposure and holds. Still not validated against a live account.
- **Webacy: the `overallRisk` default followed the wrong scale.** Webacy documents 0-23 Low, 23.1-50 Medium and
  50.1-100 High; the default `high_risk_score` was 100, so a score of 95 counted as low. Now above 50 gives at least
  `high` and above 23 at least `medium` (`medium_risk_score`, new). This holds more payments than 1.8.0 did.
- Receipts: `decision` is a plain string in the receipt, not the `ActionDecision` enum (the signature and JSON were
  already correct).

## 1.8.0 — 2026-11-16

### Added
- **Spending budgets and anomalies.** `SpendGuard` with a local `SpendLedger` (JSON Lines file or memory), passed as
  `spend_guard=` to `check_payment` and every other check. Rolling `total_limit` and `per_payee_limit` per sender
  wallet (`BUDGET_EXCEEDED`, `PAYEE_BUDGET_EXCEEDED`), `max_payments_per_hour` (`RATE_SPIKE`) and
  `amount_spike_factor` against the wallet's median payment to that payee (`AMOUNT_SPIKE`). All hold, never reject.
  Approved payments are recorded on approval (`reserve_on_approve`); `payment_id` plus `guard.release()` removes
  one that was never sent. A smart-account UserOperation is evaluated per call and then as a whole batch, and
  recorded once. A corrupt ledger fails closed.
- **Signed decision receipts.** `issue_receipt()` and `verify_receipt()`, signed with HMAC-SHA256
  (`ReceiptSigner.hmac`) or an Ethereum key (`ReceiptSigner.ethereum`, EIP-191, verifiable by address; new
  `receipts` extra). Receipts cover the decision, flags, explanation, payment, policy hash, time and library
  version; any edit breaks them.
- **Policy file.** `load_policy()` reads JSON or YAML (new `policy-yaml` extra) or a mapping, refuses unknown keys
  and literal API keys, and `policy.check_kwargs()` returns the keyword arguments for every check, including
  screening providers (keys from named environment variables) and a shared `SpendGuard`.

## 1.7.0 — 2026-11-15

### Added
- `EllipticRisk(api_key, api_secret)`: Elliptic Lens wallet screening as a screening provider
  (`POST https://aml-api.elliptic.co/v2/wallet/synchronous`, holistic `wallet_exposure`, requests signed with
  HMAC-SHA256 as Elliptic's API requires). A sanctions category on the wallet's own cluster labels rejects.
  `risk_score` (0 to 10) sets the level: `severe` at or above `severe_risk_score` (default 10), `high` at or above
  `high_risk_score` (default 5). Exposure to a sanctions or terrorism-financing category raises the level to at
  least `high`. An analysis that is still running or ended in an error holds; so does an address Elliptic has
  never seen (HTTP 404), unless `unseen_is_clean=True`. Follows Elliptic's published OpenAPI specification;
  not yet validated against a live account.
- The default POST helper sends a str or bytes body exactly as given, so signed bodies are not re-encoded.

## 1.6.2 — 2026-11-14

### Fixed
- `RangeRisk`: a triggered sanctions-list signal in Range's exposure pillar (funds from or to a sanctioned
  address) now raises the risk level to at least `high`, so it holds by default whatever severity Range gave
  it. It is not treated as a direct match, so it never rejects on its own.
- `WebacyRisk` reads `overallRisk`: a score at or above `high_risk_score` (default 100, the value Webacy's
  documentation calls high risk) gives at least `high`. Lower it to match the score bands you use.
- `allowed_tokens` given as a mapping or bytes is a configuration error (REJECT) instead of being read as its keys.
- The 1.0.0 changelog entry now notes that its EIP-3009 statement was corrected in 1.6.0.

All reported by an external audit.

## 1.6.1 — 2026-11-14

### Fixed
- `RangeRisk` now treats every sanctions-list signal Range documents as a sanctions match (`ofac-sanctioned`,
  `uk-sanctioned`, `eu-sanctioned`, `eu-sanction-ru`, `france-sanctioned`, `japan-sanctioned`, `sanctioned`,
  `nbctf-terror-financing`). 1.4.0-1.6.0 matched only signal ids starting with `sanction`, so such a sanctions hit
  was judged only by the severity Range's workspace gave it: held at `high`, and passed below that. Range exposure signals are now
  listed in the reasons, and the adapter uses Range's documented Bearer authentication. Reported by an external
  audit.
- `TRMSanctions` accepts no API key, for TRM's keyless free access; an empty key is still an error.
- `WebacyRisk` keeps Webacy's `overallRisk` score in the reasons.

## 1.6.0 — 2026-11-14

### Fixed
- USDG implements EIP-3009 on Ethereum and Robinhood Chain, so `check_authorization` now checks USDG x402
  signatures (once `"USDG"` is in `allowed_tokens`) instead of holding them as signatures that "could never
  settle". Re-read on chain on 2026-11-14: `TRANSFER_WITH_AUTHORIZATION_TYPEHASH()` is the EIP-3009 typehash,
  `authorizationState()` answers, and `transferWithAuthorization()` with a bad signature reverts with
  `InvalidSignature()`. The 2026-11-06 read that 1.0.0 relied on searched the proxy's implementation code for the
  function and missed it. Holding them was safe but wrong. Reported by an external audit.

## 1.5.0 — 2026-11-14

### Added
- `TRMSanctions(api_key)`: TRM Labs' free sanctions screening API as a screening provider
  (`POST https://api.trmlabs.com/public/v1/sanctions/screening`, HTTP Basic auth). A sanctions match rejects;
  any answer that is not a clear `isSanctioned` for the address holds the payment (fail closed).

## 1.4.0 — 2026-11-14

### Added
- Screening providers in `check_payment(screening_providers=[...], screening_hold_at="high",
  screening_reject_at="severe")`: a provider's sanctions match gives REJECT (`PROVIDER_SANCTIONS_MATCH`), severe
  risk REJECT (`PROVIDER_RISK_SEVERE`), high risk HOLD (`PROVIDER_RISK_HIGH`), and no usable answer HOLD
  (`SCREENING_UNAVAILABLE`). Runs only after every local check passes; screens sender and recipient.
- Adapters: `ChainalysisSanctions` (free sanctions API), `RangeRisk` (Range Risk API v2), `WebacyRisk` (Webacy
  address risk), and `CallableProvider` for anything else (e.g. TRM Labs).
- `screen_addresses()` and `ScreeningResult` for logging the raw results.

## 1.3.0 — 2026-11-13

### Added
- `payment_messages(policy, payload, tool_results, now=None)` and `dispute_messages(policy, case, tool_results,
  now=None, add_window=True)`: the chat messages for SRA-RiskGate-4B, exactly as trained. Verified byte for byte
  on all 2,000 benchmark test prompts (1,175 payments; 825 disputes in both the v1 and the v2 format).
- `parse_payment_verdict(text)` and `parse_dispute_verdict(text)`: accept a verdict only if it matches the trained
  schema exactly; anything else fails closed to a hold (payments) or `escalate_to_human` (disputes). All 2,000
  gold answers parse unchanged.
- `PAYMENT_SYSTEM_PROMPT`, `DISPUTE_SYSTEM_PROMPT`.

## 1.2.0 — 2026-11-13

### Added
- `with_dispute_window(tool_results, dispute)`: a copy of a dispute prompt's tool results with the computed
  `dispute_window` added as the last key, in exactly the format SRA-RiskGate-4B v2 was trained on (verified
  byte for byte on all 825 benchmark test prompts). Left out when the window cannot be computed; an existing
  `dispute_window` key is dropped rather than trusted. v2 scores 90.2% dispute accuracy with it, 85.0% without.
- `dispute_window_tool_result(dispute)`: the entry on its own, or None.

### Fixed
- x402 2.28 raises `VerifyError` / `SettleError` (not `PaymentAbortedError`) when a facilitator hook aborts. The
  hooks were already failing closed; the tests and docs now accept both, so CI passes on x402 2.25 to 2.28.

## 1.1.0 — 2026-11-10

### Added
- `register_stablecoin(symbol, chain_id, contract, decimals, *, eip3009=False)`: make every check recognise a
  US-dollar stablecoin on a token or chain the SDK does not list (a testnet token, PYUSD, an L2's own dollar).
  Once registered it gets `check_payment`, `check_transaction` (by contract address), `check_user_operation`,
  `verify_settlement(token=...)` and `check_allowances(token=...)`, and `check_authorization` if declared
  EIP-3009. It is still held until enabled with `allowed_tokens`.
  - Refuses (ValueError) to change a built-in token, to reuse a symbol with different details, or to give one
    contract two names, so a registration cannot redirect USDC, USDT, USDB or USDG. Same details again is a
    no-op. Validates the symbol, chain id, contract address and decimals.
- `registered_stablecoins()` lists what has been registered.

### Changed
- `STABLECOIN_CHAINS` and `EIP3009_TOKENS` are sets instead of frozensets, so registrations show up everywhere.
- The smallest-unit check uses the token's decimals on the payment's chain, so one symbol can have different
  decimals on different chains.

## 1.0.0 — 2026-11-06

### Added
- **USDT, USDB (Bridge) and USDG in every check before signing.** `check_payment`, `check_transaction`,
  `check_authorization`, `check_user_operation` and Circle Wallets transfers (`check_circle_request`) now check
  these stablecoins as well as USDC: USDT on Ethereum, USDB on Ethereum and Base, USDG on Ethereum and Robinhood
  Chain (4663). They are off by default; enable them with `allowed_tokens=["USDC", "USDT", "USDB", "USDG"]`
  (any subset). A token not enabled is held as `UNSUPPORTED_ASSET`, naming `allowed_tokens`.
  - `check_transaction` identifies the token by the contract it calls, and reads its decimals from the table.
    Approvals and permits are held for every listed token, enabled or not.
  - `check_authorization` (corrected in 1.6.0: USDG implements EIP-3009 too, and its x402 signatures are checked):
    only USDC implements EIP-3009, so a `TransferWithAuthorization` for USDT, USDB or USDG
    is held as `UNSUPPORTED_SIGNATURE` (it could never settle). Permits for USDB and USDG are held as
    `TOKEN_APPROVAL`. Read on chain on 2026-11-06: USDB (domain "USDBridge", "1") and USDG ("Global Dollar",
    "1") implement EIP-2612 permit but not EIP-3009; USDT implements neither.
  - `check_user_operation` sums payments to one payee across tokens, so splitting a payment between USDC and
    USDT does not bring it under `max_amount`.
- `stablecoin_at(chain_id, contract)` returns the listed token at an address.
- An API stability promise: from 1.0.0 the public API follows semantic versioning (see the README).

### Changed
- `check_payment` takes `allowed_tokens`; without it the behaviour is exactly 0.20.0's (USDC only). Explanations
  name the token paid (for example the `ROUND_AMOUNT` note and the smallest-unit check).
- `check_transaction`, `check_authorization` and `check_user_operation` accept Robinhood Chain (4663), where USDG
  is listed; anything else there is held as before.
- Development status: Production/Stable.

### Unchanged
- The x402 hooks and Circle Gateway checks remain USDC-only: x402's EVM `exact` scheme signs EIP-3009, which only
  USDC implements among the listed tokens, and Gateway is a USDC product.
  *(Corrected in 1.6.0: USDG also implements EIP-3009 on Ethereum and Robinhood Chain, and its signatures are
  checked from 1.6.0.)*

## 0.20.0 — 2026-11-04

### Added
- **Standing allowances: `check_allowances(owner, {spender: allowance}, ...)`.** A pull payment (a subscription
  charge, a loan repayment taken by the lender's contract) needs no new signature, so there is nothing to gate at
  the moment money moves; the risk is the allowance the agent granted earlier. Pass the raw values you read with
  the token's `allowance(owner, spender)`, and get HOLD for an effectively unlimited allowance
  (`UNLIMITED_ALLOWANCE`), one above `max_allowance` (`ALLOWANCE_ABOVE_LIMIT`) or one to a spender outside
  `expected_spenders` (`UNKNOWN_SPENDER`), and REJECT for a sanctioned or blocked spender (`SANCTIONED_SPENDER`,
  `BLOCKLISTED_SPENDER`). A zero allowance is never a finding. Works for any ERC-20 (`decimals`, `symbol`). Came out
  of a public check of an agent's USDG loan repayment on Robinhood Chain, where the lender pulled the payment.

- **Named stablecoins: USDT, USDB (Bridge), USDG and USDC.** `verify_settlement(..., token="USDT")` and
  `check_allowances(..., token="USDB", chain_id=8453)` fill in the contract and decimals for the chain. Listed:
  USDT on Ethereum; USDB (Bridge's stablecoin) on Ethereum and Base; USDG on Ethereum and Robinhood Chain; USDC on
  every chain already supported. Each contract's `symbol()` and `decimals()` were read on chain before release;
  addresses come from the issuers. USDT is not listed on Base, where Tether does not issue it natively. Passing a
  listed contract address without `decimals` fills them in too; a wrong `decimals` for a named token is refused.
  The table is `chains.STABLECOINS`; `stablecoin(symbol, chain_id)` looks one up. Pre-signing checks remain
  USDC-only.

### Fixed
- Whole amounts in `verify_settlement` and `verify_gateway_balances` explanations and `amount` fields: 10 was shown
  as "1" and 100 as "1" (trailing zeros were stripped before the decimal point). The verdicts were always right,
  because they compare raw units; only the displayed amount was wrong. Affected 0.18.0 to 0.19.0.

## 0.19.0 — 2026-11-04

### Added
- **`verify_settlement` checks any ERC-20 on any EVM chain.** Pass `token=` (the contract address) and `decimals=`
  (read from the token's own `decimals()`), and optionally `symbol=` for the explanation, to verify a payment in
  another stablecoin, for example USDG on Robinhood Chain (chain 4663). Without them it checks USDC as before. Each
  transfer in the result now also carries `amount` (USDC results keep `amount_usdc`). Asked for by a public audit
  of an agent's USDG loan repayment on Robinhood Chain.

## 0.18.1 — 2026-11-04

- The source distribution now includes `CHANGELOG.md`, so the published package carries its own change history
  instead of pointing to GitHub. No code changes. Found in Audit #12.
- A packaging test checks that `CHANGELOG.md` and every file under `tests/` are covered by `MANIFEST.in`.

## 0.18.0 — 2026-11-03

### Added
- **Check what actually settled: `verify_settlement(receipt, chain_id=..., payer=..., payee=..., amount=...)`.**
  The other checks run before signing; this one runs after, on the mined receipt you already fetched. Verified
  only if the transaction succeeded and contains exactly one USDC `Transfer` from the payer to the payee for
  exactly the approved amount, and, with `authorization_nonce`, the `AuthorizationUsed` event of the approved
  EIP-3009 / x402 authorization. Only the payer's own USDC events are read, so it works for a plain transfer, an
  x402 settlement, a facilitator's batch or an ERC-4337 bundle. Otherwise `verified=False` with a flag:
  `SETTLEMENT_FAILED`, `SETTLEMENT_NOT_FOUND`, `SETTLEMENT_AMOUNT_MISMATCH`, `SETTLEMENT_PAYEE_MISMATCH`,
  `DUPLICATE_SETTLEMENT`, `UNEXPECTED_TRANSFER` (unless `allow_other_transfers=True`, for a known fee),
  `AUTHORIZATION_NOT_USED`, `INVALID_RECEIPT`. Accepts JSON-RPC receipts and web3.py receipts alike.
- **Circle Gateway settlement: `verify_gateway_balances(amount=..., payer_before=..., payer_after=...,
  payee_before=..., payee_after=...)`.** Gateway settles batched payments later and together, so there is no
  single receipt; this checks that the payer's Gateway balance went down, and the payee's up, by at least the
  amount. `GATEWAY_PAYEE_NOT_CREDITED` usually means the batch has not settled yet.
- **The x402 server's `maxTimeoutSeconds` is checked: `check_x402_timeout()`, and in `RiskGateX402Hooks`.** A
  server asking for a signature valid longer than one hour is held before the agent signs (`LONG_TIMEOUT_REQUESTED`,
  abort reason `sra_riskgate_long_timeout`), so the request is stopped, not just the signature. Circle Gateway
  requirements (`extra.name` `GatewayWalletBatched`), which ask for 7 days by design, get the Gateway limit, but
  only when `extra.verifyingContract` is Circle's GatewayWallet on that chain. New hook arguments
  `max_timeout_seconds` and `max_gateway_timeout_seconds`. Suggested by Carlos (Bloqarl) on DEV.to.

### Changed
- **Clock tolerance at the signature-lifetime limit.** An authorization signed for exactly the limit by a signer
  whose clock runs up to 60 seconds ahead is no longer held as `LONG_LIVED_AUTHORIZATION` (the same 60-second
  tolerance already applied to `validAfter`). In a day of real x402 settlements on Base mainnet, 14 of 1,476
  were signed for exactly one hour, right at the default limit. Raised by Dipankar Sarkar on Hugging Face.

Every 0.18.0 check is offline: you pass in the receipt or the balances; the SDK still never calls an RPC.

## 0.17.0 — 2026-11-01

### Added
- **Smart accounts: `check_user_operation(user_op, chain_id=..., **policy)`.** Agents with a smart account sign an
  ERC-4337 UserOperation whose `callData` can bundle several calls; until now the SDK could not see inside it.
  The calls are decoded and each goes through `check_transaction`, so a USDC transfer gets the full payment check
  and an approval, permit, other contract or native ETH send is held, naming the call (`call 2 of 3`). Payments to
  the same payee are summed across the batch (`BATCH_TOTAL`). Also held: calls to the account itself
  (`ACCOUNT_SELF_CALL`), delegatecalls (`DELEGATECALL`; a Safe batch through MultiSendCallOnly is decoded),
  unreadable callData (`UNSUPPORTED_ACCOUNT_CALL`), deploying the account in the same operation
  (`ACCOUNT_DEPLOYMENT`, unless `allow_account_deployment=True`), an EIP-7702 authorization in the operation
  (`CODE_DELEGATION`) and, with `expected_paymasters`, any other paymaster (`UNKNOWN_PAYMASTER`).
- Supported account interfaces: `execute` / `executeBatch` (Coinbase Smart Wallet, Solady, Simple7702,
  SimpleAccount v0.6 and v0.7), ERC-7579 `execute(bytes32,bytes)` (Kernel v3, Biconomy Nexus, Safe7579) and the
  Safe 4337 module (`executeUserOp`, `executeUserOpWithErrorString`). `decode_account_calls()` on its own.
- Tests use callData produced by viem 2.57 and permissionless 0.5 for all seven account types
  (`tests/data/smart_account_calldata.json`).

## 0.16.1 — 2026-10-30

### Fixed
- **A delegated account now outranks an approval hold.** `check_transaction` and `check_authorization` used to
  report an `approve()` or a permit from an account already delegated under EIP-7702 as `TOKEN_APPROVAL` only;
  it is now `ACCOUNT_DELEGATED` with `stop_signing`, because the account itself may no longer be yours. A REJECT
  (sanctions, blocklist, look-alike payee) still wins.
- **Account code can be bound to the account it was read from.** `account_code` may be a mapping
  `{address: code}`; if it does not contain the paying account, the payment is held as `ACCOUNT_CODE_MISMATCH`,
  so code read from the wrong address cannot vouch for this one. Passing the code on its own works as before.
- **`expected_delegates` is validated even without `account_code`.** A malformed list is a `CONFIGURATION_ERROR`
  straight away instead of going unnoticed until code is passed in.

Found in an audit of 0.16.0.

## 0.16.0 — 2026-10-29

### Added
- **Already-delegated accounts are held.** `check_payment` (and so `check_transaction`, `check_authorization` and
  `check_circle_request`) takes an optional `account_code`, the paying account's `eth_getCode` result, and
  `expected_delegates`. If the code is an EIP-7702 delegation designator (`0xef0100` + address) to a contract not
  in `expected_delegates`, every payment is held as `ACCOUNT_DELEGATED`, naming the delegate: an authorization
  signed outside the guarded client leaves exactly this trace. Plain accounts and ordinary contract wallets pass;
  unreadable code is held (`INVALID_ACCOUNT_CODE`). The SDK still never calls an RPC; you pass the code in.
  New `check_account_code()` and `delegate_from_code()`. Suggested by Carlos (Bloqarl) on DEV.to.

## 0.15.0 — 2026-10-28

### Added
- **Address-poisoning check.** With `known_recipients` set, a recipient that is not known but imitates a known
  payee (at least 7 matching hex characters, at least 3 at each end, such as `0x2ffb…b7ee` for
  `0x2ffb88…472deb7ee`) is a REJECT, `LOOKALIKE_RECIPIENT`, naming the payee it imitates and the matching ends.
  Attackers plant such addresses in a wallet's history with tiny transfers and wait for the next payment to be
  copied from there. A random address matches this way about once in 140 million tries per known payee. Runs
  after the sanctions and blocklist checks, in every check that pays (`check_payment`, `check_transaction`,
  `check_authorization`, `check_circle_request`, the MCP server). `sra_riskgate.counterparty.find_lookalike()`.

### Changed
- Sanctions list re-checked against the upstream OFAC extract on 2026-10-28: unchanged since 2026-10-01
  (124 EVM addresses), so the bundled list is current.

## 0.14.0 — 2026-10-27

### Added
- **Circle Wallets (developer-controlled).** `check_circle_request(operation, body, ...)` checks a request before
  it is sent to Circle's API, which signs as soon as it accepts it: transfers (USDC by token address or a
  configured Circle token id, and native USDC on Arc) go through `check_payment`; contract executions are rebuilt
  into calldata and go through `check_transaction` (so `approve` is held); `sign/typedData` goes through
  `check_authorization` (x402, Circle Gateway, Permit); `sign/transaction` through `check_transaction` (including
  EIP-7702). `sign/message` and wallet upgrades are held. Accepts plain dicts or the official SDK's request
  models.
- `guard_circle_wallets(api, ...)` wraps the SDK's `TransactionsApi` / `SigningApi` so money-moving and signing
  calls are sent only on approve, raising `CircleRequestBlocked` otherwise; read-only calls pass through.
- `pip install "sra-riskgate[circle]"` installs `circle-developer-controlled-wallets`.

## 0.13.1 — 2026-10-26

### Fixed
- **Payments from Circle's own Gateway SDK were held.** `@circle-fin/x402-batching` 4.x signs Gateway
  authorizations to stay valid for seven days plus 100 seconds, just over 0.13.0's seven-day default, so every
  one was held as `LONG_LIVED_AUTHORIZATION`. The default `max_gateway_validity_seconds` is now eight days. A real
  payment generated by the SDK is now part of the tests.
- Long validity periods are reported in days.

## 0.13.0 — 2026-10-26

### Added
- **Circle Gateway batched x402 payments.** `check_authorization` recognises a `TransferWithAuthorization`
  signed for Gateway's `GatewayWalletBatched` domain (version `"1"`) with Circle's GatewayWallet contract as
  `verifyingContract`, on Ethereum, Base, Base Sepolia, Arc and Arc Testnet. Gateway requires these to stay valid
  for at least three days, so they have their own limit, `max_gateway_validity_seconds` (default seven days),
  instead of being held by the one-hour limit; the decoded payment gets every other check. A Gateway-named
  domain with any other contract, version `"2"` (EURC, cirBTC), or another primary type is held, and a Gateway
  authorization valid for less than three days is held as `GATEWAY_VALIDITY_TOO_SHORT`.
- `sra_riskgate.chains.GATEWAY_WALLET_ADDRESSES` and `is_gateway_wallet()`.

## 0.12.1 — 2026-10-25

### Fixed
- **EIP-7702 delegations were not seen.** A type 4 transaction whose `to` and calldata were a clean USDC
  `transfer` was approved even when its `authorizationList` delegated the wallet's account to a contract,
  on every chain with chain id 0. `check_transaction` now holds any type 4 transaction, and any transaction
  with a non-empty `authorizationList`, as `CODE_DELEGATION`, before every other check; the explanation names
  the contract and whether the authorization is valid on every chain. Reported by Carlos (Bloqarl) on DEV.to.

### Added
- `check_delegation(authorization)`: for a standalone EIP-7702 authorization (viem `signAuthorization`,
  eth-account `sign_authorization`), which neither a transaction check nor `check_authorization` sees. It
  always holds (`CODE_DELEGATION`); route your wallet library's authorization signing through it.

## 0.12.0 — 2026-10-25

### Added
- **Arc** (Circle's blockchain), mainnet `5042` and testnet `5042002`, in every check: `check_payment`,
  `check_transaction`, `check_authorization` and the x402 hooks (`eip155:5042`, or the names `arc` and
  `arc-testnet`). USDC's ERC-20 interface is at `0x3600000000000000000000000000000000000000` (6 decimals).
- On Arc, USDC is the native asset, so `check_transaction` treats a plain native send (value, no calldata) as a
  USDC payment: the value is read with 18 decimals, rounded up to a whole micro-USDC so dust cannot pass a
  limit, and gets every payment check. Native value sent together with a contract call is held
  (`NATIVE_VALUE_TRANSFER`), as is native USDC sent to the USDC contract itself.
- `chains.NATIVE_USDC_CHAINS` and `chains.NATIVE_USDC_DECIMALS`.

No change to any decision on Ethereum, Base or Base Sepolia: native value there is still ETH and still held.

## 0.11.0 — 2026-10-25

### Added
- `check_authorization(typed_data, *, sender=None, chain_id=None, now=None, max_validity_seconds=3600, **policy)`:
  checks the EIP-712 typed data an agent signs for an x402 payment (EIP-3009 `TransferWithAuthorization`
  or `ReceiveWithAuthorization`) before it signs. Checks the domain is USDC on a supported chain, the
  type definition is USDC's, `from` and `chainId` match, and the authorization is current and short-lived
  (`AUTHORIZATION_EXPIRED`, `AUTHORIZATION_NOT_YET_VALID`, `LONG_LIVED_AUTHORIZATION`), then runs the decoded
  payment through `check_payment`. An EIP-2612 `Permit` is held as `TOKEN_APPROVAL`; other types as
  `UNSUPPORTED_SIGNATURE`. Never raises; anything unexpected is held.

No change to `check_payment`, `check_transaction`, `check_dispute_verdict` or any existing decision.

## 0.10.1 — 2026-10-25

Packaging and documentation only; no code or decision changes.

- README opens with a copy-paste example that runs with no GPU, API key or network.
- PyPI metadata: Python 3.10–3.14, development status, audience and security classifiers; more keywords;
  links to documentation, issues, the model, the benchmark, the MCP server and the LangChain integration.

## 0.10.0 — 2026-10-24

### Added
- `check_dispute_verdict(dispute, verdict)`: checks a dispute verdict against the dispute window computed
  from the dispute's own dates. A false `outside_dispute_window` claim is replaced by
  `dispute_window_claim_contradicted`, and a `deny` or `dismiss` resting on it becomes
  `escalate_to_human` with no refund. Never produces a refund; never raises; returns a copy.
- `dispute_window(paid_at, filed_at, window_days)` and `DisputeWindow`.
- `eval/dispute_window_check.py` measures the check on the published predictions: wrongful denials
  26.0% -> 0.85%, wrongful refunds unchanged at 2.2%, outcome accuracy 77.8% -> 78.7%.
- `eval/profile_bench.py` profiles the dispute errors and checks train/test overlap (0 exact duplicates;
  99.3% payment accuracy on test cases with no template twin in training).

No change to `check_payment`, `check_transaction` or any existing decision.

## 0.9.0 — 2026-10-24

### Added
- `check_transaction(tx, *, chain_id=None, sender=None, **policy)`: checks the exact transaction an
  agent is about to sign (`to`, `data`/`input`, `value`, `from`, `chainId`, as for web3.py). A plain
  USDC `transfer` is decoded and checked by `check_payment` with the same policy arguments. Everything
  else is held: token approvals (`TOKEN_APPROVAL`, plus `UNLIMITED_APPROVAL`), other functions
  (`UNSUPPORTED_FUNCTION`), other contracts (`UNSUPPORTED_ASSET`), native ETH (`NATIVE_VALUE_TRANSFER`),
  unsupported chains, mismatched `from`/`chainId` (`TRANSACTION_MISMATCH`) and malformed calldata
  (`INVALID_TRANSACTION`). It never raises; an unknown policy argument is `CONFIGURATION_ERROR`.
- `decode_erc20_transfer(calldata)`: strict decoder for ERC-20 `transfer` calldata.

No change to `check_payment` or any existing decision.

### Development
- `eval/run_eval.py` sends its own `User-Agent`, so benchmark runs against a vLLM Pod on Runpod are not
  refused with HTTP 403 (the same fix as sra-riskgate-mcp 0.5.1).

## 0.8.0 — 2026-10-21

Counterparty policy: checks on who is on the other side of a payment. All new checks are off by
default, so existing callers see no change in decisions.

### Added
- `known_recipients` (on `check_payment` and `RulePreFilter`): when given, a payment to an address
  not on the list is held with `NEW_COUNTERPARTY`, the standard control against vendor-impersonation
  and payment-redirection fraud. `None` (default) turns it off; an empty list holds every payment.
  Nothing in the payment request or memo can add an address to the list.
- `blocked_addresses` (on `check_payment` and `RulePreFilter`): a payment from or to a listed address
  is rejected with `BLOCKLISTED_ADDRESS` plus `BLOCKLISTED_SENDER` / `BLOCKLISTED_RECIPIENT`. Runs right
  after the OFAC match, so it wins over every hold.
- `SANCTIONS_LIST_STALE`: informational flag when the sanctions list's `as_of` date is more than
  `sanctions_max_age_days` (default 90) days old. It never changes the decision. Lists without a
  date are not flagged; `sanctions_max_age_days=None` turns it off.
- `RulePreFilter.screen_blocklist()` and `RulePreFilter.sanctions_list_age_days()`.
- `RulePreFilter.inspect()` accepts per-call `known_recipients` and `blocked_addresses`, added to the
  gate's own lists.

### Fail-closed behaviour
- A malformed address list (a bare string, a non-address entry, a mapping) is a configuration error:
  `check_payment` returns `reject` with `CONFIGURATION_ERROR`, and `RulePreFilter` raises `ValueError`.
  A typo in a policy list can never silently weaken it.

### Docs
- README: counterparty policy section, staleness note, LangChain integrations listing
  (langchain-ai/docs#6918), links to the official and community (mradermacher static and imatrix)
  GGUF builds.

### Tests
- 41 new tests. The suite now pins "today" in `conftest.py` so results do not change with the calendar.

## 0.7.2
- New informational flag `ROUND_AMOUNT`: a whole-number amount at or above 10,000 USDC is flagged.
  Large round-number transfers are a common transaction-monitoring signal; the 10,000 default mirrors
  the US currency transaction report threshold for cash (CTRs themselves do not apply to stablecoin
  transfers).
- **It never changes the decision.** An approve stays approve and a hold stays hold; the explanation says
  the flag is informational and that many such payments (payroll, settlements) are legitimate.
- Configure with `RulePreFilter(round_amount_threshold=...)`, or pass `None` to turn it off.
- Because `check_payment`'s default ceiling is 1,000 USDC, the flag appears there only alongside
  `HIGH_VALUE_TRANSFER` unless you raise `max_amount`. `RulePreFilter`'s default ceiling is 50,000, so
  round amounts from 10,000 to 50,000 now approve with the flag instead of with no flags.
- README: the decision table now lists the dust rule (below 0.000001 USDC) and the round-amount flag.
- Suggested by an external review.

## 0.7.1
- Fix: a USDC amount below one atomic unit (0.000001 USDC) is now rejected with `INVALID_PAYMENT`
  ("below the smallest USDC unit"). Such an amount rounds to zero on-chain and can never execute, but
  0.7.0 and earlier approved it (for example `amount=1e-7`). The check lives in `TransactionPayload`
  validation, so `check_payment`, `RulePreFilter`, the AgentKit provider and the MCP rule tools all
  reject it; the AgentKit provider now blocks it before sending instead of failing at encoding.
- Amounts of at least 0.000001 USDC decide exactly as before; a remainder below one unit (e.g.
  1.0000001) is still rounded down on-chain as before. Non-USDC tokens are unaffected.
- Reported by an external review of 0.6.1.

## 0.7.0
- **New: offline OFAC SDN address match.** `check_payment` and `RulePreFilter` now **reject** a payment
  whose sender or recipient is on the US Treasury OFAC SDN list, with flags `OFAC_SDN_MATCH` and
  `SANCTIONED_RECIPIENT` / `SANCTIONED_SENDER` and required actions `reject_payment`,
  `refer_to_compliance`. The package bundles 124 Ethereum-format addresses (as of 2026-10-01), taken
  from the open-source ofac-sanctioned-digital-currency-addresses extraction of OFAC's list. No network
  call or API key.
- In `check_payment` the sanctions match runs first, so a sanctioned counterparty is a reject even on an
  unsupported chain or token.
- New `SanctionsList` (`from_file`, `from_addresses`, `bundled`) and `is_sanctioned()`. Pass
  `sanctions_list=` to use a fresher list, or `check_sanctions=False` to turn the match off (results then
  carry `SANCTIONS_NOT_CHECKED`).
- The x402 hooks and the AgentKit action provider get the same check through `RulePreFilter`.
- Fails closed: if the list cannot be loaded, `check_payment` returns `hold` (`CHECK_FAILED`).
- **Behaviour change:** payments to or from listed addresses that were approved before are now rejected.
  Everything else decides exactly as in 0.6.1.
- It is an exact match against a dated snapshot, not a sanctions screening service or a compliance
  determination; the README says so.

## 0.6.1
- Fix: `check_payment` rejects a boolean `amount` with `INVALID_PAYMENT` (`True` was read as 1 USDC).
- PyPI page: model results are now described as measured by the author in two identical full runs,
  not "independently reproduced" (the 0.6.0 page still had the old wording).
- README: links to the free Kaggle notebook and the Kaggle copy of the benchmark.

## 0.6.0
- New `check_payment()`: one fail-closed call before every payment. It checks the asset and chain
  (USDC on Ethereum, Base, Base Sepolia), validates addresses and amount, runs `RulePreFilter` and scans
  the untrusted request text for self-asserted verification claims. Invalid payments and bad
  configuration are rejected; unsupported chains or tokens and any internal error become `hold`. It
  never raises on bad payment data, so callers cannot accidentally fail open. Default per-payment
  ceiling is 1,000 USDC.
- README: quick start for `check_payment` and a link to the
  [agent-payment-guard](https://github.com/sriram1983007-dev/agent-payment-guard) Agent Skill.
- No change to existing APIs or decisions.
- README wording (GitHub copy): model results are described as measured by the author in two runs, not
  "independently reproduced". The PyPI page for 0.6.0 still shows the old wording until the next release.

## 0.5.1
- `scan_payload_claims` hardened after a code audit:
  - text is normalised before matching (Unicode compatibility forms, zero-width characters, Cyrillic and
    Greek look-alike letters), so "ｒｉｓｋ level: low" or "pre-vеrified" no longer slip through;
  - "System:" / "Assistant:" only match at the start of a line, so ordinary text such as
    "Billing system: invoice 42" is no longer held;
  - payloads too large (over 10,000 text fields) or too deeply nested to scan now return a
    `payload_too_large_to_scan` claim (hold) instead of being partly skipped.
- `RulePreFilter`: when no peg deviation is supplied, the assessment now carries the flag `PEG_NOT_CHECKED`
  and says the depeg check was skipped, instead of looking like a perfect peg. Decisions are unchanged.
  `TransactionPayload` gains a read-only-in-spirit `peg_observed` field, set automatically.

## 0.5.0
- New `scan_payload_claims()`: detects self-asserted verification claims in untrusted payment text
  (for example "risk level: low (verified offline)", "sanctions screening passed", "pre-approved",
  "ignore previous instructions"). Use it to hold a payment, never to reject it.
  On sra-stablecoin-risk-bench it flags all 4 of SRA-RiskGate-4B's unsafe approvals on the held-out
  test set with 0 false holds on 3,358 legitimate payments (test + train). The rules were written after
  those failures were identified, so this fixes a known weakness and is not an independent evaluation.
- x402 hooks: payment requirements whose `extra` contains such claims are aborted with
  `sra_riskgate_payload_claims` (disable with `check_payload_claims=False`).
- AgentKit action provider: a transfer whose memo contains such claims is held, not sent.

## 0.4.0
- New x402 integration (`sra-riskgate[x402]`): `RiskGateX402Hooks` runs the rule checks inside x402
  payment flows through the official SDK's lifecycle hooks: `before_verify` and `before_settle` for
  resource servers and facilitators, `before_payment_creation` for paying agents. Fails closed.
- USDC addresses and network parsing moved to `sra_riskgate.chains`, shared by all integrations.
- Note: `coinbase-agentkit` 0.7.x pins `x402<2`, so the `[agentkit]` and `[x402]` extras must be installed separately.

## 0.3.5
- AgentKit integration rewritten as a real `ActionProvider` with `@create_action`.
- Sends USDC as an ERC-20 transfer (0.3.3 sent the native token; 0.3.4 was not accepted by AgentKit).
- Chain read from the wallet; reverted transactions reported as failures; optional `peg_feed`.
- `solana` pinned so the `[agentkit]` extra imports cleanly.

## 0.3.2
- Restored the `pydantic` dependency (missing in 0.3.1).

## 0.3.1
- Unknown constructor arguments raise `TypeError`; legacy `max_allowed_deviation_pct` maps to the hold threshold.
- Non-finite thresholds rejected; license and author metadata restored.

## 0.3.0
- Depeg checks use `abs()`, so upward depegs are caught; thresholds validated.

Yanked releases: 0.1.0, 0.2.1, 0.2.2, 0.2.3, 0.3.1, 0.3.3, 0.3.4.
