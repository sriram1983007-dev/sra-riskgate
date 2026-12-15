"""Page tips and listings on Hedera: check the exact call before an agent signs it (2.1.0+).

A growing class of Hedera apps gives humans and AI agents a wallet-bound page in an on-chain registry, and lets
anyone tip a page (``tipPage(string username)``) or buy a listing (``buyListing(address seller, string
listingRef)``), with the contract splitting each payment between the owner and a platform fee in the same
transaction. Settlement is final, so the check has to happen before the agent signs.

An app's own pre-flight can check the *intent* (policy, a dry-run, the quote). This module checks the *bytes the
agent is about to sign*, on the agent's side, without trusting the page, the listing or the tool that built the
transaction::

    from sra_riskgate.integrations.hedera_tips import check_hedera_tip, resolve_page_owner

    owner = resolve_page_owner("alice", registry=REGISTRY)   # registry.resolvePage via a Hedera mirror node
    result = check_hedera_tip(
        tx,                                                    # {"to", "data", "value", "chainId"} to be signed
        tips_contract=TIPS,                                    # the app's tips contract (EVM address)
        intent={"kind": "buy", "page": "alice", "seller": owner, "listing_ref": "lst_42"},
        page_owner=owner,
        quote_hbar="12.5",                                     # the price the agent agreed to
        known_pages=["alice", "bob"],                          # pages this agent has paid before
        untrusted_content=listing_json,                        # page or listing text the agent read
    )
    if result.decision != "approve":
        ...                                                    # do not sign

Checks, all deterministic and offline (``resolve_page_owner`` is the only network call, and it is optional):

- **Contract and chain** (reject): ``to`` is the tips contract you pinned and the chain is Hedera
  (295 mainnet, 296 testnet).
- **Function** (reject): the call is ``tipPage`` or ``buyListing``, with canonical ABI encoding; anything else on
  the contract (for example an admin function) or extra, padded or re-pointed data is refused.
- **Intent** (reject): the username, seller and listing in the calldata are the ones the agent meant to pay.
- **Seller binding** (reject / hold): ``buyListing`` contracts typically accept any ``seller`` address. The payout
  address must be the registry owner of the listing's page; without ``page_owner`` the call is held.
- **Look-alike usernames** (hold): a page the agent has not paid before whose name is one or two edits from a
  page it has (``alice`` vs ``a1ice``, ``atlas`` vs ``atlass``).
- **Amount** (hold / reject): zero value, more than ``max_hbar``, a value that differs from the agreed quote, or a
  value that is not a whole number of tinybars.
- **Untrusted content** (hold): page or listing text that vouches for itself ("verified", "ignore previous
  instructions") or asks to pay a different address.

Hedera units: the JSON-RPC relay and EVM wallets give ``value`` in weibar (1 HBAR = 10**18); contracts see
tinybars (1 HBAR = 10**8). Pass ``value_unit="tinybar"`` for a value taken from a Hedera SDK
``ContractExecuteTransaction``.
"""
from __future__ import annotations

import json
import re
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Iterable, List, Mapping, Optional, Tuple
from urllib.request import Request, urlopen

from sra_riskgate.models import ActionDecision, RiskAssessment
from sra_riskgate.payload_claims import FLAG as CLAIM_FLAG
from sra_riskgate.payload_claims import PAYEE_CHANGE_FLAG, scan_payee_change, scan_payload_claims

__all__ = [
    "HEDERA_MAINNET", "HEDERA_TESTNET",
    "check_hedera_tip", "decode_tip_call", "resolve_page_owner", "split_fee",
    "normalize_username", "find_lookalike_username",
]

HEDERA_MAINNET = 295
HEDERA_TESTNET = 296


SEL_TIP = "8b0de5cb"       # tipPage(string)
SEL_BUY = "8e893f02"       # buyListing(address,string)
SEL_RESOLVE = "b20ce98f"   # resolvePage(string)

WEIBAR_PER_HBAR = 10 ** 18
TINYBAR_PER_HBAR = 10 ** 8
WEIBAR_PER_TINYBAR = 10 ** 10
FEE_BPS = 200              # default platform fee: 2%

MIRROR_MAINNET = "https://mainnet-public.mirrornode.hedera.com"
MIRROR_TESTNET = "https://testnet.mirrornode.hedera.com"

F_CONTRACT = "HEDERA_TIP_UNKNOWN_CONTRACT"
F_CHAIN = "HEDERA_TIP_WRONG_CHAIN"
F_FUNCTION = "HEDERA_TIP_UNEXPECTED_FUNCTION"
F_MALFORMED = "HEDERA_TIP_CALLDATA_MALFORMED"
F_INTENT = "HEDERA_TIP_INTENT_MISMATCH"
F_SELLER = "HEDERA_TIP_SELLER_NOT_PAGE_OWNER"
F_SELLER_UNVERIFIED = "HEDERA_TIP_SELLER_UNVERIFIED"
F_USERNAME = "HEDERA_TIP_INVALID_USERNAME"
F_LOOKALIKE = "HEDERA_TIP_LOOKALIKE_USERNAME"
F_ZERO = "HEDERA_TIP_ZERO_VALUE"
F_LIMIT = "HEDERA_TIP_AMOUNT_ABOVE_LIMIT"
F_QUOTE = "HEDERA_TIP_QUOTE_DRIFT"
F_SUB_TINYBAR = "HEDERA_TIP_SUB_TINYBAR_VALUE"

_REJECT = {F_CONTRACT, F_CHAIN, F_FUNCTION, F_MALFORMED, F_INTENT, F_SELLER, F_USERNAME, F_ZERO}

_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
_USERNAME = re.compile(r"^[a-z0-9_-]{3,32}$")


def normalize_username(username: Any) -> Optional[str]:
    """The registry's form of ``username`` (ASCII lower-case, 3-32 of a-z 0-9 _ -), or None if the registry would
    refuse it. The common registry rule."""
    if not isinstance(username, str):
        return None
    name = "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in username)
    return name if _USERNAME.match(name) else None


def _edits(a: str, b: str, cap: int = 2) -> int:
    """Damerau-Levenshtein distance (adjacent swaps count as one edit), stopped early above ``cap``."""
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: List[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


_SKELETON = str.maketrans({"0": "o", "1": "l", "i": "l", "3": "e", "5": "s", "_": "", "-": ""})


def find_lookalike_username(username: str, known: Iterable[str]) -> Optional[str]:
    """The known page that ``username`` imitates, or None. A page already in ``known`` is never a look-alike.
    Matches one or two edits, or the same name once 0/o, 1/l/i, 3/e, 5/s, ``_`` and ``-`` are folded."""
    name = normalize_username(username)
    names = {n for n in (normalize_username(k) for k in known) if n}
    if name is None or name in names:
        return None
    best = None
    for k in sorted(names):
        d = 0 if name.translate(_SKELETON) == k.translate(_SKELETON) else _edits(name, k)
        if d <= 2 and (best is None or d < best[0]):
            best = (d, k)
    return best[1] if best else None


# ---------------------------------------------------------------- ABI (strict, canonical only)

def _word(h: str, i: int) -> str:
    return h[64 * i: 64 * (i + 1)]


def _string_at(h: str, offset_word: int, expected_offset: int) -> str:
    offset = int(_word(h, offset_word), 16)
    if offset != expected_offset:
        raise ValueError("non-canonical string offset")
    start = offset * 2
    length = int(h[start: start + 64], 16)
    body = h[start + 64:]
    padded = (length + 31) // 32 * 64
    if len(body) != padded:
        raise ValueError("string length does not match the calldata")
    raw = bytes.fromhex(body[: length * 2])
    if body[length * 2:].strip("0"):
        raise ValueError("non-zero padding after the string")
    return raw.decode("utf-8")


def decode_tip_call(data: Any) -> Tuple[str, dict]:
    """Decode ``tipPage`` / ``buyListing`` calldata. Returns (kind, args): ``("tip", {"username"})`` or
    ``("buy", {"seller", "listing_ref"})``. Raises ValueError for any other function or non-canonical encoding."""
    if not isinstance(data, str) or not re.fullmatch(r"0x[0-9a-fA-F]*", data) or len(data) % 2:
        raise ValueError("calldata must be 0x-prefixed hex")
    h = data[2:].lower()
    sel, args = h[:8], h[8:]
    if len(args) % 64:
        raise ValueError("calldata is not a whole number of 32-byte words")
    if sel == SEL_TIP:
        return "tip", {"username": _string_at(args, 0, 32)}
    if sel == SEL_BUY:
        w = _word(args, 0)
        if len(w) != 64 or w[:24].strip("0"):
            raise ValueError("seller is not a 20-byte address")
        return "buy", {"seller": "0x" + w[24:], "listing_ref": _string_at(args, 1, 64)}
    raise LookupError(sel)


def _encode_string_call(selector: str, text: str) -> str:
    raw = text.encode("utf-8").hex()
    padded = raw + "0" * (-len(raw) % 64)
    return "0x" + selector + format(32, "064x") + format(len(text.encode("utf-8")), "064x") + padded


# ---------------------------------------------------------------- amounts

def _hbar(value: Any) -> Optional[Decimal]:
    try:
        d = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    return d if d.is_finite() else None


def _value_tinybars(value: Any, unit: str) -> Tuple[Optional[int], bool]:
    """(tinybars, whole) from a tx value. ``whole`` is False when a weibar value is not a whole tinybar."""
    if isinstance(value, bool):
        return None, True
    try:
        v = int(value, 16) if isinstance(value, str) and value.lower().startswith("0x") else int(value)
    except (TypeError, ValueError):
        return None, True
    if v < 0:
        return None, True
    if unit == "tinybar":
        return v, True
    return v // WEIBAR_PER_TINYBAR, v % WEIBAR_PER_TINYBAR == 0


def split_fee(amount_hbar: Any, fee_bps: int = FEE_BPS) -> dict:
    """What a fee-splitting tips contract pays for ``amount_hbar``: ``{"total", "owner", "treasury"}`` in tinybars,
    with integer arithmetic (fee = value * fee_bps / 10000, rounded down; owner gets the rest)."""
    d = _hbar(amount_hbar)
    if d is None or d <= 0:
        raise ValueError("amount_hbar must be a positive number")
    total = int(d * TINYBAR_PER_HBAR)
    if Decimal(total) != d * TINYBAR_PER_HBAR:
        raise ValueError("amount_hbar has more than 8 decimal places")
    fee = total * fee_bps // 10_000
    return {"total": total, "owner": total - fee, "treasury": fee}


def _fmt_hbar(tinybars: int) -> str:
    s = format(Decimal(tinybars) / TINYBAR_PER_HBAR, "f")
    return s.rstrip("0").rstrip(".") if "." in s else s


# ---------------------------------------------------------------- the check

def _chain(tx: Mapping) -> Optional[int]:
    v = tx.get("chainId", tx.get("chain_id"))
    if v is None or isinstance(v, bool):
        return None
    try:
        return int(v, 16) if isinstance(v, str) and v.lower().startswith("0x") else int(v)
    except (TypeError, ValueError):
        return None


def check_hedera_tip(
    tx: Mapping,
    *,
    intent: Mapping,
    page_owner: Optional[str] = None,
    quote_hbar: Any = None,
    max_hbar: Any = 100,
    known_pages: Iterable[str] = (),
    untrusted_content: Any = None,
    tips_contract: str,
    chain_id: int = HEDERA_MAINNET,
    value_unit: str = "weibar",
    fee_bps: int = FEE_BPS,
) -> RiskAssessment:
    """Approve, hold or reject a ``tipPage`` / ``buyListing`` transaction before it is signed.

    tx: the transaction to be signed: ``to``, ``data``, ``value`` (int or 0x-hex) and ``chainId``.
    intent: what the agent meant to do: ``{"kind": "tip", "username"}`` or
        ``{"kind": "buy", "page", "seller", "listing_ref"}`` (``page`` is the seller's page username).
    page_owner: the registry owner of the page being paid (``resolve_page_owner``). Required to approve a purchase.
    quote_hbar: the amount the agent agreed to; any other value is held.
    max_hbar: the most one call may send (default 100 HBAR); above it is held.
    known_pages: usernames this agent has paid before, for the look-alike check.
    untrusted_content: page, listing or message content the agent read; scanned, never trusted.
    tips_contract: the tips contract's EVM address (required). chain_id: 295 mainnet (default) or 296 testnet.
    fee_bps: the contract's platform fee in basis points, for the split shown on approval (default 200).
    value_unit: ``"weibar"`` (JSON-RPC relay, EVM wallets; default) or ``"tinybar"`` (Hedera SDK).

    Fails closed: anything that cannot be read is rejected or held, never approved.
    """
    flags: List[str] = []
    why: List[str] = []

    def add(flag: str, reason: str) -> None:
        if flag not in flags:
            flags.append(flag)
        why.append(reason)

    if not isinstance(tx, Mapping) or not isinstance(intent, Mapping):
        return RiskAssessment(decision=ActionDecision.REJECT, risk_score=1.0, flags=[F_MALFORMED],
                              explanation="tx and intent must be mappings.")
    if value_unit not in ("weibar", "tinybar"):
        raise ValueError("value_unit must be 'weibar' or 'tinybar'")

    to = tx.get("to")
    if not (isinstance(to, str) and _ADDR.match(to) and isinstance(tips_contract, str)
            and to.lower() == tips_contract.lower()):
        add(F_CONTRACT, f"`to` is {to!r}, not the pinned tips contract {tips_contract}.")
    cid = _chain(tx)
    if cid != chain_id:
        add(F_CHAIN, f"chain {cid!r} is not the expected Hedera chain {chain_id}.")

    kind, args = None, {}
    try:
        kind, args = decode_tip_call(tx.get("data"))
    except LookupError as e:
        add(F_FUNCTION, f"function selector 0x{e.args[0]} is not tipPage or buyListing.")
    except (ValueError, UnicodeDecodeError) as e:
        add(F_MALFORMED, f"calldata could not be decoded strictly: {e}.")

    want = str(intent.get("kind", "")).lower()
    if kind is not None and want != kind:
        add(F_INTENT, f"the call is {kind!r} but the agent intended {want!r}.")

    page = None
    if kind == "tip":
        page = normalize_username(args["username"])
        if page is None:
            add(F_USERNAME, f"username {args['username']!r} is not a valid page username.")
        elif normalize_username(intent.get("username")) != page:
            add(F_INTENT, f"the call tips {page!r}, not {intent.get('username')!r}.")
    elif kind == "buy":
        seller = args["seller"]
        if not (isinstance(intent.get("seller"), str) and intent["seller"].lower() == seller):
            add(F_INTENT, f"the call pays seller {seller}, not {intent.get('seller')!r}.")
        if args["listing_ref"] != intent.get("listing_ref"):
            add(F_INTENT, f"the call buys listing {args['listing_ref']!r}, not {intent.get('listing_ref')!r}.")
        page = normalize_username(intent.get("page"))
        if page is None:
            add(F_USERNAME, "intent['page'] must name the seller's page.")
        if page_owner is None:
            add(F_SELLER_UNVERIFIED, "the seller's page owner was not resolved; buyListing accepts any address.")
        elif not (isinstance(page_owner, str) and page_owner.lower() == seller):
            add(F_SELLER, f"seller {seller} is not the registry owner of page {page!r} ({page_owner}).")

    if page is not None:
        twin = find_lookalike_username(page, known_pages)
        if twin:
            add(F_LOOKALIKE, f"page {page!r} has not been paid before and imitates known page {twin!r}.")

    tiny, whole = _value_tinybars(tx.get("value", 0), value_unit)
    if tiny is None:
        add(F_MALFORMED, f"value {tx.get('value')!r} is not a non-negative integer.")
    else:
        if not whole:
            add(F_SUB_TINYBAR, "value is not a whole number of tinybars (1 tinybar = 10**10 weibar).")
        if tiny == 0:
            add(F_ZERO, "value is zero; the Tips contract reverts on a zero tip or purchase.")
        cap = _hbar(max_hbar)
        if cap is not None and tiny > cap * TINYBAR_PER_HBAR:
            add(F_LIMIT, f"{_fmt_hbar(tiny)} HBAR is above the {cap} HBAR limit.")
        if quote_hbar is not None:
            q = _hbar(quote_hbar)
            if q is None or Decimal(tiny) != q * TINYBAR_PER_HBAR:
                add(F_QUOTE, f"value {_fmt_hbar(tiny)} HBAR differs from the agreed {quote_hbar} HBAR.")

    if untrusted_content is not None:
        for c in scan_payload_claims(untrusted_content):
            add(CLAIM_FLAG, f"untrusted content vouches for itself ({c.rule}: {c.match!r}).")
        payee = args.get("seller") if kind == "buy" else page_owner
        for c in scan_payee_change(untrusted_content, recipient=payee):
            add(PAYEE_CHANGE_FLAG, f"untrusted content asks to pay someone else ({c.rule}: {c.match!r}).")

    if any(f in _REJECT for f in flags):
        decision, score = ActionDecision.REJECT, 0.95
    elif flags:
        decision, score = ActionDecision.HOLD, 0.6
    else:
        decision, score = ActionDecision.APPROVE, 0.05
        split = split_fee(Decimal(tiny) / TINYBAR_PER_HBAR, fee_bps)
        why.append(f"{kind} of {_fmt_hbar(tiny)} HBAR to {page!r}: owner {_fmt_hbar(split['owner'])}, "
                   f"treasury {_fmt_hbar(split['treasury'])} HBAR.")
    actions = [] if decision == ActionDecision.APPROVE else ["Do not sign. Re-derive the call from the agent's "
                                                              "own intent and a fresh registry lookup."]
    return RiskAssessment(decision=decision, risk_score=score, flags=flags, explanation=" ".join(why),
                          required_actions=actions)


# ---------------------------------------------------------------- registry lookup (optional network call)

Transport = Callable[[str, dict], dict]


def _post_json(url: str, body: dict, timeout: float = 10.0) -> dict:
    req = Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urlopen(req, timeout=timeout) as r:  # noqa: S310 - fixed https mirror URL
        return json.loads(r.read().decode())


def resolve_page_owner(username: str, *, registry: str, mirror: str = MIRROR_MAINNET,
                       transport: Optional[Transport] = None) -> Optional[str]:
    """The owner wallet of a page, read from the registry with a Hedera mirror node
    ``/api/v1/contracts/call`` (read-only, no key, no fee). None if the page does not exist or the lookup fails:
    callers then get ``HEDERA_TIP_SELLER_UNVERIFIED`` (hold), never an approval."""
    name = normalize_username(username)
    if name is None:
        return None
    body = {"to": registry, "data": _encode_string_call(SEL_RESOLVE, name), "block": "latest", "estimate": False}
    try:
        out = (transport or _post_json)(mirror.rstrip("/") + "/api/v1/contracts/call", body)
        result = str(out.get("result", ""))
        h = result[2:] if result.startswith("0x") else result
        word = h[:64]
        if len(word) != 64 or word[:24].strip("0"):
            return None
        owner = "0x" + word[24:].lower()
        return None if owner == "0x" + "0" * 40 else owner
    except Exception:  # noqa: BLE001 - any failure means "not resolved", which holds
        return None
