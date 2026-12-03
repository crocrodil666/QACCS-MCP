"""Token-2022 extension profiler.

Rows 198/204/205/215 of charter 196-215 are only testable if the extension set of a
mint can be read deterministically instead of assumed. This parses the TLV block of a
Token-2022 mint and reports the hooks that matter: transfer hook program, permanent
delegate, transfer fee bps, metadata pointer.

Read-only, no network side effects.
"""
from __future__ import annotations

import base64
import json
import urllib.request
from typing import Any

TOKEN_2022 = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
ACCOUNT_TYPE_MINT = 1
BASE_MINT_LEN = 82
ACCOUNT_TYPE_OFFSET = 165

EXT = {
    1: "transfer_fee_config",
    2: "transfer_fee_amount",
    4: "mint_close_authority",
    6: "confidential_transfer_mint",
    9: "non_transferable",
    12: "permanent_delegate",  # confirmed on-chain 2026-12-03
    14: "transfer_hook",       # label unverified
    18: "metadata_pointer",    # label unverified
    19: "transfer_hook_account",
    23: "token_metadata",
}


def _b58(b: bytes) -> str:
    A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = A[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + s


def parse(raw: bytes) -> dict[str, Any]:
    """Parse a Token-2022 mint buffer into an extension report."""
    if len(raw) <= ACCOUNT_TYPE_OFFSET or raw[ACCOUNT_TYPE_OFFSET] != ACCOUNT_TYPE_MINT:
        return {"extensions": [], "note": "no extension TLV"}

    found, out = set(), []
    off = ACCOUNT_TYPE_OFFSET + 1
    while off + 4 <= len(raw):
        etype = int.from_bytes(raw[off:off + 2], "little")
        elen = int.from_bytes(raw[off + 2:off + 4], "little")
        data = raw[off + 4: off + 4 + elen]
        off += 4 + elen
        name = EXT.get(etype, f"unknown_{etype}")
        found.add(etype)
        item: dict[str, Any] = {"type": name, "len": elen}
        if etype == 12 and len(data) >= 32:
            item["delegate"] = _b58(data[:32])
        elif etype == 14 and len(data) >= 64:
            item["authority"] = _b58(data[:32])
            item["program"] = _b58(data[32:64])
        elif etype == 18 and len(data) >= 64:
            item["authority"] = _b58(data[:32])
            item["metadata_address"] = _b58(data[32:64])
        elif etype == 1 and len(data) >= 108:
            item["older_bps"] = int.from_bytes(data[88:90], "little")
            item["newer_bps"] = int.from_bytes(data[106:108], "little")
        out.append(item)

    return {
        "extensions": out,
        "has_hook": 14 in found,
        "has_permanent_delegate": 12 in found,
        "has_transfer_fee": 1 in found,
        "has_metadata_pointer": 18 in found,
        "gating_capable": 14 in found,
        "clawback_capable": 12 in found,
        "fee_bps_max": max([o.get("newer_bps", 0) for o in out] or [0]),
    }


def profile(mint: str, rpc_url: str = "") -> dict[str, Any]:
    url = rpc_url or "https://api.mainnet-beta.solana.com"
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getAccountInfo",
                       "params": [mint, {"encoding": "base64"}]}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        payload = json.loads(r.read())
    value = (payload.get("result") or {}).get("value")
    if not value:
        return {"mint": mint, "exists": False}
    if value["owner"] != TOKEN_2022:
        return {"mint": mint, "exists": True, "token_program": value["owner"],
                "token2022": False, "extensions": []}

    raw = base64.b64decode(value["data"][0])
    parsed = parse(raw)
    return {"mint": mint, "exists": True, "token2022": True, **parsed}
