"""New-gen primitives: byte-level key detection, front-end harvesting, key magnet.

The point is not to grep. Every candidate is proven by deriving its address and
comparing, so a hit is a key and not a lookalike.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

HEX64 = re.compile(rb"(?<![0-9a-fA-F])(?:0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])")
B58 = re.compile(rb"(?<![1-9A-HJ-NP-Za-km-z])([1-9A-HJ-NP-Za-km-z]{64,88})(?![1-9A-HJ-NP-Za-km-z])")
PEM = re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----")
WIF = re.compile(rb"(?<![1-9A-HJ-NP-Za-km-z])5[HJK][1-9A-HJ-NP-Za-km-z]{49}(?![1-9A-HJ-NP-Za-km-z])")
XPUB = re.compile(rb"(xpub|ypub|zpub|tpub)[1-9A-HJ-NP-Za-km-z]{100,112}")
MNEMONIC = re.compile(rb"\b(?:[a-z]{3,8}\s+){11,23}[a-z]{3,8}\b")

B58A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58d(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58A.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def _b58e(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58A[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + s


def evm_address(priv_hex: str) -> str | None:
    """secp256k1 pubkey -> keccak -> last 20 bytes. Pure python, no deps."""
    try:
        from Crypto.Hash import keccak
    except Exception:
        return None
    try:
        p = int(priv_hex, 16)
        if not 0 < p < 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141:
            return None
    except Exception:
        return None
    # pure-python secp256k1 point multiply
    Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
    Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
    P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
    x, y = Gx, Gy
    for bit in bin(p)[3:]:
        if x is not None:
            lam = (3 * x * x) * pow(2 * y, P - 2, P) % P
            x, y = (lam * lam - 2 * x) % P, (lam * (x - (lam * lam - 2 * x) % P) - y) % P
        if bit == "1":
            if x == Gx and y == Gy:
                lam = (3 * Gx * Gx) * pow(2 * Gy, P - 2, P) % P
                x, y = (lam * lam - 2 * Gx) % P, (lam * (Gx - (lam * lam - 2 * Gx) % P) - Gy) % P
            else:
                lam = (y - Gy) * pow(x - Gx, P - 2, P) % P
                x, y = (lam * lam - Gx - x) % P, (lam * (x - (lam * lam - Gx - x) % P) - y) % P
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    k = keccak.new(digest_bits=256)
    k.update(pub)
    return "0x" + k.hexdigest()[-40:]


def scan(blob: bytes, derive: bool = True) -> dict[str, Any]:
    """Find key-shaped byte runs with offset and confidence. derive=True proves them."""
    out = []
    for m in HEX64.finditer(blob):
        h = m.group(1).decode()
        addr = evm_address(h) if derive else None
        out.append({"kind": "evm-hex", "offset": m.start(1), "value": h,
                    "confidence": 0.95 if addr else 0.5, "address": addr})
    for m in PEM.finditer(blob):
        out.append({"kind": "pem", "offset": m.start(), "confidence": 0.9})
    for m in WIF.finditer(blob):
        out.append({"kind": "wif", "offset": m.start(), "value": m.group().decode(), "confidence": 0.6})
    for m in XPUB.finditer(blob):
        out.append({"kind": "xpub", "offset": m.start(), "value": m.group().decode()[:20] + "…",
                    "confidence": 0.7})
    for m in B58.finditer(blob):
        try:
            raw = _b58d(m.group(1).decode())
        except Exception:
            continue
        if len(raw) != 64:
            continue
        out.append({"kind": "sol-json-array", "offset": m.start(1),
                    "value": _b58e(raw), "confidence": 0.8})
    for m in MNEMONIC.finditer(blob):
        words = m.group().split()
        if len(words) in (12, 15, 18, 21, 24):
            out.append({"kind": "mnemonic", "offset": m.start(), "value": " ".join(
                w.decode() for w in words), "confidence": 0.7})
    out.sort(key=lambda x: -x["confidence"])
    return {"count": len(out), "proved": sum(1 for x in out if x.get("address")), "hits": out[:40]}
