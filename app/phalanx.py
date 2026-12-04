"""PHALANX primitives: scope gate, context teleport, stego carrier, sharding, resurrection.

All offline and unit-testable: no network, no guessing. Each function has one job.
"""
from __future__ import annotations

import json
import re
import zlib
from typing import Any

CTX = ("attr_dq", "js_string", "json_value", "template_lit")
ESC = {
    "attr_dq": lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;"),
    "js_string": lambda s: s.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c"),
    "json_value": lambda s: s.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c"),
    "template_lit": lambda s: s.replace("\\", "\\\\").replace("`", "\\`").replace("$", "\\$")
                                 .replace("<", "\\u003c"),
}
PNG_SIG = b"\x89PNG\r\n\x1a\n"
EOZ_MARK = b"\x00PW\x00"


def scope_check(target: str, allowed: list[str]) -> bool:
    """ROE gate: exact host, or *.suffix wildcard. Bare IP matches exactly only."""
    t = target.strip().lower()
    for a in allowed:
        a = a.strip().lower()
        if not a:
            continue
        if a.startswith("*."):
            if t == a[2:] or t.endswith(a[1:]):
                return True
        elif t == a:
            return True
    return False


def teleport(payload: str, entry: str, exit_: str) -> dict[str, Any]:
    """Re-encode a payload so it stays parseable across a context hop.

    Escaping per target grammar is the whole trick: the interpreter that survives
    reads its own encoding. Not obfuscation, grammar preservation.
    """
    if entry not in CTX or exit_ not in CTX:
        raise ValueError(f"context must be one of {CTX}")
    out = ESC[exit_](payload)
    return {"entry": entry, "exit": exit_, "payload": out,
            "roundtrip_hint": f"unescape as {exit_} before executing"}


def wrap_png(png: bytes, agent: bytes) -> bytes:
    """Append an agent after IEND behind a marker. Viewers ignore the tail."""
    if not png.startswith(PNG_SIG):
        raise ValueError("not a PNG")
    return png + EOZ_MARK + zlib.compress(agent, 9)


def unwrap_png(blob: bytes) -> bytes:
    i = blob.rfind(EOZ_MARK)
    if i < 0:
        raise ValueError("no PW marker")
    return zlib.decompress(blob[i + len(EOZ_MARK):])


def shard(secret: bytes, n: int = 3) -> list[str]:
    """Additive XOR n-of-n split, hex-encoded. Recombine is order independent."""
    import os
    shares = [os.urandom(len(secret)) for _ in range(n - 1)]
    acc = bytearray(secret)
    for s in shares:
        for i, b in enumerate(s):
            acc[i] ^= b
    return [s.hex() for s in shares] + [bytes(acc).hex()]


def recombine(shares: list[str]) -> str:
    out = bytes.fromhex(shares[0])
    for h in shares[1:]:
        b = bytes.fromhex(h)
        out = bytes(x ^ y for x, y in zip(out, b))
    return out.hex()


FORMATS = [(b"-----BEGIN OPENSSH PRIVATE KEY", "openssh"),
           (b"-----BEGIN ENCRYPTED PRIVATE KEY", "pkcs8-enc"),
           (b"-----BEGIN PRIVATE KEY", "pkcs8"),
           (b"\x30\x82", "der"),
           (b"{", "json")]


def resurrect(fragments: list[dict]) -> dict[str, Any]:
    """Order fragments by offset, patch opportunistically, vote the format."""
    frags = sorted(fragments, key=lambda f: f.get("offset", 0))
    buf = bytearray()
    for f in frags:
        raw = bytes.fromhex(f["hex"]) if f.get("hex") else f.get("data", b"")
        try:
            buf += zlib.decompress(raw)
        except Exception:
            buf += raw
    blob = bytes(buf)
    fmt = next((name for needle, name in FORMATS if needle in blob), "unknown")
    return {"bytes": len(blob), "format": fmt,
            "gaps": sum(1 for f in frags if f.get("gap")),
            "sha256_prefix": __import__("hashlib").sha256(blob).hexdigest()[:16]}


def jwt_flags(token: str) -> dict[str, Any]:
    """Cheap authz-surface read: alg, kid presence, exp presence. No crypto."""
    parts = token.split(".")
    if len(parts) != 3:
        return {"valid_shape": False}
    import base64
    def dec(s: str) -> dict:
        try:
            return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
        except Exception:
            return {}
    head, body = dec(parts[0]), dec(parts[1])
    if not head.get("alg"):
        return {"valid_shape": False}
    return {"valid_shape": True, "alg": head.get("alg"), "kid": "kid" in head,
            "exp": "exp" in body, "iss": body.get("iss"),
            "alg_none": str(head.get("alg", "")).lower() == "none",
            "risk": ("alg-none" if str(head.get("alg", "")).lower() == "none"
                     else "no-exp" if "exp" not in body else "ok")}
