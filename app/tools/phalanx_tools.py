"""PHALANX tool surface — 6 tools, all offline-capable, no guessing."""
from __future__ import annotations

from typing import Any

from .. import phalanx
from ..registry import tool
from . import env


@tool("phalanx.scope", "ROE gate. Exact host or *.wildcard only; bare IPs match exactly. "
      "Every other phalanx tool should be called after this passes.", tags=("phalanx", "scope"))
def phalanx_scope(target: str = "", allowed: str = "") -> dict[str, Any]:
    if not target:
        return env("scope needs target=", {"ability": "phalanx.scope"}, ok=False)
    allow = [a for a in allowed.replace(",", " ").split() if a]
    ok = phalanx.scope_check(target, allow)
    return env(f"scope {target}: {'IN' if ok else 'OUT'} ({len(allow)} rule(s))",
               {"ability": "phalanx.scope", "allowed": allow, "in_scope": ok}, ok=ok)


@tool("phalanx.teleport", "Re-encode a payload across a parser-context hop so both grammars "
      "read it. Context: attr_dq | js_string | json_value | template_lit.",
      tags=("phalanx", "inject"))
def phalanx_teleport(payload: str = "", entry: str = "attr_dq", exit: str = "js_string") -> dict[str, Any]:
    if not payload:
        return env("teleport needs payload=", {"ability": "phalanx.teleport"}, ok=False)
    try:
        r = phalanx.teleport(payload, entry, exit)
    except ValueError as e:
        return env(str(e), {"ability": "phalanx.teleport"}, ok=False)
    return env(f"teleport {entry}->{exit}: {len(r['payload'])} bytes", {"ability": "phalanx.teleport", **r})


@tool("phalanx.packetwrap", "Ride an agent after PNG IEND behind a marker and read it back. "
      "Viewers render the image untouched.", tags=("phalanx", "stego"))
def phalanx_packetwrap(png_b64: str = "", agent: str = "", unwrap: bool = False) -> dict[str, Any]:
    import base64
    if unwrap:
        try:
            return env("unwrapped", {"ability": "phalanx.packetwrap",
                                     "agent": phalanx.unwrap_png(base64.b64decode(png_b64)).decode("utf-8", "replace")})
        except Exception as e:
            return env(f"unwrap failed: {e}", {"ability": "phalanx.packetwrap"}, ok=False)
    if not png_b64 or not agent:
        return env("packetwrap needs png_b64= and agent=", {"ability": "phalanx.packetwrap"}, ok=False)
    try:
        out = phalanx.wrap_png(base64.b64decode(png_b64), agent.encode())
    except Exception as e:
        return env(f"wrap failed: {e}", {"ability": "phalanx.packetwrap"}, ok=False)
    return env(f"wrapped: carrier +{len(out) - len(base64.b64decode(png_b64))} bytes",
               {"ability": "phalanx.packetwrap", "png_b64": base64.b64encode(out).decode()})


@tool("phalanx.shard", "Split a secret additively into n shares, or recombine them. "
      "Order independent; no share alone reveals the secret.", tags=("phalanx", "keys"))
def phalanx_shard(secret_hex: str = "", shares: str = "", n: int = 3) -> dict[str, Any]:
    if shares:
        parts = [s for s in shares.replace(",", " ").split() if s]
        try:
            return env(f"recombined from {len(parts)} shares",
                       {"ability": "phalanx.shard", "secret_hex": phalanx.recombine(parts)},
                       ok=len(parts) > 1)
        except Exception as e:
            return env(f"recombine failed: {e}", {"ability": "phalanx.shard"}, ok=False)
    if not secret_hex:
        return env("shard needs secret_hex= or shares=", {"ability": "phalanx.shard"}, ok=False)
    try:
        sh = phalanx.shard(bytes.fromhex(secret_hex), max(2, min(int(n), 16)))
    except Exception as e:
        return env(f"shard failed: {e}", {"ability": "phalanx.shard"}, ok=False)
    return env(f"sharded into {len(sh)} shares", {"ability": "phalanx.shard", "shares": sh})


@tool("phalanx.resurrect", "Rebuild a blob from fragments and vote its format. "
      "Fragments: JSON list of {offset, hex[, gap]}.", tags=("phalanx", "keys"))
def phalanx_resurrect(fragments_json: str = "") -> dict[str, Any]:
    import json
    if not fragments_json:
        return env("resurrect needs fragments_json=", {"ability": "phalanx.resurrect"}, ok=False)
    try:
        frags = json.loads(fragments_json)
        r = phalanx.resurrect(frags)
    except Exception as e:
        return env(f"resurrect failed: {e}", {"ability": "phalanx.resurrect"}, ok=False)
    return env(f"resurrected {r['bytes']} bytes, format={r['format']}",
               {"ability": "phalanx.resurrect", **r}, ok=r["format"] != "unknown")


@tool("phalanx.jwtflags", "Read a JWT's authz surface without verifying: alg, none-alg, kid, exp.",
      tags=("phalanx", "auth"))
def phalanx_jwtflags(token: str = "") -> dict[str, Any]:
    if not token:
        return env("jwtflags needs token=", {"ability": "phalanx.jwtflags"}, ok=False)
    r = phalanx.jwt_flags(token.strip())
    return env(f"jwt: alg={r.get('alg')} risk={r.get('risk')}",
               {"ability": "phalanx.jwtflags", **r}, ok=r.get("valid_shape", False))
