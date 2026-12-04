"""PHALANX tool surface — 6 tools, all offline-capable, no guessing."""
from __future__ import annotations

from typing import Any

from .. import phalanx, phalanx2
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
@tool("phalanx.nonce", "Recover an ECDSA key from a reused nonce (same r, two sigs). Exact math.",
      tags=("phalanx", "crypto"))
def phalanx_nonce(r: str = "", s1: str = "", z1: str = "", s2: str = "", z2: str = "") -> dict[str, Any]:
    try:
        out = phalanx2.nonce_reuse(*(int(x, 16) for x in (r, s1, z1, s2, z2)))
    except Exception as e:
        return env(f"nonce needs five hex args: {e}", {"ability": "phalanx.nonce"}, ok=False)
    return env(f"nonce reuse: {'RECOVERED' if out['ok'] else out.get('reason')}",
               {"ability": "phalanx.nonce", **out}, ok=out["ok"])


@tool("phalanx.gcd", "Factor two RSA moduli that share a prime.", tags=("phalanx", "crypto"))
def phalanx_gcd(n1: str = "", n2: str = "") -> dict[str, Any]:
    try:
        out = phalanx2.shared_prime(int(n1), int(n2))
    except Exception as e:
        return env(f"gcd needs two ints: {e}", {"ability": "phalanx.gcd"}, ok=False)
    return env(f"gcd: {'FACTORED' if out['ok'] else out.get('reason')}",
               {"ability": "phalanx.gcd", **out}, ok=out["ok"])


@tool("phalanx.grover", "Optimal Grover iteration count and qubit estimate for a keyspace.",
      tags=("phalanx", "quantum"))
def phalanx_grover(space: int = 0) -> dict[str, Any]:
    out = phalanx2.grover_plan(int(space))
    return env(f"grover: {out.get('iterations')} iters vs {out.get('classical_expected')} classical",
               {"ability": "phalanx.grover", **out}, ok=out["ok"])


@tool("phalanx.bloom", "Build an md5-window membership condition so one request tests thousands "
      "of prefixes.", tags=("phalanx", "inject"))
def phalanx_bloom(hashes: str = "", col: str = "k", k: int = 4) -> dict[str, Any]:
    hs = [h for h in hashes.replace(",", " ").split() if h]
    out = phalanx2.bloom_condition(hs, col=col, k=int(k))
    return env(f"bloom: {out.get('candidates', 0)} candidates, {out.get('requests_for_64_hex')} requests/64",
               {"ability": "phalanx.bloom", **out}, ok=out["ok"])


@tool("phalanx.evolve", "Mutate one rule of a grammar genome (hoist|anchor|bound|loosen).",
      tags=("phalanx", "grammar"))
def phalanx_evolve(genome_json: str = "", op: str = "bound") -> dict[str, Any]:
    import json
    try:
        out = phalanx2.evolve_step(json.loads(genome_json), op)
    except Exception as e:
        return env(f"evolve: {e}", {"ability": "phalanx.evolve"}, ok=False)
    return env(f"evolve: {out.get('op')} on {out.get('mutated_rule')}",
               {"ability": "phalanx.evolve", **out}, ok=out["ok"])


@tool("phalanx.prior", "Exponential prior field around a hot offset; seeds an oracle.",
      tags=("phalanx", "quantum"))
def phalanx_prior(bins: int = 512, peak: int = 256, decay: float = 64.0) -> dict[str, Any]:
    out = phalanx2.prior_field(int(bins), int(peak), float(decay))
    return env(f"prior: {out['hot_bins']} hot bins, {out['compression']}x compression",
               {"ability": "phalanx.prior", **out}, ok=True)


@tool("phalanx.qir", "Emit QIR-shaped text for a gate list, ready to bind to C/WASM/gRPC.",
      tags=("phalanx", "middleware"))
def phalanx_qir(gates: str = "", qubits: int = 2) -> dict[str, Any]:
    gs = [g for g in gates.replace(",", " ").split() if g]
    out = phalanx2.qir_emit(gs, int(qubits))
    return env(f"qir: {len(gs)} gate(s), {len(out.get('bindings', []))} bindings",
               {"ability": "phalanx.qir", **out}, ok=out["ok"])


@tool("phalanx.twin", "HAR json -> normalised route tree plus an OpenAPI stub for a twin.",
      tags=("phalanx", "api"))
def phalanx_twin(har_json: str = "") -> dict[str, Any]:
    import json
    try:
        out = phalanx2.route_tree(json.loads(har_json))
    except Exception as e:
        return env(f"twin: {e}", {"ability": "phalanx.twin"}, ok=False)
    return env(f"twin: {out.get('count', 0)} routes", {"ability": "phalanx.twin", **out}, ok=out["ok"])


@tool("phalanx.cluster", "Bucket transfers by value; wide large-band fan-out flags a hot wallet.",
      tags=("phalanx", "chain"))
def phalanx_cluster(transfers_json: str = "") -> dict[str, Any]:
    import json
    try:
        out = phalanx2.cluster(json.loads(transfers_json))
    except Exception as e:
        return env(f"cluster: {e}", {"ability": "phalanx.cluster"}, ok=False)
    return env(f"cluster: {out.get('distinct_targets', 0)} targets, hot={out.get('likely_hot_band')}",
               {"ability": "phalanx.cluster", **out}, ok=out["ok"])


@tool("phalanx.tide", "Campaign clock with rollback artifacts; fails if over five minutes.",
      tags=("phalanx", "campaign"))
def phalanx_tide() -> dict[str, Any]:
    out = phalanx2.tide_plan()
    return env(f"tide: {out['total_s']}s, within 5min={out['within_5min']}",
               {"ability": "phalanx.tide", **out}, ok=out["ok"])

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
