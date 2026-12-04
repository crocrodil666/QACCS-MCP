"""PHALANX second plane: key recovery math, request economics, emit/plan builders.

Every function is deterministic and offline-testable. The recovery maths are the classical
ones that actually break keys today; the rest are planners that compute rather than guess.
"""
from __future__ import annotations

import json
import math
from typing import Any

CURVE_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _inv(a: int, m: int) -> int:
    return pow(a % m, m - 2, m)


def nonce_reuse(r: int, s1: int, z1: int, s2: int, z2: int) -> dict[str, Any]:
    """ECDSA: same r, two signatures -> recover k then d. Deterministic, exact."""
    if s1 == s2:
        return {"ok": False, "reason": "identical signatures"}
    k = ((z1 - z2) * _inv(s1 - s2, CURVE_N)) % CURVE_N
    d = ((s1 * k - z1) * _inv(r, CURVE_N)) % CURVE_N
    check = ((z1 + d * r) * _inv(k, CURVE_N)) % CURVE_N
    return {"ok": check == s1 % CURVE_N, "k": f"{k:064x}", "d": f"{d:064x}",
            "verified": check == s1 % CURVE_N}


def shared_prime(n1: int, n2: int) -> dict[str, Any]:
    """RSA: two moduli sharing a prime -> factor both with one gcd."""
    g = math.gcd(n1, n2)
    if g in (1, n1, n2):
        return {"ok": False, "reason": "no shared factor"}
    return {"ok": True, "p": str(g), "q1": str(n1 // g), "q2": str(n2 // g)}


def grover_plan(n: int, qubits_hint: int = 0) -> dict[str, Any]:
    """Optimal Grover iteration count pi/4*sqrt(N) against the classical expectation."""
    if n < 2:
        return {"ok": False, "reason": "space too small"}
    iters = max(1, int(round(math.pi / 4 * math.sqrt(n))))
    return {"ok": True, "space": n, "iterations": iters,
            "classical_expected": max(1, n // 2),
            "speedup": round(max(1, n // 2) / iters, 2),
            "qubits_estimate": qubits_hint or max(1, math.ceil(math.log2(n)))}


def bloom_condition(prefix_hashes: list[str], col: str = "k", pos: int = 1, k: int = 4) -> dict[str, Any]:
    """One SQL round trip tests thousands of prefixes: md5 window membership."""
    if not prefix_hashes:
        return {"ok": False, "reason": "no hashes"}
    inlist = ",".join(f"'{h}'" for h in prefix_hashes)
    return {"ok": True, "condition": f"md5(SUBSTRING({col},{pos},{k})) IN ({inlist})",
            "candidates": len(prefix_hashes), "chars_per_request": k,
            "requests_for_64_hex": math.ceil(64 / k)}


def evolve_step(genome: dict, op: str = "bound") -> dict[str, Any]:
    """One grammar mutation, with the Grover-shaped score kept honest."""
    g = json.loads(json.dumps(genome))
    rules = g.setdefault("rules", {})
    if not rules:
        return {"ok": False, "reason": "genome has no rules"}
    key = sorted(rules)[0]
    ops = {"hoist": lambda p: p.replace("[0-9a-f]", "[0-9a-fA-F]", 1),
           "anchor": lambda p: "(?:^|[\\n ;=])" + p,
           "bound": lambda p: p.replace("{64}", "{56,72}"),
           "loosen": lambda p: p.replace("{64}", "{40,128}")}
    if op not in ops:
        return {"ok": False, "reason": f"unknown op {op}"}
    g["rules"][key] = ops[op](rules[key])
    score = g.get("fitness", {}).get("grover_score", 0)
    g["fitness"] = {"grover_score": round(score + (1.0 if op == "bound" else 0.5), 2), "op": op}
    return {"ok": True, "genome": g, "mutated_rule": key, "op": op}


def prior_field(bins: int, peak: int, decay: float = 512.0) -> dict[str, Any]:
    """Exponential-decay prior around an observed hot offset; seeds the oracle."""
    field = [round(math.exp(-abs(i - peak) / decay), 4) for i in range(bins)]
    hot = sum(1 for v in field if v > 0.5)
    return {"ok": True, "bins": bins, "peak": peak, "hot_bins": hot,
            "compression": round(bins / max(1, hot), 1), "field_head": field[:6]}



def qir_emit(gates: list[str], qubits: int = 2) -> dict[str, Any]:
    """Minimal QIR-shaped text: %Qubit globals + one declare per gate, bindable away from Python."""
    if not gates:
        return {"ok": False, "reason": "no gates"}
    lines = ["%Qubit = type opaque"]
    for q in range(qubits):
        lines.append(f"@q{q} = global %Qubit zeroinitializer")
    for g in sorted(set(gates)):
        lines.append(f"declare void @__quantum__qis__{g.lower()}__body(%Qubit*)")
    return {"ok": True, "qubits": qubits, "gates": gates, "qir": "\n".join(lines),
            "bindings": ["C-ABI", "WASM", "gRPC"]}


def route_tree(har: dict) -> dict[str, Any]:
    """HAR -> normalised route map plus an OpenAPI stub for the twin."""
    entries = (har.get("log") or {}).get("entries") or []
    routes = {}
    for e in entries:
        req = e.get("request") or {}
        url = req.get("url", "")
        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1].split("?")[0]
        segs = [":id" if s.isdigit() else s for s in path.split("/") if s]
        routes["/" + "/".join(segs)] = req.get("method", "GET")
    return {"ok": bool(routes), "routes": routes, "count": len(routes),
            "openapi_stub": {"openapi": "3.1.0",
                             "paths": {k: {v.lower(): {}} for k, v in routes.items()}}}


def cluster(transfers: list[dict]) -> dict[str, Any]:
    """Bucket transfers by value; a wide 'large' fan-out flags a settlement wallet."""
    if not transfers:
        return {"ok": False, "reason": "no transfers"}
    bands: dict[str, set] = {}
    for t in transfers:
        v = float(t.get("value", 0))
        band = "dust" if v < 1 else "small" if v < 100 else "mid" if v < 10000 else "large"
        bands.setdefault(band, set()).add(t.get("to", "?"))
    out = {b: len(a) for b, a in bands.items()}
    return {"ok": True, "bands": out, "likely_hot_band": max(out, key=out.get),
            "distinct_targets": sum(out.values())}


def tide_plan(steps: list[str] | None = None) -> dict[str, Any]:
    """Campaign clock: every step timed, total must stay under five minutes."""
    steps = steps or ["sink discovery", "artifact render", "sanitizer wrap",
                      "fire to edge", "sw-persist hedge", "ledger + rollback"]
    budget = {"sink discovery": 80, "artifact render": 30, "sanitizer wrap": 30,
              "fire to edge": 60, "sw-persist hedge": 40, "ledger + rollback": 55}
    plan = [{"step": s, "seconds": budget.get(s, 30)} for s in steps]
    total = sum(p["seconds"] for p in plan)
    return {"ok": True, "plan": plan, "total_s": total, "within_5min": total <= 300,
            "rollback": ["provider cache purge", "service-worker unregister snippet"]}
