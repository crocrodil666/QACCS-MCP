"""PHALANX third plane: triage, planners, emitters. Deterministic, offline, one job each."""
from __future__ import annotations

import math
import re
from typing import Any

MAGIC = [(b"-----BEGIN", "pem"), (b"\x1f\x8b", "gzip"), (b"PK\x03\x04", "zip"),
         (b"SQLite format 3", "sqlite"), (b"\x89PNG", "png"), (b'{"', "json")]


def entropy(blob: bytes) -> float:
    """Shannon bits/byte. Key material sits high, prose sits low."""
    if not blob:
        return 0.0
    counts: dict[int, int] = {}
    for b in blob:
        counts[b] = counts.get(b, 0) + 1
    n = len(blob)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 3)


def xray(blob: bytes, window: int = 256) -> dict[str, Any]:
    """Sliding entropy + magic triage: where the interesting material sits, no parsing."""
    zones, magic = [], []
    for i in range(0, max(1, len(blob) - window), window):
        e = entropy(blob[i:i + window])
        if e >= 5.6:
            zones.append({"offset": i, "entropy": e})
    head = blob[:4096]
    for needle, kind in MAGIC:
        j = head.find(needle)
        if j >= 0:
            magic.append({"offset": j, "kind": kind})
    return {"bytes": len(blob), "zones": zones[:20], "hot": len(zones), "magic": magic,
            "verdict": "hot" if zones else "flat"}


def sentry(blob: bytes) -> dict[str, Any]:
    """Fingerprint only: offsets and shape. Safe to send home, content-free."""
    fp = [{"off": m.start(), "kind": "hex64"} for m in re.finditer(rb"[0-9a-fA-F]{64}", blob)]
    fp += [{"off": m.start(), "kind": "b58"} for m in re.finditer(rb"[1-9A-HJ-NP-Za-km-z]{64,88}", blob)]
    fp.sort(key=lambda x: x["off"])
    return {"fingerprints": fp[:40], "count": len(fp),
            "entropy": entropy(blob[:2048]), "content_free": True}


def portrider(fingerprint: str) -> dict[str, Any]:
    """Service fingerprint -> technique primitive. Unknown degrades to a generic probe."""
    table = {
        "jenkins": ["/script", "/api/json", "crumb bypass"],
        "swagger": ["/v2/api-docs", "try-it-out", "spec diff by version"],
        "graphql": ["introspection", "mutation authz diff", "aliasing"],
        "redis": ["INFO", "KEYS *", "session blob forge"],
        "docker": ["/containers/json", "/containers/<id>/json", "env grep"],
        "k8s": ["/api/v1/secrets", "/pods", "serviceaccount token"],
        "elastic": ["_cat/indices", "log bearer harvest"],
        "nginx": ["path normalisation", "X-Forwarded-Host", "alias traversal"],
    }
    key = next((k for k in table if k in fingerprint.lower()), None)
    return {"service": key or "unknown",
            "primitives": table.get(key, ["root banner", "header map", "path brute"]),
            "confidence": 0.9 if key else 0.3}


def fuse(genome_a: dict, genome_b: dict) -> dict[str, Any]:
    """Single-point crossover of two grammar genomes plus an Elo-style score blend."""
    ra, rb = genome_a.get("rules", {}), genome_b.get("rules", {})
    if not ra or not rb:
        return {"ok": False, "reason": "both genomes need rules"}
    keys = sorted(set(ra) & set(rb))
    if not keys:
        return {"ok": False, "reason": "no shared rule names to cross"}
    k = keys[0]
    child = {"rules": dict(ra)}
    child["rules"][k] = rb[k]
    ea = genome_a.get("fitness", {}).get("grover_score", 0)
    eb = genome_b.get("fitness", {}).get("grover_score", 0)
    child["fitness"] = {"grover_score": round((ea + eb) / 2 + 0.25, 2), "parent_cross": k}
    return {"ok": True, "child": child, "crossed_rule": k}


def apiminer(text: str) -> dict[str, Any]:
    """Mine a bundle for route-shaped strings, JWTs and debug residue."""
    paths = sorted(set(re.findall(
        r'["\'`/]((?:api|v\d|internal|admin|debug|graphql|rpc)(?:/[\w\-{}$.:]{1,40}){1,5})', text)))
    paths = ["/" + p.lstrip("/") for p in paths]
    jwts = re.findall(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}", text)
    debug = sorted({d for d in ("/actuator", "/.git/config", "/debug", "/_debug")
                    if d in text or d.lstrip("/") in text})
    return {"paths": paths[:30], "jwt_count": len(jwts), "jwts": jwts[:3], "debug_hits": debug,
            "score": len(paths) + 2 * len(debug) + 3 * len(jwts)}



def custody(txs: list[dict]) -> dict[str, Any]:
    """Custody guess from payout shape: equal-value fan-out reads as batch payout."""
    if not txs:
        return {"ok": False, "reason": "no txs"}
    vals = [float(t.get("value", 0)) for t in txs]
    equal_ratio = round(1 - len(set(vals)) / len(vals), 3)
    vendors = ["gnosis-safe"] if any("safe" in str(t.get("kind", "")).lower() for t in txs) else []
    if equal_ratio >= 0.6:
        vendors.append("batch-payout")
    if len(vals) >= 40:
        vendors.append("exchange-scale")
    return {"ok": True, "n": len(vals), "equal_value_ratio": equal_ratio,
            "vendor_guess": vendors or ["retail"],
            "custody_hint": "hot" if equal_ratio >= 0.6 else "mixed"}


def weave(rule: dict, target: str) -> dict[str, Any]:
    """One rule emitted as Rust / SQL / JS / Python. Same intent, four grammars."""
    pat = rule.get("expr", "")
    col = rule.get("col", "value")
    rid = rule.get("id", "rule")
    if target == "rust":
        code = f'// {rid}\nlet re = Regex::new(r#"{pat}"#).unwrap();'
    elif target == "sql":
        code = f"-- {rid}\nSELECT id FROM t WHERE {col} REGEXP '{pat}';"
    elif target == "js":
        code = f"// {rid}\nconst re=new RegExp({pat!r});"
    elif target == "python":
        code = f"# {rid}\nre.compile(r'{pat}')"
    else:
        return {"ok": False, "reason": f"unknown target {target}"}
    return {"ok": True, "rule_id": rid, "target": target, "code": code}


def polyglot(sql: str, yaml: str, json_: str, tmpl: str) -> dict[str, Any]:
    """Forge one artifact that four different parsers each accept as their own."""
    def esc(s: str) -> str:
        return s.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c")
    artifact = ('{"__proto__":{"polluted":true},"sql":"' + esc(sql)
                + '","yaml":"' + esc(yaml) + '","json":"' + esc(json_) + '"}')
    return {"ok": bool(sql and yaml and json_ and tmpl), "artifact": artifact,
            "parsers": ["sql", "yaml", "json", "template"], "tmpl_variant": esc(tmpl)}


def idor_matrix(roles: list[str], objects: list[str]) -> dict[str, Any]:
    """Plan a role x object walk; foreign 2xx is the signal."""
    cells = [{"role": r, "object": o, "expected": "own" if r == o else "foreign"}
             for r in roles for o in objects]
    return {"ok": bool(cells), "cells": cells[:40], "requests": len(cells),
            "signal": "foreign 2xx = IDOR"}


def seal(chunks: list[str]) -> dict[str, Any]:
    """Attested digest chain for transport: each link binds the previous one."""
    import hashlib
    prev = "0" * 64
    chain = []
    for c in chunks:
        prev = hashlib.sha256(bytes.fromhex(prev) + c.encode()).hexdigest()
        chain.append(prev)
    return {"ok": bool(chain), "links": len(chain), "root": prev}


def budget(space: int, per_try_ms: float = 1.0) -> dict[str, Any]:
    """Honest time estimate before committing to a brute force."""
    tries = max(1, space // 2)
    secs = tries * per_try_ms / 1000
    return {"ok": True, "expected_tries": tries, "seconds": round(secs, 2),
            "feasible_now": secs < 3600,
            "verdict": "run" if secs < 60 else "queue" if secs < 3600 else "shelve"}


def tripwire(headers: dict, body: str) -> dict[str, Any]:
    """Reflection proximity scoring: is our marker near an executable context?"""
    marks = [k for k in ("evil.test", "PW_MARK", "__pw__") if k in body]
    exec_ctx = bool(re.search(r"(<script[^>]*>|on[a-zA-Z]+=|src=|href=)[^>]*(evil\.test|PW_MARK|__pw__)", body))
    csp = str(headers.get("content-security-policy", ""))
    return {"reflected": bool(marks), "exec_context": exec_ctx,
            "cache_status": headers.get("cf-cache-status") or headers.get("x-cache"),
            "csp_present": bool(csp), "uploadable": bool(marks) and exec_ctx}
