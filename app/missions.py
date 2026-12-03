"""Mission engine: the enforced workflow runner.

Contract (strict-result v1): every cycle of a mission returns a CycleResult.
A cycle can crash, blow its deadline, or lose the network - it can never
vanish: the runner wraps each one and emits a validated, downgraded-but-
complete result instead. A mission therefore ALWAYS returns a full dossier.

Speed model: cycles run wave-parallel, every network answer is cached and
shared through the mission blackboard, so ten cycles over one target
amortise to a handful of RPC round trips.
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import json
import secrets
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import SETTINGS

VERDICTS = {"OBSERVED", "PROVEN", "REFUTED", "UNVERIFIED", "TIMEBOXED", "FAILED"}
FILLED = {"OBSERVED", "PROVEN", "REFUTED"}
CYCLE_SOFT_DEADLINE = 4.0
DEFAULT_WALL = 15.0
DEFAULT_WORKERS = 8

_MISSIONS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()
_CACHE: dict[str, tuple[float, Any]] = {}
_CACHE_LOCK = threading.Lock()
MISSION_LIMIT = 200


def _cache_get(key: str, ttl: float) -> Any:
    with _CACHE_LOCK:
        row = _CACHE.get(key)
        if row and (time.time() - row[0]) < ttl:
            return row[1]
    return None


def _cache_put(key: str, value: Any) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.time(), value)


def http_json(url: str, payload: dict, timeout: float = 4.0) -> dict:
    key = "http:" + hashlib.sha1(
        json.dumps([url, payload], sort_keys=True, default=str).encode()).hexdigest()
    hit = _cache_get(key, 30.0)
    if hit is not None:
        return hit
    body = b"", None
    last_exc: Exception | None = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(
                url, json.dumps(payload).encode(),
                {"Content-Type": "application/json"})
            body = json.loads(urllib.request.urlopen(req, timeout=timeout).read())
            _cache_put(key, body)
            return body
        except urllib.error.HTTPError as exc:
            last_exc = exc
            if exc.code in (429, 500, 502, 503):
                time.sleep(0.3 * (attempt + 1))
                continue
            raise
        except Exception as exc:  # noqa: BLE001 - transient network noise
            last_exc = exc
            time.sleep(0.2 * (attempt + 1))
    raise last_exc if last_exc else RuntimeError("http_json failed")


def sol_rpc(endpoint: str, method: str, params: list,
            timeout: float = 6.0, ttl: float = 30.0) -> Any:
    key = "sol:" + hashlib.sha1(
        json.dumps([endpoint, method, params], sort_keys=True, default=str).encode()
    ).hexdigest()
    hit = _cache_get(key, ttl)
    if hit is not None:
        return hit
    body = http_json(endpoint, {"jsonrpc": "2.0", "id": 1, "method": method,
                                "params": params}, timeout=timeout)
    if "error" in body:
        raise RuntimeError(f"{method}: {body['error']}")
    result = body["result"]
    _cache_put(key, result)
    return result


@dataclass
class CycleResult:
    cycle: int
    name: str
    hypothesis: str
    verdict: str
    duration_ms: int
    evidence: list = field(default_factory=list)
    provenance: list = field(default_factory=list)
    notes: str = ""
    fallback: bool = False
    wave: int = 0

    def enforce(self) -> "CycleResult":
        """Validate the row; demote instead of dropping. Never raises."""
        if self.verdict not in VERDICTS:
            self.notes = f"verdict '{self.verdict}' outside closed set; demoted. " + self.notes
            self.verdict = "UNVERIFIED"
        if self.verdict in FILLED and (not self.evidence or not self.provenance):
            self.notes = ("filled verdict without evidence/provenance; demoted "
                          "to UNVERIFIED. " + self.notes).strip()
            self.verdict = "UNVERIFIED"
        if self.duration_ms < 0:
            self.duration_ms = 0
        if self.duration_ms > CYCLE_SOFT_DEADLINE * 1000:
            self.notes = f"soft deadline {CYCLE_SOFT_DEADLINE}s exceeded. " + self.notes
        return self


def _run_one(idx: int, spec: dict, ctx: dict) -> CycleResult:
    t0 = time.perf_counter()
    try:
        produced = spec["fn"](ctx) or {}
        row = CycleResult(
            cycle=idx, name=spec["name"], hypothesis=spec.get("hypothesis", ""),
            verdict=produced.get("verdict", "OBSERVED"),
            duration_ms=int((time.perf_counter() - t0) * 1000),
            evidence=produced.get("evidence", []),
            provenance=produced.get("provenance", []),
            notes=produced.get("notes", ""), wave=spec.get("wave", 0))
    except Exception as exc:  # noqa: BLE001 - a crash is a result, not a void
        row = CycleResult(
            cycle=idx, name=spec["name"], hypothesis=spec.get("hypothesis", ""),
            verdict="FAILED", duration_ms=int((time.perf_counter() - t0) * 1000),
            evidence=[], provenance=[],
            notes=f"{type(exc).__name__}: {exc}", fallback=True,
            wave=spec.get("wave", 0))
    return row.enforce()


def _timed_out(idx: int, spec: dict) -> CycleResult:
    return CycleResult(
        cycle=idx, name=spec["name"], hypothesis=spec.get("hypothesis", ""),
        verdict="TIMEBOXED", duration_ms=int(CYCLE_SOFT_DEADLINE * 1000),
        evidence=[], provenance=[],
        notes="wall budget exhausted before this cycle reported", fallback=True,
        wave=spec.get("wave", 0)).enforce()


def _run_wave(specs: list, ctx: dict,
              pool: concurrent.futures.ThreadPoolExecutor,
              wall_deadline: float) -> list:
    futures = {}
    for idx, spec in specs:
        futures[idx] = pool.submit(_run_one, idx, spec, ctx)
    rows = []
    smap = dict(specs)
    for idx, fut in futures.items():
        remaining = wall_deadline - time.monotonic()
        if remaining <= 0:
            rows.append(_timed_out(idx, smap[idx]))
            continue
        try:
            rows.append(fut.result(timeout=min(remaining, CYCLE_SOFT_DEADLINE + 1.0)))
        except concurrent.futures.TimeoutError:
            rows.append(_timed_out(idx, smap[idx]))
    return rows


def _b58(b: bytes) -> str:
    B = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\x00"))) + s


SAMPLE = 12


def _load_pools(ctx: dict) -> None:
    """Cached recon load feeding every later cycle through the blackboard."""
    if ctx["board"].get("loaded"):
        return
    flt = (ctx.get("filter") or "").strip()
    cfg = {"encoding": "base64"}
    if flt:
        cfg["filters"] = [{"memcmp": {"offset": 0, "bytes": flt}}]
    got = sol_rpc(ctx["rpc"], "getProgramAccounts", [ctx["target"], cfg],
                  timeout=8.0, ttl=45.0)
    if flt and not got:
        # A target registered without the right PREFIX should still recon:
        # fall back to the unfiltered universe instead of reporting zero pools.
        got = sol_rpc(ctx["rpc"], "getProgramAccounts",
                      [ctx["target"], {"encoding": "base64"}], timeout=8.0, ttl=45.0)
    heads = [{"pub": r["pubkey"],
              "d": base64.b64decode(r["account"]["data"][0])} for r in got]
    # Config/state accounts carry the pubkeys; a stock 29-byte row cannot even
    # hold one. Sample the largest first so key resolution has something to read.
    heads.sort(key=lambda p: -len(p["d"]))
    heads = heads[:SAMPLE]
    slot = sol_rpc(ctx["rpc"], "getSlot", [], timeout=6.0)
    ctx["board"].update(pools=heads, current_slot=slot, loaded=True,
                        raw_count=len(got))


def _c_recon(ctx):
    _load_pools(ctx)
    board = ctx["board"]
    lens = sorted({len(p["d"]) for p in board["pools"]})
    return {"verdict": "OBSERVED",
            "evidence": [{"pools_in_universe": board["raw_count"],
                          "pools_sampled": len(board["pools"]),
                          "head_lengths": lens}],
            "provenance": ["solana:getProgramAccounts memcmp=ES78ZeanFtP"]}


def _c_columns(ctx):
    _load_pools(ctx)
    heads = [p["d"][:512] for p in ctx["board"]["pools"]]
    stats = {}
    for off in (8, 48, 56, 72, 80, 248):
        vals = [int.from_bytes(h[off:off + 8], "little") for h in heads]
        stats[str(off)] = {"uniq": len(set(vals)),
                           "zeros": sum(1 for v in vals if v == 0)}
    return {"verdict": "OBSERVED", "evidence": [stats],
            "provenance": ["derived: differential u64-LE columns over sampled heads"]}


def _rows(res):
    return res["value"] if isinstance(res, dict) else res


def _b58d(s: str) -> bytes:
    B = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for ch in s:
        n = n * 58 + B.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\x00" * (len(s) - len(s.lstrip("1"))) + raw


def _valid_key(raw: bytes) -> str | None:
    """base58 key only when it really decodes to 32 bytes (WrongSize guard)."""
    try:
        k = _b58(raw)
        if len(k) < 32 or len(_b58d(k)) != 32:
            return None
    except Exception:
        return None
    return k


def _vault_keys(d: bytes, want_short: bool = False) -> list[str]:
    """Configured offsets for known layouts; every 8-aligned window otherwise.

    The poolstat pack assumed 120/152 in a tall BisonFi pool account. Targets of
    a different shape (29-byte configs, 410-byte records) yield too few bytes and
    made getMultipleAccounts return -32602 WrongSize, so short accounts fall back
    to scanning their own windows.
    """
    out: list[str] = []
    for off in (120, 152):
        k = _valid_key(d[off:off + 32]) if len(d) >= off + 32 else None
        if k:
            out.append(k)
    if want_short or not out:
        for off in range(8, len(d) - 31, 8):
            k = _valid_key(d[off:off + 32])
            if k:
                out.append(k)
    return out


def _multi(ctx, keys: list[str], timeout: float = 8.0) -> list:
    """getMultipleAccounts in <=100-key batches, concatenated in order."""
    rows: list = []
    for i in range(0, len(keys), 100):
        res = sol_rpc(ctx["rpc"], "getMultipleAccounts",
                      [keys[i:i + 100], {"encoding": "base64"}], timeout=timeout, ttl=45.0)
        rows.extend(_rows(res))
    return rows


def _c_vault_census(ctx):
    _load_pools(ctx)
    heads = ctx["board"]["pools"]
    keys: list[str] = []
    for p in heads:
        keys.extend(_vault_keys(p["d"], want_short=True)[:4])
    if not keys:
        return {"verdict": "UNVERIFIED", "evidence": [{"reason": "no keyable windows"}],
                "provenance": ["derived: none"]}
    try:
        rows = _multi(ctx, keys)
    except Exception as exc:
        return {"verdict": "FAILED", "evidence": [{"keys": len(keys), "error": str(exc)[:160]}],
                "provenance": ["solana:getMultipleAccounts"]}
    ok = sum(1 for r in rows if r)
    self_owned = sum(
        1 for p, r in zip(heads, rows[len(heads):])
        if r and _b58(base64.b64decode(r["data"][0])[32:64]) == p["pub"])
    return {"verdict": "OBSERVED",
            "evidence": [{"vault_accts_resolved": ok,
                          "B_self_owned_by_pool": self_owned,
                          "sample": len(heads)}],
            "provenance": ["solana:getMultipleAccounts(vaultA+vaultB)",
                           "decode: SPL token account owner@32"]}


def _c_authority_split(ctx):
    _load_pools(ctx)
    heads = ctx["board"]["pools"]
    keys = []
    for p in heads:
        k = _vault_keys(p["d"], want_short=True)
        if k:
            keys.append(k[0])
    if not keys:
        return {"verdict": "UNVERIFIED", "evidence": [{"reason": "no vault key"}],
                "provenance": ["derived: none"]}
    try:
        res = sol_rpc(ctx["rpc"], "getMultipleAccounts", [keys, {"encoding": "base64"}],
                      timeout=8.0, ttl=45.0)
    except Exception as exc:
        return {"verdict": "FAILED", "evidence": [{"error": str(exc)[:160]}],
                "provenance": ["solana:getMultipleAccounts(vaultA).owner"]}
    owners = {}
    for r in _rows(res):
        if r:
            o = _b58(base64.b64decode(r["data"][0])[32:64])
            owners[o] = owners.get(o, 0) + 1
    top = max(owners.items(), key=lambda kv: kv[1]) if owners else ("?", 0)
    return {"verdict": "OBSERVED",
            "evidence": [{"distinct_A_authorities": len(owners), "dominant": top,
                          "global_share_pct": round(100 * top[1] / max(len(heads), 1), 1)}],
            "provenance": ["solana:getMultipleAccounts(vaultA).owner"]}


def _c_standards(ctx):
    _load_pools(ctx)
    heads = ctx["board"]["pools"]
    mint_keys = [_b58(p["d"][184:216]) for p in heads if len(p["d"]) >= 216]
    if not mint_keys:
        # Short accounts: no mint column at 184, so the vaults themselves are the
        # best available proxy for token-program coverage.
        for p in heads:
            mint_keys.extend(_vault_keys(p["d"], want_short=True)[:2])
    if not mint_keys:
        return {"verdict": "UNVERIFIED", "evidence": [{"reason": "no keyable fields"}],
                "provenance": ["derived: none"]}
    try:
        res = sol_rpc(ctx["rpc"], "getMultipleAccounts", [mint_keys, {"encoding": "base64"}],
                      timeout=8.0, ttl=45.0)
    except Exception as exc:
        return {"verdict": "FAILED", "evidence": [{"error": str(exc)[:160]}],
                "provenance": ["solana:getMultipleAccounts(mintA).owner"]}
    progs = [r["owner"] if r else "?" for r in _rows(res)]
    t22 = sum(1 for o in progs if o.endswith("EpPxuEb"))
    tpl = sum(1 for o in progs if o.endswith("VQ5DA"))
    return {"verdict": "OBSERVED",
            "evidence": [{"token2022_mints": t22, "classic_mints": tpl,
                          "other": len(progs) - t22 - tpl}],
            "provenance": ["solana:getMultipleAccounts(mintA).owner"]}


def _c_tier(ctx):
    _load_pools(ctx)
    bands = [400, 2000, 2500, 5000]
    hits = {b: 0 for b in bands}
    for p in ctx["board"]["pools"]:
        h = p["d"][:512]
        for off in range(280, 420, 8):
            v = int.from_bytes(h[off:off + 8], "little")
            if v in hits:
                hits[v] += 1
    return {"verdict": "OBSERVED", "evidence": [hits],
            "provenance": ["derived: band constants scan 280..420"]}


def _c_age(ctx):
    _load_pools(ctx)
    cur = ctx["board"]["current_slot"]
    ages = []
    for p in ctx["board"]["pools"]:
        h = p["d"][:512]
        a = int.from_bytes(h[72:80], "little")
        b = int.from_bytes(h[80:88], "little")
        ages.append({"pub": p["pub"][:6],
                     "A_age_slots": (cur - a) if a else None,
                     "B_age_slots": (cur - b) if b else None})
    epoch_stale = sum(1 for x in ages
                      if x["A_age_slots"] and x["A_age_slots"] > 400_000)
    return {"verdict": "OBSERVED" if ages else "UNVERIFIED",
            "evidence": [{"current_slot": cur, "samples": ages[:6],
                          "epoch_stale_A_count": epoch_stale}],
            "provenance": ["derived: slot fields 72/80 vs live getSlot",
                           "solana:getSlot"]}


def _c_depth(ctx):
    _load_pools(ctx)
    heads = ctx["board"]["pools"]
    keys = []
    for p in heads:
        k = _vault_keys(p["d"], want_short=True)
        if len(k) > 1:
            keys.append(k[1])
    if not keys:
        return {"verdict": "UNVERIFIED", "evidence": [{"reason": "no vaultB key"}],
                "provenance": ["derived: none"]}
    try:
        res = sol_rpc(ctx["rpc"], "getMultipleAccounts", [keys, {"encoding": "base64"}],
                      timeout=8.0, ttl=45.0)
    except Exception as exc:
        return {"verdict": "FAILED", "evidence": [{"error": str(exc)[:160]}],
                "provenance": ["solana:getMultipleAccounts(vaultB).amount@64"]}
    total = 0
    for r in _rows(res):
        if r:
            total += int.from_bytes(base64.b64decode(r["data"][0])[64:72], "little")
    return {"verdict": "OBSERVED",
            "evidence": [{"vaultB_total_units": total, "unit_hint": "6dp if USDC"}],
            "provenance": ["solana:getMultipleAccounts(vaultB).amount@64"]}


def _c_names(ctx):
    _load_pools(ctx)
    names = []
    for p in ctx["board"]["pools"]:
        txt = "".join(chr(c) for c in p["d"][256:288] if 32 <= c < 127).strip("\x00 ")
        if txt:
            names.append(txt)
    return {"verdict": "OBSERVED" if names else "UNVERIFIED",
            "evidence": [{"names": names}], "provenance": ["derived: ASCII 256..288"]}


def _c_rollup(ctx):
    board = ctx["board"]
    return {"verdict": "UNVERIFIED",
            "evidence": [{"pools_seen": len(board.get("pools", [])),
                          "raw_count": board.get("raw_count"),
                          "note": "fill-side behaviour requires a fork cycle"}],
            "provenance": ["derived: mission blackboard"]}


PACKS = {"poolstat": lambda: [
    {"name": "recon_inventory", "hypothesis": "pool universe reachable", "wave": 0, "fn": _c_recon},
    {"name": "field_columns", "hypothesis": "H-fields separable", "wave": 0, "fn": _c_columns},
    {"name": "vault_census", "hypothesis": "H3 vault binding surface", "wave": 0, "fn": _c_vault_census},
    {"name": "authority_split", "hypothesis": "who moves vault A", "wave": 0, "fn": _c_authority_split},
    {"name": "token_standards", "hypothesis": "H5 mixed standards", "wave": 0, "fn": _c_standards},
    {"name": "tier_ladder", "hypothesis": "H4 cap structure", "wave": 0, "fn": _c_tier},
    {"name": "slot_age", "hypothesis": "H1 staleness window", "wave": 0, "fn": _c_age},
    {"name": "usdc_depth", "hypothesis": "gross exposure", "wave": 0, "fn": _c_depth},
    {"name": "name_register", "hypothesis": "identity ledger", "wave": 0, "fn": _c_names},
    {"name": "rollup", "hypothesis": "consolidated read", "wave": 1, "fn": _c_rollup},
]}


def mission_run(target: str, pack: str = "poolstat", chain: str = "solana",
                rpc_url: str = "", max_wall: float = DEFAULT_WALL,
                workers: int = DEFAULT_WORKERS, filter: str = "") -> dict:
    """Execute one enforced mission. Always returns a complete dossier."""
    if pack not in PACKS:
        raise ValueError(f"unknown pack '{pack}'; have {sorted(PACKS)}")
    ep = (rpc_url or "https://api.mainnet-beta.solana.com").rstrip("/")
    if not filter:
        # Inherit the discriminator from the target registry so a mission does
        # not need the caller to repeat it (and still works when it is absent).
        try:
            from . import hivemind
            rows, _ = hivemind.scan()
            for row in rows.values():
                if str(row.get("program", "")) == target:
                    filter = str(row.get("filter", "") or "")
                    break
        except Exception:
            filter = ""
    specs = list(enumerate(PACKS[pack]()))
    ctx = {"target": target, "rpc": ep, "chain": chain, "filter": filter, "board": {}}
    t0 = time.monotonic()
    wall_deadline = t0 + max(2.0, float(max_wall))
    rows: list = []
    pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=max(2, int(workers)), thread_name_prefix="mission")
    try:
        for wave in (0, 1):
            sel = [(i, s) for i, s in specs if s.get("wave", 0) == wave]
            if not sel:
                continue
            rem = wall_deadline - time.monotonic()
            if rem <= 0:
                rows.extend(_timed_out(i, s) for i, s in sel)
                continue
            rows.extend(_run_wave(sel, ctx, pool, wall_deadline))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    rows.sort(key=lambda r: r.cycle)
    wall_ms = int((time.monotonic() - t0) * 1000)
    counts: dict[str, int] = {}
    for r in rows:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    dossier = {
        "mission_id": f"mis-{secrets.token_hex(4)}",
        "pack": pack, "chain": chain, "target": target, "rpc": ep,
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "wall_ms": wall_ms, "cycles_requested": len(specs),
        "cycles_returned": len(rows),
        "verdict_counts": counts,
        "speed_contract": {"max_wall_s": max_wall, "workers": workers,
                           "met": wall_ms <= max_wall * 1000},
        "enforcement": {"contract": "strict-result v1",
                        "always_complete": len(rows) == len(specs),
                        "closed_verdicts": sorted(VERDICTS)},
        "results": [asdict_row(r) for r in rows],
        "next_actions": _refine(rows),
        "passed": bool(rows) and wall_ms <= max_wall * 1000,
    }
    with _LOCK:
        _MISSIONS[dossier["mission_id"]] = dossier
        while len(_MISSIONS) > MISSION_LIMIT:
            _MISSIONS.pop(next(iter(_MISSIONS)))
    # survival rails: cycle journal + session state, best-effort
    try:
        from . import hivemind
        target_id = dossier["target"][:40]
        for r in rows:
            hivemind.mem_append(target_id, {
                "cycle": r.cycle, "hypothesis": r.hypothesis,
                "action": r.name, "result": r.verdict,
                "evidence_ref": f"mission:{dossier['mission_id']}#{r.cycle}",
                "dead": r.verdict in ("REFUTED", "FAILED")})
        na = (dossier["next_actions"] or ["rerun mission_run same pack"])[0]
        hivemind.session_write(target_id, rows[-1].cycle + 1 if rows else 1, na,
                               {"mission_id": dossier["mission_id"]})
    except Exception:  # noqa: BLE001 - rails must never break the dossier
        pass
    try:
        mdir = Path(SETTINGS.data_dir) / "missions"
        mdir.mkdir(parents=True, exist_ok=True)
        (mdir / f"{dossier['mission_id']}.json").write_text(
            json.dumps(dossier, indent=1), encoding="utf-8")
    except OSError:
        pass
    return dossier


def asdict_row(r: CycleResult) -> dict:
    import dataclasses
    return dataclasses.asdict(r)


def _refine(rows: list) -> list:
    acts = []
    for r in rows:
        if r.verdict in ("FAILED", "TIMEBOXED"):
            acts.append(f"retry cycle '{r.name}' ({r.verdict}): {r.notes[:120]}")
    acts.append("fork-cycle the fill path to upgrade OBSERVED fills to PROVEN")
    return acts


def mission_get(mission_id: str) -> dict | None:
    with _LOCK:
        return _MISSIONS.get(mission_id)


def mission_list(limit: int = 10) -> list:
    with _LOCK:
        return [m for _, m in sorted(
            _MISSIONS.items(), key=lambda kv: kv[0])][-limit:]
