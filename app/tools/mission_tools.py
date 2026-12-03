"""MCP surface for the mission engine: enforced fast-cycle workflows."""
from __future__ import annotations

from typing import Any

from .. import missions
from ..registry import tool
from . import env


def _call(fn, **kwargs: Any) -> dict[str, Any]:
    try:
        return env(fn(**kwargs), {"ran": True}, ok=bool(kwargs.get("ok", True)))
    except Exception as exc:  # noqa: BLE001
        reason = f"{type(exc).__name__}: {exc}"[:240]
        return env(f"mission failed: {reason}",
                   {"ran": False}, ok=False, warnings=[reason])


@tool("mission_run", "Run one enforced mission: N strict-result cycles, "
      "wave-parallel, wall-bounded. Always returns a complete dossier.",
      tags=("mission", "workflow", "enforcement"))
def mission_run(target: str = "", pack: str = "poolstat", chain: str = "solana",
                rpc_url: str = "", max_wall_s: float = missions.DEFAULT_WALL,
                workers: int = missions.DEFAULT_WORKERS, filter: str = "") -> dict[str, Any]:
    if not target:
        return env("mission_run needs target=<program or contract address>",
                   {"ran": False}, ok=False,
                   warnings=["no target supplied"])
    dossier = missions.mission_run(target=target, pack=pack, chain=chain,
                                   rpc_url=rpc_url, max_wall=max_wall_s,
                                   workers=workers, filter=filter)
    return env(_summarise(dossier), dossier, ok=bool(dossier["passed"]))


@tool("mission_quick", "Ten-cycle speed proof: same contract, timing breakdown.",
      tags=("mission", "workflow", "speed"))
def mission_quick(target: str = "") -> dict[str, Any]:
    return mission_run(target=target, pack="poolstat", max_wall_s=missions.DEFAULT_WALL)


@tool("mission_get", "Replay one stored mission dossier by id.",
      tags=("mission", "workflow", "report"))
def mission_get(mission_id: str) -> dict[str, Any]:
    row = missions.mission_get(mission_id)
    if row is None:
        return env(f"no mission '{mission_id}'", {"ran": False}, ok=False,
                   warnings=["unknown id"])
    return env(f"mission {mission_id}: {row['cycles_returned']} cycles, "
               f"wall {row['wall_ms']}ms", row, ok=bool(row["passed"]))


@tool("mission_list", "List recent mission dossiers.",
      tags=("mission", "workflow", "report"))
def mission_list(limit: int = 10) -> dict[str, Any]:
    rows = missions.mission_list(limit=max(1, min(int(limit), 50)))
    slim = [{"mission_id": r["mission_id"], "pack": r["pack"], "target": r["target"],
             "wall_ms": r["wall_ms"], "verdict_counts": r["verdict_counts"]}
            for r in rows]
    return env(f"{len(slim)} mission(s) on record", {"missions": slim, "ran": True})


def _summarise(d: dict) -> str:
    c = d["verdict_counts"]
    hot = ", ".join(f"{k}:{v}" for k, v in sorted(c.items()))
    flag = "SPEED OK" if d["speed_contract"]["met"] else "SPEED MISS"
    return (f"mission {d['mission_id']} [{d['pack']}] target {d['target'][:10]}... "
            f"- {d['cycles_returned']}/{d['cycles_requested']} cycles, "
            f"wall {d['wall_ms']}ms ({flag}), verdicts {{{hot}}}, "
            f"always_complete={d['enforcement']['always_complete']}")
