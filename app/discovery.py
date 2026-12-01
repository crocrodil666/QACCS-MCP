"""Discovery Board: the durable record of every hypothesis, run and its outcome.

Each record carries the hypothesis, category, graph version, operator versions, the
exact model IDs used, seeds, raw measurements, failed runs, reproduction steps and
the skill that was generated from it.
"""
from __future__ import annotations

from typing import Any

from . import storage
from .models import stable_hash


def _id(title: str, category: str) -> str:
    return "disc-" + stable_hash({"title": title, "category": category})[:10]


def record(title: str, hypothesis: str = "", category: str = "general",
           status: str = "proposed", measurements: dict[str, Any] | None = None,
           seeds: list[int] | None = None, run_ids: list[str] | None = None,
           graph_version: str = "", operator_versions: dict[str, str] | None = None,
           model_ids: dict[str, str] | None = None, failed_runs: list[str] | None = None,
           reproduction: list[str] | None = None, tags: list[str] | None = None,
           discovery_id: str = "") -> dict[str, Any]:
    """Create or update a board record. Reproducible, idempotent by title+category."""
    did = discovery_id or _id(title, category)
    existing = storage.get_discovery(did) or {}
    rec = {
        "id": did, "title": title,
        "hypothesis": hypothesis or existing.get("hypothesis", ""),
        "category": category, "status": status or existing.get("status", "proposed"),
        "graph_version": graph_version or existing.get("graph_version", ""),
        "operator_versions": operator_versions or existing.get("operator_versions", {}),
        "model_ids": model_ids or existing.get("model_ids", {}),
        "seeds": seeds if seeds is not None else existing.get("seeds", []),
        "measurements": measurements if measurements is not None else existing.get("measurements", {}),
        "failed_runs": failed_runs if failed_runs is not None else existing.get("failed_runs", []),
        "reproduction": reproduction if reproduction is not None else existing.get("reproduction", []),
        "run_ids": run_ids if run_ids is not None else existing.get("run_ids", []),
        "skill": existing.get("skill", ""),
        "tags": tags if tags is not None else existing.get("tags", []),
        "created_at": existing.get("created_at", ""),
    }
    storage.upsert_discovery(rec)
    return storage.get_discovery(did) or rec


def get(discovery_id: str) -> dict[str, Any]:
    rec = storage.get_discovery(discovery_id)
    if rec is None:
        raise ValueError(f"discovery '{discovery_id}' not found")
    return rec


def search(query: str = "", category: str = "", status: str = "",
           limit: int = 25) -> list[dict[str, Any]]:
    return storage.search_discoveries(query=query, category=category, status=status, limit=limit)


def link_skill(discovery_id: str, skill_name: str, skill_version: str = "") -> dict[str, Any]:
    rec = get(discovery_id)
    skill_ref = f"{skill_name}@{skill_version}" if skill_version else skill_name
    storage.upsert_discovery({**rec, "skill": skill_ref})
    return {"discovery_id": discovery_id, "skill": skill_ref}


def mark_reproduced(discovery_id: str, run_id: str, steps: list[str],
                    status: str = "reproduced") -> dict[str, Any]:
    rec = get(discovery_id)
    reproduction = list(dict.fromkeys([*(rec.get("reproduction") or []), *steps]))
    run_ids = list(dict.fromkeys([*(rec.get("run_ids") or []), run_id]))
    storage.upsert_discovery({**rec, "status": status, "reproduction": reproduction,
                              "run_ids": run_ids})
    return get(discovery_id)


def summary() -> dict[str, Any]:
    all_records = storage.search_discoveries(limit=500)
    by_status: dict[str, int] = {}
    by_category: dict[str, int] = {}
    for rec in all_records:
        by_status[rec["status"]] = by_status.get(rec["status"], 0) + 1
        by_category[rec["category"]] = by_category.get(rec["category"], 0) + 1
    return {"total": len(all_records), "by_status": by_status, "by_category": by_category,
            "with_skills": sum(1 for r in all_records if r["skill"]),
            "failed_runs_recorded": sum(len(r["failed_runs"]) for r in all_records),
            "storage": storage.storage_stats()}
