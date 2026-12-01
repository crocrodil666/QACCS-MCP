"""Run-scoped event log with typed messages, provenance and deterministic replay.

Every agent interaction, operator application and validation decision is written
here. Sequence numbers are assigned inside the database transaction, so replaying
a run reproduces the exact message order and a stable digest can be compared.
"""
from __future__ import annotations

import uuid
from typing import Any

from . import storage
from .models import stable_hash

KINDS = (
    "run.start", "run.end", "agent.state", "operator.applied", "operator.rejected",
    "model.call", "model.refusal", "validation", "fusion", "quantum.result",
    "skill.event", "discovery.event", "graph.fork", "graph.replay", "error",
)


def new_run_id(prefix: str = "run") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


class EventLog:
    """Typed, ordered, replayable log for exactly one run."""

    def __init__(self, run_id: str) -> None:
        self.run_id = run_id
        storage.connect()

    def emit(self, kind: str, source: str, payload: dict[str, Any]) -> int:
        if kind not in KINDS:
            raise ValueError(f"unknown event kind: {kind}")
        return storage.append_event(self.run_id, kind, source, payload)

    def events(self) -> list[dict[str, Any]]:
        return storage.events_for_run(self.run_id)

    def replay(self) -> list[dict[str, Any]]:
        """Replay in recorded order, asserting the sequence is dense and monotonic."""
        evs = self.events()
        for i, ev in enumerate(evs, start=1):
            if ev["seq"] != i:
                raise ValueError(f"event log for {self.run_id} is not dense at seq {i}")
        return evs

    def digest(self) -> str:
        return stable_hash([(e["seq"], e["kind"], e["source"], e["payload"])
                            for e in self.replay()])

    def count(self, kind: str = "") -> int:
        evs = self.events()
        return sum(1 for e in evs if not kind or e["kind"] == kind)

    def trace(self, limit: int = 40) -> list[dict[str, Any]]:
        out = []
        for e in self.events()[:limit]:
            out.append({"seq": e["seq"], "kind": e["kind"], "source": e["source"],
                        "at": e["created_at"]})
        return out


def compare_logs(a: str, b: str) -> dict[str, Any]:
    """Compare two runs' event streams field by field (reproduction check)."""
    ea, eb = EventLog(a).replay(), EventLog(b).replay()
    da, db = stable_hash(ea), stable_hash(eb)
    diffs = []
    for i in range(max(len(ea), len(eb))):
        ra = ea[i] if i < len(ea) else None
        rb = eb[i] if i < len(eb) else None
        if ra != rb:
            diffs.append({"seq": i + 1,
                          "run_a": None if ra is None else {"kind": ra["kind"], "source": ra["source"]},
                          "run_b": None if rb is None else {"kind": rb["kind"], "source": rb["source"]}})
    return {"run_a": a, "run_b": b, "identical": da == db, "events_a": len(ea),
            "events_b": len(eb), "digest_a": da, "digest_b": db, "differences": diffs[:20]}
