"""Typed response and state models shared by every tool.

`ToolEnvelope` is the wire contract with the QAC Lab chatbox: a plain-text
summary plus structured chart data, provenance, warnings and metrics.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, Field


class Series(BaseModel):
    name: str
    unit: str
    values: list[float]
    uncertainty: list[float] | None = None
    kind: Literal["line", "bar", "scatter", "area"] = "line"


class Chart(BaseModel):
    type: Literal["line", "bar", "scatter", "area", "table"] = "line"
    title: str
    labels: list[str] = Field(default_factory=list)
    x_label: str = ""
    x_unit: str = ""
    series: list[Series] = Field(default_factory=list)
    notes: str = ""


class Provenance(BaseModel):
    source_id: str
    provider: str
    title: str
    url: str = ""
    retrieved_at: str
    license: str = "proprietary (OneNess Technologies)"
    checksum_sha256: str = ""
    nature: Literal["measured", "simulated", "published", "reference", "synthetic", "computed"] = "computed"
    notes: str = ""


class ToolEnvelope(BaseModel):
    ok: bool = True
    tool: str = ""
    summary: str
    data: dict[str, Any] = Field(default_factory=dict)
    chart: Chart | None = None
    provenance: list[Provenance] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    metrics: dict[str, Any] = Field(default_factory=dict)
    next_steps: list[str] = Field(default_factory=list)


def stable_hash(obj: Any) -> str:
    """Deterministic SHA-256 over a JSON-able object (sorted keys, no floats jitter)."""
    payload = json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AgentState(BaseModel):
    """Agent as data: the typed record that flows through the graph."""

    agent_id: str
    role: Literal["proposer", "critic", "operator", "author"] = "operator"
    task: str = ""
    labels: list[int] = Field(default_factory=list)
    scores: list[float] = Field(default_factory=list)
    trace: dict[str, float] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    version: int = 1

    def digest(self) -> str:
        return stable_hash(self.model_dump(mode="json"))

    def diff(self, other: "AgentState") -> dict[str, Any]:
        """Structured state difference: what actually changed, field by field."""
        a, b = self.model_dump(mode="json"), other.model_dump(mode="json")
        changed: dict[str, Any] = {}
        for key in sorted(set(a) | set(b)):
            if a.get(key) != b.get(key):
                changed[key] = {"before": a.get(key), "after": b.get(key)}
        return changed


class OperatorSpec(BaseModel):
    """A versioned, typed operator that may be produced by an agent."""

    name: str
    version: str
    kind: Literal["python", "javascript", "rust", "quantum", "classical"]
    interface: str = "AgentState -> AgentState"
    author: str = ""
    source_sha256: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    description: str = ""


class StepRecord(BaseModel):
    step: int
    node: str
    operator: str
    agent_before: str
    agent_after: str
    state_diff: dict[str, Any] = Field(default_factory=dict)
    metrics: dict[str, float] = Field(default_factory=dict)
    runtime_ms: float = 0.0


class SkillRecord(BaseModel):
    name: str
    version: str
    status: Literal["draft", "validated", "installed", "quarantined", "rolled_back"] = "draft"
    path: str = ""
    manifest: dict[str, Any] = Field(default_factory=dict)
    test_report: dict[str, Any] = Field(default_factory=dict)
    discovery_id: str = ""
    created_at: str = ""
    notes: str = ""


class DiscoveryRecord(BaseModel):
    id: str
    title: str
    hypothesis: str = ""
    category: str = "general"
    status: Literal["proposed", "observed", "reproduced", "refuted"] = "proposed"
    graph_version: str = ""
    operator_versions: dict[str, str] = Field(default_factory=dict)
    model_ids: dict[str, str] = Field(default_factory=dict)
    seeds: list[int] = Field(default_factory=list)
    measurements: dict[str, Any] = Field(default_factory=dict)
    failed_runs: list[str] = Field(default_factory=list)
    reproduction: list[str] = Field(default_factory=list)
    run_ids: list[str] = Field(default_factory=list)
    skill: str = ""
    tags: list[str] = Field(default_factory=list)
    created_at: str = ""
