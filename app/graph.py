"""Versioned execution graph where agents are data, operators and authors.

* **Agent as data** - AgentState is a typed record; every node logs input digest,
  output digest and the field-level state difference.
* **Agent as operator** - an agent-produced operator is a graph node with a typed
  interface and a version; it processes other agents' states.
* **Agent as author** - an agent inspects traces and proposes graph edits. Edits
  apply to a fork, then both versions replay identical inputs while the scoring
  rules stay fixed for the primary comparison.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Callable

from . import storage
from .events import EventLog
from .models import AgentState, OperatorSpec, StepRecord, stable_hash

Transform = Callable[[AgentState], AgentState]


class OperatorRegistry:
    """Named, versioned operators with a fixed interface."""

    def __init__(self) -> None:
        self._ops: dict[tuple[str, str], Callable[..., Any]] = {}
        self._specs: dict[tuple[str, str], OperatorSpec] = {}

    def register(self, name: str, version: str, fn: Callable[..., Any], *,
                 kind: str = "classical", author: str = "builtin",
                 description: str = "", params: dict[str, Any] | None = None) -> OperatorSpec:
        key = (name, version)
        if key in self._ops:
            return self._specs[key]
        spec = OperatorSpec(name=name, version=version, kind=kind,  # type: ignore[arg-type]
                            author=author,
                            description=description or (fn.__doc__ or "").strip()[:200],
                            interface="AgentState -> AgentState",
                            source_sha256=stable_hash({"name": name, "version": version,
                                                       "fn": getattr(fn, "__qualname__", str(fn))}),
                            params=params or {})
        self._ops[key] = fn
        self._specs[key] = spec
        return spec

    def get(self, name: str, version: str) -> Callable[..., Any]:
        fn = self._ops.get((name, version))
        if fn is None:
            raise ValueError(f"operator '{name}' version '{version}' is not registered")
        return fn

    def spec(self, name: str, version: str) -> OperatorSpec:
        spec = self._specs.get((name, version))
        if spec is None:
            raise ValueError(f"operator '{name}' version '{version}' is not registered")
        return spec

    def list(self) -> list[dict[str, Any]]:
        return [s.model_dump() for s in self._specs.values()]

    def versions(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for name, version in self._specs:
            out.setdefault(name, []).append(version)
        return {k: sorted(v) for k, v in sorted(out.items())}


OPERATORS = OperatorRegistry()


def _clamp(value: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, value))



def op_clean(state: AgentState) -> AgentState:
    """Drop non-finite scores, keeping label alignment."""
    scores, labels = [], []
    for label, score in zip(state.labels, state.scores):
        if score is None:
            continue
        v = float(score)
        if v != v or v in (float("inf"), float("-inf")):
            continue
        scores.append(_clamp(v))
        labels.append(int(label))
    out = state.model_copy(deep=True)
    out.scores, out.labels = scores, labels
    out.notes = state.notes + [f"clean: kept {len(scores)}/{len(state.scores)}"]
    out.version = state.version + 1
    return out


def op_normalize(state: AgentState) -> AgentState:
    """Min-max normalise scores into [0,1]; identity when degenerate."""
    out = state.model_copy(deep=True)
    if not state.scores:
        out.notes = state.notes + ["normalize: no scores"]
        return out
    lo, hi = min(state.scores), max(state.scores)
    span = hi - lo
    out.scores = [0.5 if span <= 1e-12 else (s - lo) / span for s in state.scores]
    out.notes = state.notes + [f"normalize: span={span:.6f}"]
    out.version = state.version + 1
    return out


def op_threshold(state: AgentState) -> AgentState:
    """Threshold at 0.5 with a fixed rule (no learner, so no fixture leakage)."""
    out = state.model_copy(deep=True)
    out.scores = [1.0 if s >= 0.5 else 0.0 for s in state.scores]
    out.trace = {**state.trace, "threshold": 0.5}
    out.notes = state.notes + ["threshold: >=0.5 -> 1.0"]
    out.version = state.version + 1
    return out


def op_entropy_gate(state: AgentState) -> AgentState:
    """Down-weight scores from saturated (low-entropy) agents."""
    out = state.model_copy(deep=True)
    if state.scores:
        total = sum(state.scores) or 1.0
        probs = [s / total for s in state.scores]
        ent = -sum(p * math.log(p + 1e-12) for p in probs if p > 0)
        ent = ent / math.log(len(probs)) if len(probs) > 1 else 0.0
        out.scores = [s * (0.5 + 0.5 * ent) for s in state.scores]
        out.trace = {**state.trace, "entropy": float(ent)}
        out.notes = state.notes + [f"entropy_gate: entropy={ent:.4f}"]
    out.version = state.version + 1
    return out


def op_rank_fuse(state: AgentState) -> AgentState:
    """Blend the score vector with its rank-normalised twin."""
    out = state.model_copy(deep=True)
    if len(state.scores) > 1:
        order = sorted(range(len(state.scores)), key=lambda i: state.scores[i])
        ranks = [0.0] * len(state.scores)
        for pos, idx in enumerate(order):
            ranks[idx] = pos / (len(state.scores) - 1)
        out.scores = [0.5 * a + 0.5 * b for a, b in zip(state.scores, ranks)]
        out.notes = state.notes + ["rank_fuse: mean(score, rank)"]
    out.version = state.version + 1
    return out


def _register_builtins() -> None:
    OPERATORS.register("clean", "1.0.0", op_clean, description="drop non-finite scores")
    OPERATORS.register("normalize", "1.0.0", op_normalize, description="min-max scale to [0,1]")
    OPERATORS.register("threshold", "1.0.0", op_threshold, description="fixed 0.5 decision rule")
    OPERATORS.register("entropy_gate", "1.1.0", op_entropy_gate, description="down-weight saturated agents")
    OPERATORS.register("rank_fuse", "1.0.0", op_rank_fuse, description="blend score with rank")


_register_builtins()



# ------------------------------------------------------------------ graph structure
@dataclass
class Node:
    name: str
    operator: str
    version: str
    inputs: tuple[str, ...] = ()
    params: dict[str, Any] = field(default_factory=dict)


def graph_version(nodes: list[Node]) -> str:
    return "g-" + stable_hash([{"name": n.name, "op": n.operator, "ver": n.version,
                                "inputs": list(n.inputs)} for n in nodes])[:12]


@dataclass
class ExecutionGraph:
    nodes: list[Node]
    note: str = ""
    version: str = ""

    def __post_init__(self) -> None:
        if not self.version:
            self.version = graph_version(self.nodes)

    def spec(self) -> dict[str, Any]:
        return {"version": self.version, "note": self.note,
                "nodes": [{"name": n.name, "operator": n.operator, "version": n.version,
                           "inputs": list(n.inputs)} for n in self.nodes]}

    def persist(self, parent: str = "") -> None:
        storage.save_graph(self.version, self.spec(), parent=parent, note=self.note)

    def operators(self) -> dict[str, str]:
        return {f"{n.name}:{n.operator}": n.version for n in self.nodes}


def combine_states(states: list[AgentState]) -> AgentState:
    """Element-wise mean of numeric vectors; the first state supplies labels."""
    if not states:
        raise ValueError("no input states")
    if len(states) == 1:
        return states[0].model_copy(deep=True)
    base = states[0].model_copy(deep=True)
    n = min(len(s.scores) for s in states)
    base.scores = [sum(s.scores[i] for s in states) / len(states) for i in range(n)]
    base.labels = states[0].labels[:n]
    base.trace = {k: sum(s.trace.get(k, 0.0) for s in states) / len(states)
                  for k in {k for s in states for k in s.trace}}
    base.notes = [f"coupled:{len(states)} states", *states[0].notes]
    base.agent_id = "+".join(s.agent_id for s in states)[:120]
    base.version = max(s.version for s in states)
    return base


def run_graph(graph: ExecutionGraph, seeds: dict[str, AgentState],
              log: EventLog | None = None) -> dict[str, Any]:
    """Execute nodes in declaration order; inputs may reference earlier node names."""
    import time as _time

    states = {k: v.model_copy(deep=True) for k, v in seeds.items()}
    steps: list[StepRecord] = []
    for index, node in enumerate(graph.nodes, start=1):
        fn = OPERATORS.get(node.operator, node.version)
        parents = [states[i] for i in node.inputs if i in states]
        if not parents:
            raise ValueError(f"node '{node.name}' has no resolvable inputs {node.inputs}")
        source = combine_states(parents)
        started = _time.perf_counter()
        out = fn(source)
        elapsed = (_time.perf_counter() - started) * 1000.0
        if not isinstance(out, AgentState):
            raise ValueError(f"operator {node.operator}:{node.version} did not return AgentState")
        out.agent_id = node.name
        states[node.name] = out
        diff = source.diff(out)
        steps.append(StepRecord(step=index, node=node.name,
                                operator=f"{node.operator}@{node.version}",
                                agent_before=source.digest(), agent_after=out.digest(),
                                state_diff=diff, runtime_ms=round(elapsed, 3),
                                metrics={"scores": float(len(out.scores))}))
        if log is not None:
            log.emit("operator.applied", f"node:{node.name}",
                     {"operator": node.operator, "version": node.version,
                      "inputs": list(node.inputs), "before": steps[-1].agent_before,
                      "after": steps[-1].agent_after,
                      "changed_fields": sorted(diff),
                      "runtime_ms": steps[-1].runtime_ms})
    final = states[graph.nodes[-1].name] if graph.nodes else None
    return {"graph_version": graph.version, "states": states,
            "steps": [s.model_dump() for s in steps],
            "final": None if final is None else final.model_dump(),
            "final_digest": "" if final is None else final.digest()}


def _copy_nodes(nodes: list[Node]) -> list[Node]:
    return [Node(name=n.name, operator=n.operator, version=n.version,
                 inputs=tuple(n.inputs), params=dict(n.params)) for n in nodes]


def apply_proposal(graph: ExecutionGraph, proposal: dict[str, Any]) -> tuple[ExecutionGraph, dict[str, Any]]:
    """Apply an agent-authored edit to a fork. Invalid edits are rejected, not coerced."""
    op = str(proposal.get("op", "")).strip()
    nodes = _copy_nodes(graph.nodes)
    report: dict[str, Any] = {"op": op, "applied": False, "reason": "", "proposal": proposal}
    try:
        if op == "add_node":
            name = str(proposal.get("operator", "")).strip()
            version = str(proposal.get("version", "")).strip()
            OPERATORS.get(name, version)  # raises if unknown
            node_name = str(proposal.get("name") or f"n{len(nodes) + 1}")
            if any(n.name == node_name for n in nodes):
                raise ValueError(f"node name '{node_name}' already exists")
            inputs = tuple(proposal.get("inputs") or [nodes[-1].name])
            missing = [i for i in inputs if i not in {n.name for n in nodes}]
            if missing:
                raise ValueError(f"inputs {missing} do not exist")
            nodes.append(Node(node_name, name, version, inputs))
        elif op == "replace_version":
            target = str(proposal.get("node", "")).strip()
            version = str(proposal.get("version", "")).strip()
            hit = [n for n in nodes if n.name == target]
            if not hit:
                raise ValueError(f"node '{target}' not found")
            OPERATORS.get(hit[0].operator, version)
            hit[0].version = version
        elif op == "remove_node":
            target = str(proposal.get("node", "")).strip()
            if len(nodes) <= 1:
                raise ValueError("cannot remove the only node")
            if any(target in n.inputs for n in nodes if n.name != target):
                raise ValueError(f"node '{target}' is still referenced by another node")
            nodes = [n for n in nodes if n.name != target]
        else:
            raise ValueError(f"unsupported op '{op}'")
        report.update(applied=True, reason="validated and applied to the fork")
    except Exception as exc:
        report.update(applied=False, reason=f"rejected: {type(exc).__name__}: {exc}")
        return ExecutionGraph(_copy_nodes(graph.nodes), note=f"rejected fork of {graph.version}"), report
    forked = ExecutionGraph(nodes, note=f"fork of {graph.version}: {op}")
    report["new_version"] = forked.version
    return forked, report


def accuracy(state: AgentState) -> float:
    """Fixed scoring rule: share of decisions (score>=0.5) that match the label."""
    pairs = [(s >= 0.5, l) for s, l in zip(state.scores, state.labels)]
    if not pairs:
        return 0.0
    return sum(1 for pred, label in pairs if pred == (int(label) == 1)) / len(pairs)


def replay_compare(graph_a: ExecutionGraph, graph_b: ExecutionGraph,
                   seeds: dict[str, AgentState], metric: str = "accuracy") -> dict[str, Any]:
    """Replay identical inputs through both versions with the scoring rule fixed."""
    if metric != "accuracy":
        raise ValueError("only the fixed 'accuracy' rule is supported for the main comparison")
    ra, rb = run_graph(graph_a, seeds), run_graph(graph_b, seeds)
    sa = ra["final"]
    sb = rb["final"]
    from .models import AgentState as _AS

    ma = accuracy(_AS.model_validate(sa)) if sa else 0.0
    mb = accuracy(_AS.model_validate(sb)) if sb else 0.0
    return {"metric": metric, "version_a": graph_a.version, "version_b": graph_b.version,
            "score_a": round(ma, 6), "score_b": round(mb, 6), "delta": round(mb - ma, 6),
            "steps_a": len(ra["steps"]), "steps_b": len(rb["steps"]),
            "final_a_digest": ra["final_digest"], "final_b_digest": rb["final_digest"],
            "identical_output": ra["final_digest"] == rb["final_digest"]}


def dynamic_graph(seed: AgentState, log: EventLog | None = None,
                  max_nodes: int = 6) -> tuple[ExecutionGraph, list[dict[str, Any]]]:
    """Build the graph at runtime from intermediate state, recording why per node."""
    nodes = [Node("n1", "clean", "1.0.0", ("seed",))]
    state = op_clean(seed)
    decisions: list[dict[str, Any]] = [{"node": "n1", "operator": "clean@1.0.0",
                                       "reason": "always sanitise before scoring"}]
    for i in range(2, max_nodes + 1):
        span = (max(state.scores) - min(state.scores)) if state.scores else 0.0
        ent = state.trace.get("entropy")
        choice: tuple[str, str, str] | None = None
        if span <= 1e-9 and len(state.scores) > 1:
            choice = ("rank_fuse", "1.0.0", f"score span {span:.2e} is degenerate")
        elif ent is not None and ent < 0.35:
            choice = ("rank_fuse", "1.0.0", f"entropy {ent:.4f} < 0.35 means a saturated agent")
        elif ent is None and span > 1e-9:
            choice = ("entropy_gate", "1.1.0", "entropy not yet measured")
        elif span > 1e-9:
            choice = ("normalize", "1.0.0", f"range {span:.4f} differs from the fixed 0.5 rule")
        if choice is None:
            break
        operator, version, reason = choice
        if any(n.operator == operator and n.version == version for n in nodes):
            break
        nodes.append(Node(f"n{i}", operator, version, (nodes[-1].name,)))
        state = OPERATORS.get(operator, version)(state)
        decisions.append({"node": f"n{i}", "operator": f"{operator}@{version}", "reason": reason})
    graph = ExecutionGraph(nodes, note="dynamic construction from intermediate results")
    if log is not None:
        for dec in decisions:
            log.emit("graph.fork", "dynamic_builder", {**dec, "graph_version": graph.version})
    return graph, decisions
