"""Graph, fusion and cross-language tools."""
from __future__ import annotations

from typing import Any

from .. import fusion, interop, storage
from ..graph import (OPERATORS, ExecutionGraph, Node, apply_proposal, dynamic_graph,
                     replay_compare, run_graph)
from ..models import AgentState
from ..registry import tool
from . import env


def _state(agent_id: str, labels: list[int], scores: list[float]) -> AgentState:
    return AgentState(agent_id=agent_id, labels=labels, scores=scores)


def _chain(ops: list[str]) -> ExecutionGraph:
    """Build a linear graph from 'name@version' strings."""
    nodes = []
    for i, spec in enumerate(ops):
        name, _, version = spec.partition("@")
        nodes.append(Node(f"n{i}", name, version or "1.0.0",
                          ("seed",) if i == 0 else (f"n{i - 1}",)))
    return ExecutionGraph(nodes)


@tool("list_operators", "Registered operators with every available version.", tags=("graph",))
def list_operators() -> dict[str, Any]:
    return env(f"{len(OPERATORS.versions())} operator family(ies)",
               {"operators": OPERATORS.list(), "versions": OPERATORS.versions()})


@tool("run_graph", "Execute a linear operator chain over one seed state.", tags=("graph",))
def run_graph_tool(agent_id: str, labels: list[int], scores: list[float],
                   operators: list[str]) -> dict[str, Any]:
    graph = _chain(operators)
    out = run_graph(graph, {"seed": _state(agent_id, labels, scores)})
    graph.persist()
    return env(f"graph {graph.version} produced {len(out['final']['scores'])} scores",
               {"graph_version": graph.version, "steps": out["steps"], "final": out["final"]})


@tool("dynamic_graph", "Build a graph at runtime from intermediate state, with reasons.",
      tags=("graph", "author"))
def dynamic_graph_tool(agent_id: str, labels: list[int], scores: list[float]) -> dict[str, Any]:
    graph, decisions = dynamic_graph(_state(agent_id, labels, scores))
    graph.persist()
    return env(f"built {len(graph.nodes)} node(s) from intermediate results",
               {"graph_version": graph.version, "graph": graph.spec(), "decisions": decisions})


@tool("fork_graph", "Apply an agent-proposed edit to a fork; invalid edits are rejected.",
      tags=("graph", "author", "mutating"))
def fork_graph_tool(agent_id: str, labels: list[int], scores: list[float],
                    operator: str, version: str = "1.0.0", node: str = "") -> dict[str, Any]:
    base, _ = dynamic_graph(_state(agent_id, labels, scores))
    proposal = {"op": "add_node", "operator": operator, "version": version}
    if node:
        proposal["name"] = node
    forked, report = apply_proposal(base, proposal)
    forked.persist(parent=base.version)
    return env(f"fork {forked.version} applied={report['applied']}",
               {"report": report, "base": base.spec(), "fork": forked.spec()},
               ok=report["applied"])


@tool("replay_compare", "Replay identical inputs through two graph versions, fixed scoring.",
      tags=("graph", "validation"))
def replay_compare_tool(agent_id: str, labels: list[int], scores: list[float],
                        ops_a: list[str], ops_b: list[str]) -> dict[str, Any]:
    seeds = {"seed": _state(agent_id, labels, scores)}
    result = replay_compare(_chain(ops_a), _chain(ops_b), seeds)
    return env(f"{result['metric']}: {result['score_a']} -> {result['score_b']}",
               result, ok=result["score_b"] >= result["score_a"])


@tool("graph_versions", "Recently persisted graph versions.", tags=("graph", "provenance"))
def graph_versions(limit: int = 20) -> dict[str, Any]:
    rows = storage.list_graph_versions(limit)
    return env(f"{len(rows)} graph version(s)", {"versions": rows})


@tool("fuse_states", "Fuse agent score vectors by mean, median, rank or max_conf.", tags=("fusion",))
def fuse_states_tool(names: list[str], scores_json: str, mode: str = "mean") -> dict[str, Any]:
    import json as _json

    per_agent = _json.loads(scores_json)
    states = [_state(n, list(range(len(v))), v) for n, v in zip(names, per_agent)]
    fused = fusion.fuse_states(states, mode)
    return env(f"fused {len(states)} state(s) by {mode}", {"fused": fused.model_dump()})


@tool("fuse_operators", "Compose registered operators into one versioned operator.",
      tags=("fusion", "mutating"))
def fuse_operators_tool(specs: list[str], name: str, version: str) -> dict[str, Any]:
    pairs = []
    for spec in specs:
        op, _, ver = spec.partition("@")
        pairs.append((op, ver or "1.0.0"))
    return env(f"registered composite {name}@{version}",
               {"spec": fusion.fuse_operators(pairs, name, version)})


@tool("compare_execution_modes", "Coupled vs shared-memory vs independent workers.",
      tags=("fusion", "bench"))
def compare_execution_modes(n_items: int = 50, n_agents: int = 3) -> dict[str, Any]:
    labels = [i % 2 for i in range(n_items)]
    result = fusion.compare_modes(labels, n_agents=n_agents)
    return env(f"best mode: {result['best_mode']}", result)


@tool("interop_matrix", "Run one operator envelope in Python, JS and Rust; compare results.",
      tags=("interop", "validation"))
def interop_matrix_tool(op: str = "normalize") -> dict[str, Any]:
    if op == "normalize":
        envelope = interop.envelope("normalize", {"values": [0.1, 0.4, 0.9, 0.55]})
    elif op == "threshold":
        envelope = interop.envelope("threshold", {"values": [0.1, 0.5, 0.9]})
    else:
        envelope = interop.envelope("digest", {"text": "qaccs"})
    result = interop.interop_matrix(envelope)
    return env(f"languages ok: {result['languages_ok']}; values agree: "
               f"{result['value_agreement']}", result, ok=result["value_agreement"])


@tool("interop_checks", "Timeout enforcement and missing-dependency detection for workers.",
      tags=("interop", "validation"))
def interop_checks() -> dict[str, Any]:
    timeout = interop.check_timeout(2.0)
    dependency = interop.check_dependency_failure()
    ok = timeout["boundary_enforced"] and dependency["detected"]
    return env(f"timeout enforced: {timeout['boundary_enforced']}; dependency detected: "
               f"{dependency['detected']}", {"timeout": timeout, "dependency": dependency}, ok=ok)


@tool("rust_status", "Whether a Rust toolchain is available for the Rust worker.",
      tags=("interop",))
def rust_status() -> dict[str, Any]:
    status = interop.rust_status()
    return env("rust available" if status["available"] else f"rust unavailable: {status['reason']}",
               status, ok=status["available"])