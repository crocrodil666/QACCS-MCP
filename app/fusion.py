"""Fusion operators and coupled execution.

Fuses agent states, transformation functions and whole execution graphs, then
compares three execution modes on the same inputs, labels and scoring rule:

* ``independent`` - workers never see each other's results (ordinary aggregation).
* ``shared``      - workers read and write one shared scoreboard.
* ``coupled``     - each worker's output becomes the next worker's input.
"""
from __future__ import annotations

import statistics
from typing import Any

from .models import AgentState
from .graph import ExecutionGraph, Node, OPERATORS, accuracy


def fuse_states(states: list[AgentState], mode: str = "mean") -> AgentState:
    """Fuse score vectors. Modes: mean, median, rank, max_conf."""
    if not states:
        raise ValueError("no states to fuse")
    n = min(len(s.scores) for s in states)
    if n == 0:
        raise ValueError("states carry no scores")
    if mode == "mean":
        fused = [sum(s.scores[i] for s in states) / len(states) for i in range(n)]
    elif mode == "median":
        fused = [float(statistics.median([s.scores[i] for s in states])) for i in range(n)]
    elif mode == "rank":
        ranks = []
        for s in states:
            order = sorted(range(len(s.scores)), key=lambda i: s.scores[i])
            r = [0.0] * len(s.scores)
            for pos, idx in enumerate(order):
                r[idx] = pos / max(len(s.scores) - 1, 1)
            ranks.append(r)
        fused = [sum(r[i] for r in ranks) / len(ranks) for i in range(n)]
    elif mode == "max_conf":
        fused = [max((s.scores[i] for s in states), key=lambda v: abs(v - 0.5)) for i in range(n)]
    else:
        raise ValueError(f"unknown fusion mode '{mode}'")
    return AgentState(agent_id=f"fused:{mode}", role="operator", task=states[0].task,
                      labels=states[0].labels[:n], scores=fused,
                      trace={"members": float(len(states))},
                      notes=[f"fused {len(states)} states by {mode}"],
                      version=max(s.version for s in states) + 1)


def fuse_operators(pairs: list[tuple[str, str]], name: str, version: str) -> dict[str, Any]:
    """Compose registered operators left to right into one versioned operator."""
    if not pairs:
        raise ValueError("no operators to fuse")
    fns = [OPERATORS.get(n, v) for n, v in pairs]

    def composite(state: AgentState) -> AgentState:
        out = state
        for fn in fns:
            out = fn(out)
        return out

    spec = OPERATORS.register(name, version, composite, kind="classical", author="fusion",
                              description="composite of " + " -> ".join(f"{n}@{v}" for n, v in pairs))
    return spec.model_dump()


def fuse_graphs(graphs: list[ExecutionGraph]) -> ExecutionGraph:
    """Merge graphs into one, namespacing node names and de-duplicating identical nodes."""
    nodes: list[Node] = []
    seen: set[str] = set()
    for gi, graph in enumerate(graphs):
        rename: dict[str, str] = {}
        for node in graph.nodes:
            new_name = f"g{gi}_{node.name}"
            rename[node.name] = new_name
            sig = f"{node.operator}@{node.version}"
            if sig in seen and not node.inputs:
                continue
            seen.add(sig)
            nodes.append(Node(new_name, node.operator, node.version,
                              tuple(rename.get(i, i) for i in node.inputs)))
    if not nodes:
        raise ValueError("nothing to fuse")
    return ExecutionGraph(nodes, note=f"fused {len(graphs)} graphs")


def synth_agents(n_agents: int, labels: list[int], seed: int, noise: float = 0.18,
                 biases: list[float] | None = None) -> list[AgentState]:
    """Deterministic synthetic workers: signal + bias + noise, clamped to [0,1]."""
    import random

    rng = random.Random(seed)
    agents = []
    for a in range(n_agents):
        bias = (biases[a] if biases and a < len(biases) else 0.0)
        scores = []
        for label in labels:
            base = 0.72 if label == 1 else 0.28
            scores.append(max(0.0, min(1.0, base + bias + rng.gauss(0.0, noise))))
        agents.append(AgentState(agent_id=f"agent{a}", role="operator", task="telemetry-triage",
                                 labels=list(labels), scores=scores,
                                 trace={"bias": bias, "noise": noise}))
    return agents


def run_independent(agents: list[AgentState]) -> dict[str, Any]:
    """Ordinary aggregation: majority vote of per-agent thresholded decisions."""
    if not agents:
        raise ValueError("no agents")
    n = min(len(a.scores) for a in agents)
    votes = []
    for i in range(n):
        yes = sum(1 for a in agents if a.scores[i] >= 0.5)
        votes.append(1.0 if yes * 2 > len(agents) else 0.0)
    final = AgentState(agent_id="independent", labels=agents[0].labels[:n], scores=votes,
                       notes=["majority vote across independent workers"])
    return {"mode": "independent", "final": final, "accuracy": accuracy(final),
            "per_agent": [accuracy(a) for a in agents]}


def run_shared(agents: list[AgentState], blend: float = 0.5) -> dict[str, Any]:
    """Shared memory: each worker blends its scores with the running mean of the board."""
    if not agents:
        raise ValueError("no agents")
    n = min(len(a.scores) for a in agents)
    board = [0.5] * n
    rounds = []
    for agent in agents:
        board = [blend * agent.scores[i] + (1 - blend) * board[i] for i in range(n)]
        rounds.append({"agent": agent.agent_id, "board_mean": round(sum(board) / n, 6)})
    final = AgentState(agent_id="shared", labels=agents[0].labels[:n], scores=board,
                       notes=[f"shared board, blend={blend}"])
    return {"mode": "shared", "final": final, "accuracy": accuracy(final), "rounds": rounds}


def run_coupled(agents: list[AgentState]) -> dict[str, Any]:
    """Coupled execution: agent k's output is agent k+1's input (sequential chain)."""
    if not agents:
        raise ValueError("no agents")
    state = agents[0]
    chain = []
    for agent in agents[1:]:
        n = min(len(state.scores), len(agent.scores))
        mixed = [0.5 * state.scores[i] + 0.5 * agent.scores[i] for i in range(n)]
        state = agent.model_copy(deep=True)
        state.scores = mixed
        state.labels = agent.labels[:n]
        chain.append({"agent": agent.agent_id, "coupled_digest": state.digest()[:16]})
    return {"mode": "coupled", "final": state, "accuracy": accuracy(state), "chain": chain}


def compare_modes(labels: list[int], n_agents: int = 3,
                  seeds: list[int] | None = None) -> dict[str, Any]:
    """Run all three execution modes over several seeds and report mean accuracy."""
    seeds = seeds or [11, 23, 37]
    rows = []
    for seed in seeds:
        agents = synth_agents(n_agents, labels, seed)
        ind = run_independent(agents)
        sha = run_shared(agents)
        cou = run_coupled(agents)
        fused = fuse_states(agents, "mean")
        rows.append({"seed": seed, "independent": round(ind["accuracy"], 6),
                     "shared": round(sha["accuracy"], 6),
                     "coupled": round(cou["accuracy"], 6),
                     "fused_mean": round(accuracy(fused), 6),
                     "per_agent_mean": round(sum(ind["per_agent"]) / len(ind["per_agent"]), 6)})
    keys = ("independent", "shared", "coupled", "fused_mean", "per_agent_mean")
    means = {k: round(sum(r[k] for r in rows) / len(rows), 6) for k in keys}
    best = max(keys[:4], key=lambda k: means[k])
    return {"rows": rows, "means": means, "best_mode": best, "seeds": seeds,
            "n_agents": n_agents, "n_items": len(labels)}

