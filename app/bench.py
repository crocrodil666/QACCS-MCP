"""Seven benchmark arms (A-G) plus ablations on the telemetry-triage task.

All arms see matched inputs, seeds and scoring. Decisions are compared at session
level against the injected ground truth with one fixed rule (F1). Arm G swaps the
final decision for a Cirq circuit on a bounded 1-qubit input; the matched classical
ablation uses the same threshold without the circuit.
"""
from __future__ import annotations

import math
from typing import Any

import cirq

from . import fusion
from .cyber import telemetry
from .graph import ExecutionGraph, Node, OPERATORS, run_graph, dynamic_graph
from .models import AgentState


def session_features(report: dict[str, Any], truth: dict[str, bool]) -> list[dict[str, Any]]:
    """Per-session feature rows plus the ground-truth label."""
    events = telemetry.normalize(telemetry.generate_capture(
        seed=report["seed"], inject=report["injected"])["events"])
    sessions = telemetry.correlate(events)
    by_id = {e["event_id"]: e for e in events}
    rows = []
    for s in sessions:
        evs = [by_id[i] for i in s["events"]]
        rows.append({
            "session_id": s["session_id"],
            "label": 1 if any(truth.get(i, False) for i in s["events"]) else 0,
            "n_events": len(evs),
            "n_get": sum(1 for e in evs if e["action"] == "s3:GetObject"),
            "n_acl": sum(1 for e in evs if e["action"] == "s3:PutBucketAcl"),
            "egress": max((e["bytes"] for e in evs), default=0),
            "n_fail": sum(1 for e in evs if e["outcome"] == "failure"),
        })
    return rows


def _clip(x: float) -> float:
    return max(0.0, min(1.0, x))


def signal_scores(rows: list[dict[str, Any]]) -> dict[str, list[float]]:
    """Four independent single-signal workers, each already in [0, 1].

    These are the *same* four signals arm A tests with OR logic, so the arms see
    matched inputs. No min-max rescaling is applied: rescaling would force the
    highest score in every batch to 1.0 and manufacture false positives.
    """
    return {
        "reader": [_clip(r["n_get"] / 3.0) for r in rows],
        "acl": [_clip(float(r["n_acl"])) for r in rows],
        "egress": [_clip(r["egress"] / 10_000_000.0) for r in rows],
        "authz": [_clip(r["n_fail"] / 4.0) for r in rows],
    }


def score_decisions(decisions: list[int], labels: list[int]) -> dict[str, Any]:
    tp = sum(1 for d, l in zip(decisions, labels) if d == 1 and l == 1)
    fp = sum(1 for d, l in zip(decisions, labels) if d == 1 and l == 0)
    fn = sum(1 for d, l in zip(decisions, labels) if d == 0 and l == 1)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "precision": round(precision, 6),
            "recall": round(recall, 6), "f1": round(f1, 6),
            "flagged": tp + fp, "positives": tp + fn}


def cirq_decision(score: float, threshold: float = 0.5, shots: int = 200, seed: int = 5) -> int:
    """Bounded Cirq decision: amplitude-encode the score on 1 qubit and measure."""
    q = cirq.LineQubit(0)
    theta = 2.0 * math.asin(math.sqrt(_clip(score)))
    circuit = cirq.Circuit(cirq.ry(theta).on(q), cirq.measure(q, key="m"))
    result = cirq.Simulator(seed=seed).run(circuit, repetitions=shots)
    hist = result.histogram(key="m")
    p1 = hist.get(1, 0) / shots
    return 1 if p1 >= threshold else 0


def prepare(seed: int, n_benign: int = 90, inject: bool = True) -> dict[str, Any]:
    """Generate the capture once and derive rows, labels and the classical flag set."""
    capture = telemetry.generate_capture(seed=seed, n_benign=n_benign, inject=inject)
    events = telemetry.normalize(capture["events"])
    sessions = telemetry.correlate(events)
    findings = telemetry.detect(events, sessions)
    by_id = {e["event_id"]: e for e in events}
    rows = []
    for s in sessions:
        evs = [by_id[i] for i in s["events"]]
        rows.append({"session_id": s["session_id"],
                     "label": 1 if any(capture["ground_truth"].get(i, False) for i in s["events"]) else 0,
                     "n_get": sum(1 for e in evs if e["action"] == "s3:GetObject"),
                     "n_acl": sum(1 for e in evs if e["action"] == "s3:PutBucketAcl"),
                     "egress": max((e["bytes"] for e in evs), default=0),
                     "n_fail": sum(1 for e in evs if e["outcome"] == "failure")})
    return {"rows": rows, "labels": [r["label"] for r in rows],
            "flagged_sessions": {sid for f in findings for sid in f["sessions"]},
            "findings": findings, "sessions": sessions, "events": events,
            "seed": seed, "inject": inject}


def _state(name: str, labels: list[int], scores: list[float]) -> AgentState:
    return AgentState(agent_id=name, role="operator", task="session-triage",
                      labels=labels, scores=scores)


def _pipeline(state: AgentState, ops: list[tuple[str, str]]) -> list[float]:
    nodes = [Node(f"n{i}", op, ver, ("seed",) if i == 0 else (f"n{i - 1}",))
             for i, (op, ver) in enumerate(ops)]
    out = run_graph(ExecutionGraph(nodes), {"seed": state})
    return out["final"]["scores"]


def _decide(scores: list[float]) -> list[int]:
    return [1 if s >= 0.5 else 0 for s in scores]


def _mean(xs: list[list[float]]) -> list[float]:
    n = min(len(x) for x in xs)
    return [sum(x[i] for x in xs) / len(xs) for i in range(n)]


def arm_A(prep: dict[str, Any]) -> list[int]:
    flagged = prep["flagged_sessions"]
    return [1 if r["session_id"] in flagged else 0 for r in prep["rows"]]


def arm_B(prep: dict[str, Any]) -> list[int]:
    sig = signal_scores(prep["rows"])
    n = len(prep["rows"])
    votes = []
    for i in range(n):
        yes = sum(1 for v in sig.values() if v[i] >= 0.5)
        votes.append(1 if yes * 2 > len(sig) else 0)
    return votes


def arm_C(prep: dict[str, Any]) -> list[int]:
    sig = signal_scores(prep["rows"])
    state = _state("data-agent", prep["labels"], _mean(list(sig.values())))
    return _decide(_pipeline(state, [("clean", "1.0.0"), ("threshold", "1.0.0")]))


def arm_D(prep: dict[str, Any]) -> list[int]:
    sig = signal_scores(prep["rows"])
    reader = _state("reader-agent", prep["labels"], sig["reader"])
    authz = _state("authz-agent", prep["labels"], sig["authz"])
    nodes = [Node("couple", "clean", "1.0.0", ("reader", "authz")),
             Node("rank", "rank_fuse", "1.0.0", ("couple",)),
             Node("decide", "threshold", "1.0.0", ("rank",))]
    out = run_graph(ExecutionGraph(nodes), {"reader": reader, "authz": authz})
    return _decide(out["final"]["scores"])


def arm_E(prep: dict[str, Any]) -> list[int]:
    sig = signal_scores(prep["rows"])
    workers = [_state(k, prep["labels"], v) for k, v in sig.items()]
    fused = fusion.fuse_states(workers, "mean")
    coupled = fusion.run_coupled([fused, workers[0]])["final"]
    return _decide(_pipeline(coupled, [("entropy_gate", "1.1.0"), ("threshold", "1.0.0")]))


def arm_F(prep: dict[str, Any]) -> list[int]:
    sig = signal_scores(prep["rows"])
    state = _state("seed-agent", prep["labels"], _mean(list(sig.values())))
    graph, _ = dynamic_graph(state)
    return _decide(run_graph(graph, {"seed": state})["final"]["scores"])


def arm_G(prep: dict[str, Any]) -> list[int]:
    sig = signal_scores(prep["rows"])
    state = _state("seed-agent", prep["labels"], _mean(list(sig.values())))
    graph, _ = dynamic_graph(state)
    scores = run_graph(graph, {"seed": state})["final"]["scores"]
    return [cirq_decision(s) for s in scores]


ARMS = {"A": arm_A, "B": arm_B, "C": arm_C, "D": arm_D, "E": arm_E, "F": arm_F, "G": arm_G}
ARM_TITLES = {
    "A": "fixed classical pipeline",
    "B": "independent workers, ordinary aggregation",
    "C": "agents as data with traced transformations",
    "D": "agents as operators processing agents",
    "E": "fused and coupled agents over shared traces",
    "F": "dynamic graph built from intermediate results",
    "G": "dynamic graph with a Cirq decision operator",
}


def run_all(seeds: list[int] | None = None, n_benign: int = 90) -> dict[str, Any]:
    """Run every arm on matched captures over several seeds."""
    seeds = seeds or [42, 7, 13]
    rows, per_arm, per_seed_scores = [], {k: [] for k in ARMS}, {}
    for seed in seeds:
        prep = prepare(seed, n_benign=n_benign, inject=True)
        scores = {k: score_decisions(ARMS[k](prep), prep["labels"]) for k in ARMS}
        per_seed_scores[seed] = scores
        rows.append({"seed": seed, "positives": sum(prep["labels"]),
                     "sessions": len(prep["rows"]),
                     **{k: scores[k]["f1"] for k in ARMS}})
        for k in ARMS:
            per_arm[k].append(scores[k]["f1"])
    means = {k: round(sum(v) / len(v), 6) for k, v in per_arm.items()}
    best = max(means, key=lambda k: means[k])
    ties = sorted(k for k in ARMS if k != best and means[k] == means[best])
    regressions = [{"arm": k, "vs": "A", "delta": round(means[k] - means["A"], 6)}
                   for k in ARMS if means[k] < means["A"]]
    return {"arms": {k: ARM_TITLES[k] for k in ARMS}, "rows": rows, "means": means,
            "best_arm": best, "ties": ties, "regressions_vs_A": regressions,
            "seeds": seeds, "failed_runs": [], "n_items_per_seed": rows[0]["sessions"],
            "per_seed": {str(k): v for k, v in per_seed_scores.items()}}


def no_attack_control(seeds: list[int] | None = None) -> dict[str, Any]:
    """Captures with no injected pattern: any flag is a false positive."""
    seeds = seeds or [42, 7, 13]
    rows = []
    for seed in seeds:
        prep = prepare(seed, inject=False)
        decisions = arm_A(prep)
        rows.append({"seed": seed, "false_positives": sum(decisions),
                     "sessions": len(decisions)})
    return {"rows": rows, "total_false_positives": sum(r["false_positives"] for r in rows),
            "clean": all(r["false_positives"] == 0 for r in rows)}


def ablations(seed: int = 42) -> dict[str, Any]:
    """Remove feedback, freeze operators, disable fusion, swap Cirq for classical."""
    prep = prepare(seed)
    sig = signal_scores(prep["rows"])
    workers = [_state(k, prep["labels"], v) for k, v in sig.items()]

    baseline = score_decisions(arm_E(prep), prep["labels"])
    no_feedback = score_decisions(arm_B(prep), prep["labels"])
    frozen = score_decisions(
        _decide(_pipeline(workers[0], [("clean", "1.0.0"), ("normalize", "1.0.0"),
                                      ("threshold", "1.0.0")])), prep["labels"])
    unfused = score_decisions(
        _decide(_pipeline(workers[0], [("entropy_gate", "1.1.0"), ("threshold", "1.0.0")])),
        prep["labels"])
    g = arm_G(prep)
    f = arm_F(prep)
    classical_swap = score_decisions(f, prep["labels"])
    cirq_swap = score_decisions(g, prep["labels"])
    return {"seed": seed,
            "baseline_E": baseline,
            "remove_feedback": no_feedback,
            "freeze_operators": frozen,
            "disable_fusion": unfused,
            "replace_cirq_with_classical": {"cirq_arm": cirq_swap["f1"],
                                            "classical_arm": classical_swap["f1"],
                                            "delta": round(cirq_swap["f1"] - classical_swap["f1"], 6),
                                            "identical_decisions": g == f},
            "deltas_vs_baseline": {
                "remove_feedback": round(no_feedback["f1"] - baseline["f1"], 6),
                "freeze_operators": round(frozen["f1"] - baseline["f1"], 6),
                "disable_fusion": round(unfused["f1"] - baseline["f1"], 6),
            }}


def known_answer_case() -> dict[str, Any]:
    """Small case with a known answer: the seeded stages must be detected."""
    report = telemetry.detect_seeded_pattern(seed=42)
    prep = prepare(42, n_benign=20, inject=True)
    a = score_decisions(arm_A(prep), prep["labels"])
    return {"seed": 42, "sessions": len(prep["rows"]), "positives": sum(prep["labels"]),
            "arm_A": a, "stages_found": report["stages_found"] if "stages_found" in report
            else report["seeded_stages_found"],
            "precision": report["precision"], "recall": report["recall"],
            "passed": bool(report["pattern_found"] and a["recall"] >= 0.99)}


def held_out_case(seeds: list[int] | None = None) -> dict[str, Any]:
    """Seeds that the main table never uses, scored with the same rule."""
    seeds = seeds or [101, 202]
    result = run_all(seeds=seeds, n_benign=120)
    return {"seeds": seeds, "means": result["means"], "best_arm": result["best_arm"],
            "rows": result["rows"],
            "note": "held-out seeds; no threshold or rule was tuned on them"}


def full_report() -> dict[str, Any]:
    main = run_all()
    return {"main": main, "control_no_attack": no_attack_control(),
            "ablations": ablations(), "known_answer": known_answer_case(),
            "held_out": held_out_case(),
            "scoring_rule": "session-level F1 against the injected ground truth",
            "labels": "measured on synthetic fixtures with known ground truth"}



