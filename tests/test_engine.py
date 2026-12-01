"""Engine tests: graph, fusion, quantum, review, telemetry, artifacts, interop."""
from __future__ import annotations

import pytest

from app import bench, fusion, interop, quantum
from app.cyber import artifacts, fixtures, matrix, review, telemetry
from app.graph import (OPERATORS, ExecutionGraph, Node, apply_proposal, dynamic_graph,
                       replay_compare, run_graph)
from app.models import AgentState


def _state(scores: list[float], labels: list[int] | None = None) -> AgentState:
    return AgentState(agent_id="t", labels=labels or [0, 1] * (len(scores) // 2),
                      scores=scores)


def test_operators_are_versioned_and_registered() -> None:
    versions = OPERATORS.versions()
    assert "threshold" in versions and "1.0.0" in versions["threshold"]
    spec = OPERATORS.spec("entropy_gate", "1.1.0")
    assert spec.interface == "AgentState -> AgentState"
    assert len(spec.source_sha256) == 64


def test_graph_run_records_state_diffs() -> None:
    graph = ExecutionGraph([Node("n0", "clean", "1.0.0", ("seed",)),
                            Node("n1", "threshold", "1.0.0", ("n0",))])
    seed = AgentState(agent_id="t", labels=[0, 1, 1], scores=[0.2, 0.8, 1.4])
    out = run_graph(graph, {"seed": seed})
    assert len(out["steps"]) == 2
    first = out["steps"][0]
    assert first["agent_before"] != first["agent_after"]
    assert "scores" in first["state_diff"]
    assert out["final"]["scores"] == [0.0, 1.0, 1.0]


def test_invalid_proposal_is_rejected_not_coerced() -> None:
    graph, _ = dynamic_graph(_state([0.1, 0.9]))
    _, report = apply_proposal(graph, {"op": "add_node", "operator": "not_an_operator",
                                       "version": "9.9.9"})
    assert report["applied"] is False
    assert "not registered" in report["reason"]


def test_fork_and_replay_compare_uses_fixed_scoring() -> None:
    base = ExecutionGraph([Node("n0", "clean", "1.0.0", ("seed",)),
                           Node("n1", "threshold", "1.0.0", ("n0",))])
    forked, report = apply_proposal(base, {"op": "replace_version", "node": "n1",
                                           "version": "1.0.0"})
    assert report["applied"] is True
    result = replay_compare(base, forked, {"seed": _state([0.2, 0.8])})
    assert result["metric"] == "accuracy"
    assert result["identical_output"] is True


def test_dynamic_graph_explains_each_choice() -> None:
    graph, decisions = dynamic_graph(_state([0.5, 0.5, 0.5]))
    assert decisions[0]["operator"] == "clean@1.0.0"
    assert all(d.get("reason") for d in decisions)
    assert graph.version.startswith("g-")


def test_fusion_modes_and_coupling() -> None:
    agents = fusion.synth_agents(3, [0, 1, 0, 1], seed=5)
    for mode in ("mean", "median", "rank", "max_conf"):
        assert len(fusion.fuse_states(agents, mode).scores) == 4
    comparison = fusion.compare_modes([0, 1] * 10, n_agents=3, seeds=[5])
    assert comparison["best_mode"] in {"independent", "shared", "coupled", "fused_mean"}


def test_entanglement_witness_violates_classical_bound() -> None:
    result = quantum.entanglement_witness(shots=2000)
    assert 2.0 < result["chsh_s"] <= 2.83
    assert result["violates_classical_bound"] is True


def test_teleportation_fidelity_beats_classical_estimate() -> None:
    result = quantum.teleportation(thetas=[0.0, 1.0], noise_levels=[0.0])
    row = result["rows"][0]
    assert row["mean_fidelity"] > 0.999
    assert row["mean_fidelity"] > row["classical_estimate_fidelity"]
    assert row["reconstruction_error"] < 0.001


def test_noise_degrades_fidelity() -> None:
    result = quantum.teleportation(thetas=[0.4, 1.2], noise_levels=[0.0, 0.05])
    assert result["rows"][0]["mean_fidelity"] >= result["rows"][1]["mean_fidelity"]


def test_code_review_known_answer_and_no_false_positives() -> None:
    result = fixtures.known_answer_check()
    assert result["all_detected"] is True
    assert result["no_false_positives"] is True
    for row in result["rows"]:
        assert row["vulnerable_findings"] >= 5


def test_patch_verification_requires_behaviour_probe() -> None:
    result = review.remediate("def f(x):\n    return eval(x)\n", "py_eval")
    assert result["applied"] is True and result["passed"] is True
    assert result["verification"]["checks"]["rule_absent"] is True
    assert "ast.literal_eval(" in result["patched_source"]


def test_unpatchable_rule_reports_guidance_instead_of_faking() -> None:
    result = review.remediate("exec(x)", "py_exec")
    assert result["applied"] is False and result["passed"] is False
    assert result["guidance"]


def test_seeded_telemetry_pattern_is_found() -> None:
    result = telemetry.detect_seeded_pattern(seed=42)
    assert result["pattern_found"] is True
    assert result["recall"] >= 0.99
    assert result["evidence"]["evidence"]


def test_clean_capture_produces_no_findings() -> None:
    result = telemetry.analyze(seed=42, inject=False)
    assert result["findings"] == []
    assert result["score"]["false_positive"] == []


def test_artifact_signature_has_no_benign_matches() -> None:
    result = artifacts.signature_benchmark()
    assert result["detection_rate"] == 1.0
    assert result["false_positive_rate"] == 0.0


def test_interop_python_and_javascript_agree() -> None:
    result = interop.interop_matrix()
    assert result["value_agreement"] is True
    assert "python" in result["languages_ok"]
    if not result["rust"]["available"]:
        assert result["rust"]["reason"]


def test_interop_boundary_enforcement() -> None:
    assert interop.check_timeout(2.0)["boundary_enforced"] is True
    dependency = interop.check_dependency_failure()
    assert dependency["detected"] is True
    assert dependency["silently_passed"] is False


def test_matrix_cirq_arm_does_not_beat_exhaustive_search() -> None:
    result = matrix.compare(seeds=[3], noises=[0.0, 0.35])
    assert result["classical_accuracy_mean"] >= result["cirq_accuracy_mean"]
