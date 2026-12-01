"""Agentic matrix decoding on synthetic fixtures: classical search versus Cirq.

Symbols are mixed by an integer matrix, blurred with noise, then recovered. The
classical arm is an exhaustive search over the alphabet. The Cirq arm prepares the
observation as a 2-qubit state and scores candidates by state fidelity after a
depolarizing channel. Both arms are scored on the same fixtures by reconstruction
accuracy and confident-but-wrong answers.
"""
from __future__ import annotations

import random
from typing import Any

import cirq
import numpy as np

ALPHABET = (0, 1, 2, 3)
MIX = np.array([[2.0, 1.0], [1.0, 3.0]])
LABEL = "classical simulation of a 2-qubit encoding (cirq density-matrix simulator)"


def make_fixture(seed: int = 3, n_blocks: int = 24, noise: float = 0.35) -> dict[str, Any]:
    rng = random.Random(seed)
    truth = [rng.choice(ALPHABET) for _ in range(n_blocks * 2)]
    x = np.array(truth, dtype=float).reshape(-1, 2)
    clean = x @ MIX.T
    observed = clean + np.array([[rng.gauss(0.0, noise), rng.gauss(0.0, noise)]
                                 for _ in range(n_blocks)])
    return {"fixture_id": f"matrix-{seed}-{noise}", "seed": seed, "noise": noise,
            "truth": truth, "clean": clean.tolist(), "observed": observed.tolist(),
            "mix": MIX.tolist(), "alphabet": list(ALPHABET)}


def _distance(candidate: np.ndarray, observed: np.ndarray) -> float:
    return float(np.linalg.norm(candidate - observed))


def classical_recover(fixture: dict[str, Any]) -> dict[str, Any]:
    """Exhaustive search over the alphabet: exact for this tiny problem."""
    alphabet, mix = fixture["alphabet"], np.asarray(fixture["mix"])
    recovered, margins = [], []
    for observed in np.asarray(fixture["observed"]):
        scored = []
        for a in alphabet:
            for b in alphabet:
                cand = mix @ np.array([a, b], dtype=float)
                scored.append((_distance(cand, observed), a, b))
        scored.sort()
        best, worst = scored[0][0], scored[-1][0]
        recovered.extend([scored[0][1], scored[0][2]])
        margins.append(round((worst - best) / max(worst, 1e-9), 6))
    truth = fixture["truth"]
    correct = [r for r, t in zip(recovered, truth) if r == t]
    confident_wrong = sum(1 for r, t, m in zip(recovered, truth, margins) if r != t and m > 0.5)
    return {"arm": "classical", "recovered": recovered,
            "accuracy": round(len(correct) / len(truth), 6),
            "confident_wrong": confident_wrong, "margins": margins}


def _prep_state(vec: np.ndarray) -> np.ndarray:
    """Amplitude-encode a 2-D block into 4 amplitudes (2 qubits) with a fixed pad."""
    v = np.asarray(vec, dtype=complex).ravel()
    if v.size == 2:
        v = np.array([v[0], v[1], 1.0, 0.0], dtype=complex)
    n = np.linalg.norm(v)
    return v / n if n > 0 else np.array([1, 0, 0, 0], dtype=complex)


def cirq_recover(fixture: dict[str, Any], depolarize: float = 0.02) -> dict[str, Any]:
    """Score each candidate by fidelity of the observed state through a noise channel."""
    alphabet, mix = fixture["alphabet"], np.asarray(fixture["mix"])
    q = cirq.LineQubit.range(2)
    sim = cirq.DensityMatrixSimulator()
    recovered, margins = [], []
    for observed in np.asarray(fixture["observed"]):
        target = _prep_state(observed)
        circuit = cirq.Circuit(cirq.StatePreparationChannel(np.asarray(target, dtype=complex)).on(*q))
        if depolarize > 0:
            circuit.append(cirq.depolarize(depolarize).on_each(*q))
        rho = np.asarray(sim.simulate(circuit).final_density_matrix)
        scored = []
        for a in alphabet:
            for b in alphabet:
                cand = _prep_state(mix @ np.array([a, b], dtype=float))
                scored.append((float(np.real(cand.conj() @ rho @ cand)), a, b))
        scored.sort(reverse=True)
        best, second = scored[0][0], scored[1][0]
        recovered.extend([scored[0][1], scored[0][2]])
        margins.append(round(best - second, 6))
    truth = fixture["truth"]
    correct = [r for r, t in zip(recovered, truth) if r == t]
    confident_wrong = sum(1 for r, t, m in zip(recovered, truth, margins) if r != t and m > 0.05)
    return {"arm": "cirq", "label": LABEL, "depolarize": depolarize, "recovered": recovered,
            "accuracy": round(len(correct) / len(truth), 6),
            "confident_wrong": confident_wrong, "margins": margins}


def compare(seeds: list[int] | None = None, noises: list[float] | None = None) -> dict[str, Any]:
    """Run both arms over seeds and noise levels; report accuracy per cell."""
    seeds = seeds or [3, 17, 29]
    noises = noises or [0.0, 0.35, 0.8]
    rows = []
    for seed in seeds:
        for noise in noises:
            fixture = make_fixture(seed=seed, noise=noise)
            cl = classical_recover(fixture)
            cq = cirq_recover(fixture)
            rows.append({"seed": seed, "noise": noise,
                         "classical_accuracy": cl["accuracy"],
                         "cirq_accuracy": cq["accuracy"],
                         "classical_confident_wrong": cl["confident_wrong"],
                         "cirq_confident_wrong": cq["confident_wrong"],
                         "identical_decisions": cl["recovered"] == cq["recovered"]})
    mean = lambda key: round(sum(r[key] for r in rows) / len(rows), 6)  # noqa: E731
    return {"rows": rows,
            "classical_accuracy_mean": mean("classical_accuracy"),
            "cirq_accuracy_mean": mean("cirq_accuracy"),
            "identical_row_count": sum(1 for r in rows if r["identical_decisions"]),
            "row_count": len(rows),
            "label": LABEL,
            "honest_note": ("the depolarizing channel is symmetric, so it cannot change which "
                            "candidate has the highest fidelity; the Cirq arm is expected to "
                            "match the classical search, not beat it")}
