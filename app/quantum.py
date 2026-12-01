"""Cirq experiments: superposition, entanglement witness, teleportation.

Every result is a *classical simulation* of a small circuit and is labelled as
such. No quantum advantage is claimed. Each experiment records qubits, gates,
depth, shots, noise model and the reconstruction error.
"""
from __future__ import annotations

import time
from typing import Any

import cirq
import numpy as np

CLASSICAL_LABEL = "classical simulation of a quantum circuit (cirq simulator, no hardware)"


def _depolarize(p: float) -> cirq.Gate:
    return cirq.depolarize(p)


def _noise_layer(qubits: list[cirq.Qid], p: float) -> list[cirq.Operation]:
    if p <= 0:
        return []
    return [_depolarize(p).on_each(*qubits)]


def _circuit_text(circuit: cirq.Circuit) -> str:
    return str(circuit).replace("\r", "")


def superposition(shots: int = 4000, noise: float = 0.0, seed: int = 7) -> dict[str, Any]:
    """H on one qubit: measured 0/1 split versus the ideal 0.5."""
    started = time.perf_counter()
    q = cirq.LineQubit(0)
    circuit = cirq.Circuit(cirq.H(q), *_noise_layer([q], noise), cirq.measure(q, key="m"))
    result = cirq.Simulator(seed=seed).run(circuit, repetitions=shots)
    counts = {int(k): int(v) for k, v in result.histogram(key="m").items()}
    total = sum(counts.values()) or 1
    p0 = counts.get(0, 0) / total
    return {"experiment": "superposition", "label": CLASSICAL_LABEL,
            "qubits": 1, "depth": len(circuit), "shots": shots, "seed": seed,
            "noise_model": "none" if noise <= 0 else f"depolarizing p={noise}",
            "gates": ["H", "measure"], "encoding": "basis state |0> -> H -> equal superposition",
            "counts": counts, "p0": round(p0, 6), "ideal_p0": 0.5,
            "deviation": round(abs(p0 - 0.5), 6),
            "circuit": _circuit_text(circuit),
            "runtime_ms": round((time.perf_counter() - started) * 1000, 2)}


def _bell_circuit() -> tuple[cirq.Circuit, list[cirq.Qid]]:
    q = cirq.LineQubit.range(2)
    return cirq.Circuit(cirq.H(q[0]), cirq.CNOT(q[0], q[1])), q


def _correlator(circuit: cirq.Circuit, q: list[cirq.Qid], theta_a: float,
                theta_b: float, noise: float) -> float:
    """E(a,b) for M(theta) = cos(theta) Z + sin(theta) X, exact from the density matrix."""
    base = circuit.copy()
    base.append(_noise_layer(q, noise))
    base.append([cirq.ry(2 * theta_a).on(q[0]), cirq.ry(2 * theta_b).on(q[1])])
    rho = cirq.DensityMatrixSimulator().simulate(base).final_density_matrix
    z = np.array([[1, 0], [0, -1]], dtype=complex)
    zz = np.kron(z, z)
    return float(np.real(np.trace(rho @ zz)))


def entanglement_witness(shots: int = 4000, noise: float = 0.0, seed: int = 11) -> dict[str, Any]:
    """CHSH witness on |Phi+>. S > 2 rules out any local hidden-variable model."""
    started = time.perf_counter()
    circuit, q = _bell_circuit()
    settings = [(0.0, np.pi / 8), (0.0, -np.pi / 8), (np.pi / 4, np.pi / 8),
                (np.pi / 4, -np.pi / 8)]
    correlations = []
    for a, b in settings:
        correlations.append(round(_correlator(circuit, q, a, b, noise), 6))
    s_value = correlations[0] + correlations[1] + correlations[2] - correlations[3]
    # shot-based sanity check on the first setting
    shot_circuit = circuit.copy()
    shot_circuit.append(_noise_layer(q, noise))
    shot_circuit.append([cirq.ry(2 * settings[0][0]).on(q[0]), cirq.ry(2 * settings[0][1]).on(q[1])])
    shot_circuit.append(cirq.measure(*q, key="m"))
    hist = cirq.Simulator(seed=seed).run(shot_circuit, repetitions=shots).histogram(key="m")
    same = hist.get(0, 0) + hist.get(3, 0)
    diff = hist.get(1, 0) + hist.get(2, 0)
    shot_corr = (same - diff) / max(same + diff, 1)
    return {"experiment": "entanglement_witness", "label": CLASSICAL_LABEL,
            "qubits": 2, "depth": len(shot_circuit), "shots": shots, "seed": seed,
            "noise_model": "none" if noise <= 0 else f"depolarizing p={noise}",
            "gates": ["H", "CNOT", "Ry", "measure"], "encoding": "Bell pair |Phi+> = (|00>+|11>)/sqrt2",
            "settings": [{"a": round(a, 6), "b": round(b, 6)} for a, b in settings],
            "correlations": correlations, "chsh_s": round(s_value, 6),
            "classical_bound": 2.0, "tsirelson_bound": round(2 * np.sqrt(2), 6),
            "violates_classical_bound": bool(s_value > 2.0),
            "shot_correlation_first_setting": round(float(shot_corr), 6),
            "circuit": _circuit_text(shot_circuit),
            "runtime_ms": round((time.perf_counter() - started) * 1000, 2)}



def _partial_trace_keep_last(rho: np.ndarray, n: int, keep: int) -> np.ndarray:
    """Trace out the first `n-keep` qubits, keeping the last `keep` ones."""
    t = rho.reshape([2] * (2 * n))
    offset = n
    for axis in reversed(range(n - keep)):
        t = np.trace(t, axis1=axis, axis2=axis + offset)
        offset -= 1
    return t.reshape(2, 2)


def _project_outcome(rho: np.ndarray, m0: int, m1: int, n: int = 3) -> tuple[np.ndarray, float]:
    """Project q0,q1 onto the measured bits and renormalise."""
    idx = [i for i in range(2 ** n) if (i >> 2) == m0 and ((i >> 1) & 1) == m1]
    proj = np.zeros_like(rho)
    proj[np.ix_(idx, idx)] = rho[np.ix_(idx, idx)]
    p = float(np.real(np.trace(proj)))
    if p <= 0:
        return np.zeros_like(rho), 0.0
    return proj / p, p


def _correction_unitary(m0: int, m1: int, n: int = 3) -> np.ndarray:
    """X if the q1 bit is 1, Z if the q0 bit is 1."""
    dim = 2 ** n
    u = np.zeros((dim, dim), dtype=complex)
    for i in range(dim):
        q2 = i & 1
        j = (i ^ 1) if m1 else i
        u[j, i] = (-1.0) ** q2 if m0 else 1.0
    return u


def _fidelity_of_q2(rho: np.ndarray, theta: float, n: int = 3) -> float:
    rho2 = _partial_trace_keep_last(rho, n, 1)
    psi = np.array([np.cos(theta / 2), np.sin(theta / 2)], dtype=complex)
    return float(np.real(psi.conj() @ rho2 @ psi))


def _teleport_branches(theta: float, noise: float) -> list[dict[str, float]]:
    """Full protocol once; each measurement branch is projected, corrected, scored.

    The correction gates only make sense after the Bell measurement has collapsed
    the state, so the branch is projected onto the outcome first and renormalised.
    """
    q = cirq.LineQubit.range(3)
    circuit = cirq.Circuit()
    circuit.append(cirq.ry(theta).on(q[0]))                 # encode
    circuit.append(_noise_layer(q, noise))
    circuit.append([cirq.H(q[1]), cirq.CNOT(q[1], q[2])])   # Bell pair
    circuit.append(_noise_layer(q, noise))
    circuit.append([cirq.CNOT(q[0], q[1]), cirq.H(q[0])])   # Bell-basis measurement
    circuit.append(_noise_layer(q, noise))
    rho = np.asarray(cirq.DensityMatrixSimulator().simulate(circuit).final_density_matrix)
    branches: list[dict[str, float]] = []
    for m0 in (0, 1):
        for m1 in (0, 1):
            proj, p = _project_outcome(rho, m0, m1)
            fid = 0.0
            if p > 0:
                u = _correction_unitary(m0, m1)
                fid = _fidelity_of_q2(u @ proj @ u.conj().T, theta)
            branches.append({"m0": float(m0), "m1": float(m1), "probability": round(p, 9),
                             "fidelity": round(fid, 9)})
    return branches



def teleportation(thetas: list[float] | None = None, noise_levels: list[float] | None = None,
                  seed: int = 13) -> dict[str, Any]:
    """Teleport a Ry-encoded qubit and measure the reconstruction fidelity."""
    started = time.perf_counter()
    thetas = thetas if thetas is not None else [0.0, 0.4, 0.8, 1.2, 1.6, 2.4, float(np.pi)]
    noise_levels = noise_levels if noise_levels is not None else [0.0, 0.01, 0.05]
    rows: list[dict[str, Any]] = []
    for noise in noise_levels:
        fids, classical = [], []
        branches_first = None
        for theta in thetas:
            branches = _teleport_branches(theta, noise)
            if branches_first is None:
                branches_first = branches
            fids.append(float(sum(b["probability"] * b["fidelity"] for b in branches)))
            classical.append(float(np.cos(theta / 2) ** 2))  # measure-and-reprepare on Z
        rows.append({"noise": noise,
                     "mean_fidelity": round(float(np.mean(fids)), 9),
                     "min_fidelity": round(float(np.min(fids)), 9),
                     "reconstruction_error": round(1.0 - float(np.mean(fids)), 9),
                     "classical_estimate_fidelity": round(float(np.mean(classical)), 9),
                     "fidelities": [round(f, 9) for f in fids],
                     "branches_first_theta": branches_first})
    elapsed = round((time.perf_counter() - started) * 1000, 2)
    return {"experiment": "teleportation", "label": CLASSICAL_LABEL,
            "qubits": 3, "depth": 5, "shots": "exact density-matrix branch simulation",
            "thetas": [round(float(t), 6) for t in thetas],
            "noise_levels": noise_levels, "seed": seed,
            "encoding": "Ry(theta) on q0; Bell pair q1-q2; Bell measurement on q0-q1; X/Z on q2",
            "gates": ["Ry", "H", "CNOT", "X", "Z"],
            "method": "four measurement branches simulated exactly and averaged (1/4 each)",
            "rows": rows, "wall_clock_ms": elapsed,
            "wall_clock_note": "includes encoding, simulation and decoding for every branch"}


def noise_sweep(experiment: str = "entanglement_witness",
                noise_levels: list[float] | None = None) -> dict[str, Any]:
    """CHSH S versus depolarizing noise, to show where the witness stops firing."""
    if experiment != "entanglement_witness":
        raise ValueError("the noise sweep is defined for the CHSH witness only")
    levels = noise_levels if noise_levels else [0.0, 0.005, 0.01, 0.02, 0.05, 0.1]
    rows = []
    for p in levels:
        res = entanglement_witness(shots=1000, noise=p)
        rows.append({"noise": p, "chsh_s": res["chsh_s"],
                     "violates": res["violates_classical_bound"]})
    return {"experiment": "noise_sweep", "label": CLASSICAL_LABEL, "rows": rows,
            "classical_bound": 2.0,
            "note": "S falls toward the classical bound as the depolarizing rate rises"}


def run_all(seed: int = 7) -> dict[str, Any]:
    sup = superposition(seed=seed)
    ent = entanglement_witness(seed=seed + 1)
    tel = teleportation(seed=seed + 2)
    return {"label": CLASSICAL_LABEL, "superposition": sup, "entanglement": ent,
            "teleportation": tel,
            "summary": (f"superposition p0={sup['p0']} (ideal 0.5); "
                        f"CHSH S={ent['chsh_s']} (classical bound 2.0); "
                        f"teleportation fidelity={tel['rows'][0]['mean_fidelity']} "
                        f"vs classical estimate {tel['rows'][0]['classical_estimate_fidelity']}")}
