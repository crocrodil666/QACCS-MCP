"""Cirq experiment tools with chart-ready payloads."""
from __future__ import annotations

from typing import Any

from .. import quantum
from ..charts import bar_compare, chart, series
from ..registry import tool
from . import env


@tool("quantum_superposition", "H on one qubit: measured 0/1 split versus the ideal 0.5.",
      tags=("quantum",))
def quantum_superposition(shots: int = 4000, noise: float = 0.0, seed: int = 7) -> dict[str, Any]:
    result = quantum.superposition(shots=shots, noise=noise, seed=seed)
    chart_obj = bar_compare("Superposition measurement", ["|0>", "|1>"],
                            [result["p0"], 1 - result["p0"]], "probability", "measured",
                            notes=f"shots={shots}, noise={result['noise_model']}")
    return env(f"p0={result['p0']} (ideal 0.5), deviation {result['deviation']}",
               result, chart=chart_obj)


@tool("quantum_entanglement", "CHSH witness on a Bell pair; S > 2 rules out local realism.",
      tags=("quantum",))
def quantum_entanglement(shots: int = 4000, noise: float = 0.0, seed: int = 11) -> dict[str, Any]:
    result = quantum.entanglement_witness(shots=shots, noise=noise, seed=seed)
    labels = [f"({s['a']},{s['b']})" for s in result["settings"]]
    chart_obj = bar_compare("CHSH correlation terms", labels, result["correlations"],
                            "E(a,b)", "correlation",
                            notes=f"S={result['chsh_s']}, classical bound 2.0")
    return env(f"CHSH S={result['chsh_s']} (classical bound 2.0, Tsirelson "
               f"{result['tsirelson_bound']})", result, chart=chart_obj,
               ok=result["violates_classical_bound"])


@tool("quantum_teleportation", "Teleport Ry-encoded states; report reconstruction fidelity.",
      tags=("quantum",))
def quantum_teleportation(noise_levels_json: str = "[0.0,0.01,0.05]",
                          seed: int = 13) -> dict[str, Any]:
    import json as _json

    result = quantum.teleportation(noise_levels=_json.loads(noise_levels_json), seed=seed)
    labels = [str(r["noise"]) for r in result["rows"]]
    chart_obj = chart("Teleportation fidelity versus noise", labels,
                      [series("teleport fidelity", [r["mean_fidelity"] for r in result["rows"]], ""),
                       series("classical estimate", [r["classical_estimate_fidelity"]
                                                     for r in result["rows"]], "")],
                      x_label="depolarizing p", notes=result["label"])
    best = result["rows"][0]
    return env(f"fidelity {best['mean_fidelity']} at zero noise "
               f"(classical estimate {best['classical_estimate_fidelity']})",
               result, chart=chart_obj, ok=best["mean_fidelity"] > best["classical_estimate_fidelity"])


@tool("quantum_noise_sweep", "CHSH S as the depolarizing rate rises.", tags=("quantum",))
def quantum_noise_sweep(noise_levels_json: str = "[0.0,0.01,0.02,0.05]") -> dict[str, Any]:
    import json as _json

    result = quantum.noise_sweep(noise_levels=_json.loads(noise_levels_json))
    labels = [str(r["noise"]) for r in result["rows"]]
    chart_obj = bar_compare("CHSH S versus noise", labels,
                            [r["chsh_s"] for r in result["rows"]], "S", "chsh_s",
                            notes="classical bound is 2.0")
    return env(f"violations at {sum(1 for r in result['rows'] if r['violates'])} of "
               f"{len(result['rows'])} noise levels", result, chart=chart_obj)


@tool("quantum_experiment_suite", "Run superposition, entanglement and teleportation together.",
      tags=("quantum",))
def quantum_experiment_suite(seed: int = 7) -> dict[str, Any]:
    result = quantum.run_all(seed=seed)
    return env(result["summary"], result)


@tool("quantum_circuit_record", "Record encoding, gates, depth, shots and noise for one circuit.",
      tags=("quantum", "provenance"))
def quantum_circuit_record(experiment: str = "entanglement") -> dict[str, Any]:
    if experiment not in {"superposition", "entanglement", "teleportation"}:
        raise ValueError("experiment must be superposition, entanglement or teleportation")
    result = (quantum.superposition() if experiment == "superposition"
              else quantum.entanglement_witness() if experiment == "entanglement"
              else quantum.teleportation(noise_levels=[0.0]))
    keys = ("experiment", "label", "qubits", "depth", "shots", "noise_model", "encoding",
            "gates", "circuit", "runtime_ms", "seed")
    return env(f"{experiment}: {result.get('qubits')} qubit(s), depth {result.get('depth')}",
               {k: result.get(k) for k in keys})
