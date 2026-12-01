"""Smoke test for every engine module. Prints a compact JSON report."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import fusion, interop, quantum  # noqa: E402
from app.cyber import artifacts, fixtures, matrix, review, telemetry  # noqa: E402


def main() -> int:
    out = {}
    out["code_review"] = fixtures.known_answer_check()
    out["patch"] = {r: review.review_and_patch(fixtures.VULNERABLE[r], r)["risk_after"]
                    for r in ("python", "rust", "javascript")}
    out["telemetry"] = telemetry.detect_seeded_pattern()
    out["artifacts"] = artifacts.signature_benchmark()
    mx = matrix.compare(seeds=[3], noises=[0.0, 0.35])
    out["matrix"] = {"classical": mx["classical_accuracy_mean"],
                     "cirq": mx["cirq_accuracy_mean"],
                     "identical": mx["identical_row_count"]}
    labels = [0, 1] * 25
    out["fusion"] = fusion.compare_modes(labels, n_agents=3, seeds=[11])
    io = interop.interop_matrix()
    out["interop"] = {"agreement": io["agreement"], "languages_ok": io["languages_ok"],
                      "value_agreement": io["value_agreement"],
                      "raw_byte_identical": io["raw_byte_identical"]}
    out["interop_timeout"] = interop.check_timeout(2.0)
    out["interop_missing_dep"] = interop.check_dependency_failure()
    q = quantum.run_all(seed=7)
    out["quantum"] = {"p0": q["superposition"]["p0"], "chsh": q["entanglement"]["chsh_s"],
                      "teleport_fidelity": q["teleportation"]["rows"][0]["mean_fidelity"],
                      "classical_estimate": q["teleportation"]["rows"][0]["classical_estimate_fidelity"]}
    print(json.dumps(out, indent=2, default=str)[:12000])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
