"""Run the full doctrine record and write it to evidence/doctrine_run.json.

Three suites, all deterministic:

* the 20 verified cycles (cycles 1-20, recorded verdicts),
* the 20 chartered fusion abilities (cycles 21-40, executed here),
* the 20 cryptographic experiment cycles (executed here),
* the cross-language middleware matrix (generated, validated, executed where possible).

Usage:
    python scripts/doctrine_cycles.py
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import crypto_cycles, doctrine, fusion_abilities, middleware  # noqa: E402

OUT = ROOT / "evidence" / "doctrine_run.json"


def main() -> int:
    started = time.perf_counter()
    verified = [dict(row) for row in doctrine.VERIFIED_CYCLES]
    abilities = fusion_abilities.run_all()
    crypto = crypto_cycles.run_all()
    interop = middleware.matrix()

    print(f"verified cycles 1-{doctrine.CYCLES_VERIFIED}: "
          f"{sum(1 for row in verified if row['result'] == 'PASS')}/{len(verified)} PASS")
    print(f"fusion abilities 21-40: {abilities['summary']}")
    for row in abilities["rows"]:
        mark = "PASS" if row["passed"] else "FAIL"
        print(f"  {row['cycle']:>3} {mark} {row['name']}")
    print(f"cryptographic cycles 1-20: {crypto['summary']}")
    for row in crypto["rows"]:
        mark = "PASS" if row["passed"] else "FAIL"
        print(f"  {row['cycle']:>3} {mark} {row['name']}: {row['metric']}={row['value']} "
              f"{row['comparator']} {row['threshold']}")
    print(f"middleware: {interop['summary']}")
    for row in interop["rows"]:
        print(f"  {row['language']:>11} {row['mode']:<12} agreement={row['agreement']}")

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "doctrine_version": doctrine.DOCTRINE_VERSION,
        "runtime_seconds": round(time.perf_counter() - started, 3),
        "verified_cycles": verified,
        "fusion_abilities": abilities,
        "crypto_cycles": crypto,
        "middleware": interop,
        "verdict": {
            "verified_cycles_pass": all(row["result"] == "PASS" for row in verified),
            "abilities_pass": abilities["all_passed"],
            "crypto_cycles_pass": crypto["all_passed"],
            "middleware_agreement": len(interop["agreement"]),
            "middleware_targets": len(interop["rows"]),
        },
    }
    OUT.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    print(f"report written to {OUT}")
    ok = (payload["verdict"]["verified_cycles_pass"] and payload["verdict"]["abilities_pass"]
          and payload["verdict"]["crypto_cycles_pass"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
