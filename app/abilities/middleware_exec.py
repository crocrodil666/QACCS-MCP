"""Execute the operator IR on every target that this host can actually run.

The ability is a thin, honest wrapper around :func:`app.middleware.matrix`: it
runs the structural validator as a pre-execution gate, then reports per-target
``agreement`` as a number (the fraction of values that matched the reference) plus
the mode that produced it. ``agreement`` is only reported for a target whose
process ran; a target that could not run reports ``mode`` and no number, because
compiled-but-not-executed is not agreement.
"""
from __future__ import annotations

from typing import Any

from .. import middleware, toolchain
from . import ability

REQUIRED_TARGETS = ("c", "go", "javascript", "lua", "python", "rust", "typescript")


@ability("ability.middleware_execute", "Execute the 7-target IR", 48,
         requires=("rustc", "cargo", "go", "lua5.4", "node", "clang"), chain="middleware")
def middleware_execute(ir: dict[str, Any] | None = None,
                       values: list[float] | None = None, timeout: int = 60
                       ) -> dict[str, Any]:
    """Compile, validate and execute the IR on all seven middleware targets."""
    run = middleware.matrix(ir or middleware.standard_ir(), values, timeout=timeout)
    rows = run["rows"]
    numbers = [row["agreement"] for row in rows if isinstance(row["agreement"], (int, float))]
    agreement = round(sum(numbers) / len(numbers), 6) if numbers else None
    executed = [row["language"] for row in rows if row["mode"] == "executed"]
    agreeing = [row["language"] for row in rows if row["agreement"] == 1.0]
    return {
        "ir": run["ir"], "values": run["values"], "reference": run["reference"],
        "rows": rows, "agreement": agreement, "executed": executed, "agreeing": agreeing,
        "targets": list(REQUIRED_TARGETS), "target_count": len(rows),
        "all_executed": len(executed) == len(rows),
        "all_agree": len(agreeing) == len(rows),
        "gate": {"structural": all(row["validation_ok"] for row in rows),
                 "pre_execution": True},
        "toolchain": {name: {"version": toolchain.probe(name)["version"],
                             "available": toolchain.probe(name)["available"]}
                      for name in ("rustc", "cargo", "go", "lua", "node", "clang", "tsx")},
        "passed": len(agreeing) == len(rows) and len(executed) == len(rows),
        "note": ("agreement is the mean fraction of values each executed target reproduced; "
                 "a target that did not run contributes no number"),
    }
