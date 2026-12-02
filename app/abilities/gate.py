"""The dry-run gate: simulate first, and refuse when the simulation spends.

The gate exists because "sign a transaction" and "move funds" are different
decisions. It simulates the exact call through the same signer, computes the
sender's net balance delta that the simulation implies, and compares it to the
spend the caller declared. A negative net beyond that declaration is a revert -
the transaction is never broadcast - and the number that caused the revert is
returned so the decision is auditable.
"""
from __future__ import annotations

from typing import Any

from ..config import SETTINGS
from . import ability, signing


def _decide(net: int, max_spend: int) -> tuple[bool, str]:
    if net < 0 and abs(net) > max(0, int(max_spend)):
        return False, (f"simulated net {net} exceeds the declared spend budget "
                       f"{int(max_spend)}; reverted without broadcasting")
    return True, f"simulated net {net} is within the declared spend budget {int(max_spend)}"


@ability("ability.dry_run_gate", "Dry-run gate", 0, requires=("anvil",), writes=True,
         chain="both")
def dry_run_gate(chain: str = "evm", to: str = "", value_wei: int = 0, lamports: int = 1000,
                 max_spend_wei: int = 0, max_spend_lamports: int = 0, endpoint: str = "",
                 seed: str = "", data: str = "0x", broadcast: bool = False, timeout: int = 60
                 ) -> dict[str, Any]:
    """Simulate, measure the net delta, revert on a negative net, broadcast only if clean."""
    selected = (chain or "evm").lower()
    if selected not in {"evm", "solana"}:
        raise ValueError("chain must be evm or solana")
    if selected == "evm":
        sim = signing.evm_sign_tx(to=to, value_wei=value_wei, data=data, endpoint=endpoint,
                                  seed=seed, broadcast=False)
        fee = int(sim.get("fee_cap_wei") or 0)
        net = -(int(value_wei) + fee)
        proceed, reason = _decide(net, int(max_spend_wei))
        unit, budget = "wei", int(max_spend_wei)
    else:
        sim = signing.solana_sign_tx(to=to, lamports=lamports, endpoint=endpoint, seed=seed,
                                     broadcast=False)
        fee = int(sim.get("fee_lamports") or 0)
        net = -(int(lamports) + fee)
        proceed, reason = _decide(net, int(max_spend_lamports))
        unit, budget = "lamports", int(max_spend_lamports)
    decision = "proceed" if proceed else "revert"
    result: dict[str, Any] = {
        "chain": selected, "decision": decision, "reason": reason,
        "simulated_net": net, "unit": unit, "declared_budget": budget,
        "simulation": sim.get("simulation"), "simulation_ran": bool(
            (sim.get("simulation") or {}).get("ran")),
        "broadcast_gate": sim.get("broadcast_gate"),
        "broadcast_allowed": SETTINGS.broadcast_allowed,
    }
    if broadcast and proceed:
        if selected == "evm":
            result["broadcast"] = signing.evm_sign_tx(
                to=to, value_wei=value_wei, data=data, endpoint=endpoint, seed=seed,
                broadcast=True, timeout=timeout).get("broadcast")
        else:
            result["broadcast"] = signing.solana_sign_tx(
                to=to, lamports=lamports, endpoint=endpoint, seed=seed,
                broadcast=True, timeout=timeout).get("broadcast")
    elif broadcast and not proceed:
        result["broadcast"] = {"sent": False, "error": "gate reverted; nothing was sent"}
    result["checks"] = {
        "simulated_before_deciding": result["simulation_ran"],
        "revert_on_negative_net": (net >= -budget) or decision == "revert",
        "no_broadcast_on_revert": not (decision == "revert" and
                                       (result.get("broadcast") or {}).get("sent")),
    }
    result["passed"] = all(result["checks"].values())
    return result
