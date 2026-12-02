"""MCP surface: flash-loan planning and gated execution."""
from __future__ import annotations

from typing import Any

from .. import flash
from ..registry import tool
from . import env


@tool("ability.flash_plan",
      "Resolve the cheapest covering flash-loan plan with enforced invariants.",
      tags=("ability", "flash", "planning"))
def ability_flash_plan(chain: str = "base", token: str = "", amount: int = 0,
                       recipient: str = "", repay_token: str = "",
                       repay_source: str = "proceeds", parent_id: str = "",
                       cross_repay: bool = False, route: list | None = None,
                       slippage_bound_bps: int = 50, max_fee_bps: int = 50,
                       verify: bool = True) -> dict[str, Any]:
    if not token or amount <= 0:
        return env("flash_plan needs token= and amount>",
                   {"ability": "ability.flash_plan", "ran": False}, ok=False,
                   warnings=["missing token or amount"])
    try:
        plan = flash.flash_plan(
            chain=chain, token=token, amount=int(amount), recipient=recipient,
            repay_token=repay_token, repay_source=repay_source,
            parent_id=parent_id or None, cross_repay=cross_repay,
            route=route or [], slippage_bound_bps=int(slippage_bound_bps),
            max_fee_bps=int(max_fee_bps), verify=bool(verify))
    except Exception as exc:  # noqa: BLE001
        return env(f"flash_plan failed: {type(exc).__name__}: {exc}"[:220],
                   {"ability": "ability.flash_plan", "ran": False}, ok=False,
                   warnings=[str(exc)[:200]])
    head = plan["legs"][0] if plan["legs"] else {}
    plan_out = {"ability": "ability.flash_plan", "ran": True, **plan}
    return env(
        f"flash plan {plan['plan_id']}: {plan['depth']} leg(s), cheapest="
        f"{head.get('provider')} @{head.get('fee_bps')}bps, "
        f"repay_required={plan['repay_required']}, passed={plan['passed']}",
        plan_out, ok=bool(plan["passed"]))


@tool("ability.flash_execute",
      "Simulate (and, behind gates, broadcast) a flash plan.",
      tags=("ability", "flash", "execution", "mutating"))
def ability_flash_execute(plan: dict | str | None = None, endpoint: str = "",
                          simulate: bool = True, broadcast: bool = False,
                          seed: str = "") -> dict[str, Any]:
    import json as _json
    if plan in (None, ""):
        return env("flash_execute needs plan=<plan object or JSON>",
                   {"ability": "ability.flash_execute", "ran": False}, ok=False,
                   warnings=["no plan supplied"])
    if isinstance(plan, str):
        try:
            plan = _json.loads(plan)
        except Exception as exc:  # noqa: BLE001
            return env(f"unreadable plan: {exc}"[:180],
                       {"ability": "ability.flash_execute", "ran": False}, ok=False,
                       warnings=["plan must be an object or JSON string"])
    res = flash.flash_execute(plan, endpoint=endpoint, simulate=simulate,
                              broadcast=broadcast, seed=seed)
    res_out = {"ability": "ability.flash_execute", "ran": True, **res}
    return env(f"flash execute {res['plan_id']}: sim={res['simulated']} "
               f"verdict={res.get('sim_verdict')} "
               f"broadcast_sent={res['broadcast']['sent']}", res_out,
               ok=bool(res.get("passed")))
