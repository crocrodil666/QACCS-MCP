"""Flash-engine invariant and resolver tests (offline, deterministic)."""
import pytest

from app import flash


def test_cheapest_first_on_base():
    legs = flash.resolve_cheapest("base", "0x" + "ab" * 20, 10**6, verify=False)
    assert legs[0].fee_bps == 0  # morpho / balancer before aave
    plan = flash.FlashPlan(plan_id="t", legs=legs)
    plan.check_invariants()
    assert plan.passed


def test_invariant_breach_named_not_swallowed():
    bad = flash.Leg(provider="aave-v3", chain="base", token="0x" + "ab" * 20,
                    amount=1000, fee_bps=5, fee_amount=10**12, recipient="",
                    repay_token="0x" + "ab" * 20, repay_source="internal",
                    max_fee_ok=False)
    plan = flash.FlashPlan(plan_id="t", legs=[bad]).check_invariants()
    assert not plan.passed
    assert any("fee" in v for v in plan.violations)


def test_cross_repay_requires_route_and_bound():
    lg = flash.Leg(provider="kamino", chain="solana", token="M1" + "0" * 42,
                   amount=5, fee_bps=5, fee_amount=0, recipient="",
                   repay_token="M2" + "0" * 42, repay_source="proceeds",
                   cross_repay=True, route=[], slippage_bound_bps=0)
    plan = flash.FlashPlan(plan_id="t", legs=[lg]).check_invariants()
    assert not plan.passed
    assert any("route" in v for v in plan.violations)
    assert any("slippage" in v for v in plan.violations)


def test_nested_depth_two_zero_residual():
    p1 = flash.flash_plan("base", "0x" + "11" * 20, 1_000_000, verify=False)
    p2 = flash.flash_plan("base", "0x" + "22" * 20, 500_000,
                          parent_id=p1["plan_id"], verify=False)
    stacked = flash.flash_nested([p1, p2])
    assert stacked["depth"] == 2
    assert stacked["nested_zero_residual"] is True
    assert stacked["legs"][0]["parent_id"] is None
    assert stacked["legs"][-1]["parent_id"] == p1["plan_id"]


def test_depth_cap_enforced():
    plans = [flash.flash_plan("base", "0x" + f"{i:02x}" * 20, 100, verify=False)
             for i in range(5)]
    stacked = flash.flash_nested(plans)
    assert not stacked["passed"]
    assert any("depth" in v for v in stacked["violations"])


def test_solana_legs_rank_solend_before_kamino():
    legs = flash.resolve_cheapest("solana", "So" + "1" * 41, 10**6, verify=False)
    assert legs[0].provider == "solend"  # 3bps beats kamino 5, port 9


def test_flash_execute_gates_broadcast():
    plan = flash.flash_plan("base", "0x" + "11" * 20, 1, verify=False)
    res = flash.flash_execute(plan, broadcast=True)
    assert res["broadcast"]["sent"] is False
    assert res["plan_invariants"]["passed"] is True


def test_no_provider_over_fee_cap_raises():
    with pytest.raises(ValueError):
        flash.resolve_cheapest("solana", "S" + "0" * 43, 1000, max_fee_bps=1,
                               verify=False)
