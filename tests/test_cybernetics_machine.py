"""The P1 key scan and P4 exit planning, plus the target triage gate.

P1 is the money phase, so the tests pin the one behaviour that matters: a found key
must come back with the address it controls, and a clean string must stay quiet.
"""
from __future__ import annotations

import app.tools  # noqa: F401  (registers the MCP surface)
from app import cybernetics
from app.registry import call_tool

#: A published test key and its address; the scan has to derive the second from the first.
KNOWN_KEY = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
KNOWN_ADDRESS = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23"


# ------------------------------------------------------------------ P1
def test_secret_scan_derives_the_controlled_address() -> None:
    result = cybernetics.secret_scan(f"PRIVATE_KEY={KNOWN_KEY}")
    key = next(f for f in result["findings"] if f["kind"] == "evm_private_key")
    assert key["controls_address"] == KNOWN_ADDRESS
    assert key["severity"] == "critical"
    assert result["derivable"] == 1


def test_secret_scan_keeps_the_variable_name() -> None:
    result = cybernetics.secret_scan(f"PRIVATE_KEY={KNOWN_KEY}")
    assert any(f["name"] == "PRIVATE_KEY" for f in result["findings"])


def test_secret_scan_flags_client_exposed_prefixes() -> None:
    result = cybernetics.secret_scan(f"NEXT_PUBLIC_DEPLOYER_KEY={KNOWN_KEY}")
    assert "NEXT_PUBLIC_DEPLOYER_KEY" in result["client_exposed"]


def test_secret_scan_is_quiet_on_clean_text() -> None:
    result = cybernetics.secret_scan("nothing to see, just prose about a contract")
    assert result["count"] == 0 and result["derivable"] == 0


def test_secret_scan_finds_a_token_and_a_jwt() -> None:
    text = ("RENDER=rnd_abcdefghijklmnop1234 "
            "AUTH=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop")
    kinds = {f["kind"] for f in cybernetics.secret_scan(text)["findings"]}
    assert {"render_key", "jwt"} <= kinds


def test_secret_scan_tool_reports_counts() -> None:
    result = call_tool("cybernetics.secret_scan", {"text": f"SECRET={KNOWN_KEY}",
                                                  "context": "bundle.js"})
    assert result["ok"] is True
    assert result["data"]["lane"] == "P1"
    assert result["data"]["derivable"] == 1


# ------------------------------------------------------------------ triage
def test_triage_starts_on_an_eoa_admin_with_live_deposits() -> None:
    out = cybernetics.target_triage("bridge", tvl_usd=45_000_000, verifiers=2,
                                    admin_is_eoa=True)
    assert out["shaped_for_1m"] is True
    assert out["decision"] == "start at P0"


def test_triage_refuses_a_small_token_pool() -> None:
    out = cybernetics.target_triage("token pool", tvl_usd=900_000, verifiers=9)
    assert out["shaped_for_1m"] is False
    assert "do not start" in out["decision"]


def test_triage_tool_reports_a_score() -> None:
    result = call_tool("cybernetics.target_triage",
                       {"target_class": "keeper key", "admin_is_eoa": True})
    assert "score" in result["data"]


# ------------------------------------------------------------------ P4
def test_freeze_exposure_splits_stables_from_native() -> None:
    out = cybernetics.freeze_exposure({"USDC": 700_000.0, "ETH": 300_000.0})
    assert out["freezable"] == {"USDC": 700_000.0}
    assert out["native"] == {"ETH": 300_000.0}
    assert out["risk"] == "high"


def test_freeze_exposure_is_low_with_no_stables() -> None:
    assert cybernetics.freeze_exposure({"ETH": 1.0})["risk"] == "low"


def test_exit_plan_puts_freezable_first() -> None:
    plan = cybernetics.exit_plan({"USDC": 5.0, "SOL": 5.0}, fresh_eoa=True)
    assert plan["steps"][0]["assets"] == ["USDC"]
    assert plan["steps"][1]["assets"] == ["SOL"]
    assert plan["warning"] == ""


def test_exit_plan_warns_without_a_fresh_eoa() -> None:
    plan = cybernetics.exit_plan({"ETH": 1.0}, fresh_eoa=False)
    assert plan["operator_wallet_reused"] is True
    assert "burned" in plan["warning"]


def test_exit_plan_tool_returns_steps() -> None:
    result = call_tool("cybernetics.exit_plan", {"holdings": {"USDT": 10.0}})
    assert result["ok"] is True
    assert result["data"]["lane"] == "P4"
    assert len(result["data"]["steps"]) >= 3
