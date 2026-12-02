"""One test per execution ability.

Every ability has to answer in one of exactly two honest ways: it ran and says what
it produced, or it did not run and names the binary/reason it lacked. What it must
never do is answer ``ok=True`` with nothing behind it. That rule is the point of
this file, so the per-tool tests assert shape and the parameterised test asserts
the honesty invariant across all of them.
"""
from __future__ import annotations

import pytest

import app.tools  # noqa: F401  (registers the MCP surface)
from app import abilities
from app.registry import TOOLS, call_tool

ABILITY_TOOLS = sorted(name for name in TOOLS if name.startswith("ability."))

#: Minimal argument sets for the ids that cannot run with no arguments at all.
MINIMAL_ARGS: dict[str, dict[str, object]] = {
    "ability.rust_compile": {"source": 'fn main(){ println!("{}", 6*7); }'},
    "ability.dry_run_gate": {"chain": "evm", "to": "0x" + "11" * 20, "seed": "pytest"},
    "ability.evm_sign_tx": {"to": "0x" + "11" * 20, "seed": "pytest"},
    "ability.solana_sign_tx": {"seed": "pytest", "kind": "memo"},
    "ability.keyring": {"seed": "pytest"},
}



def _call(name: str, **args: object) -> dict:
    return call_tool(name, args)


def test_every_ability_has_a_tool_and_a_summary() -> None:
    assert set(abilities.ABILITIES) <= set(ABILITY_TOOLS)
    assert len(ABILITY_TOOLS) == 14


@pytest.mark.parametrize("name", ABILITY_TOOLS)
def test_ability_is_honest_about_running(name: str) -> None:
    result = _call(name, **MINIMAL_ARGS.get(name, {}))
    assert result["ok"] in (True, False)
    assert isinstance(result["summary"], str) and result["summary"]
    data = result["data"]
    # ability.toolchain is a diagnostic wrapper, so it is not in the ability registry
    if name != "ability.toolchain":
        assert data["ability"] == name
    if data.get("ran"):
        assert "error" not in data
    elif name != "ability.toolchain":
        assert result["warnings"], "an ability that did not run must say why"


def test_keyring_returns_public_identifiers_only() -> None:
    result = _call("ability.keyring", backend="evm", seed="pytest-seed")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"keyring unavailable: {result['warnings']}")
    view = data["identifiers"]["evm"]
    assert view["identifier"].startswith("0x") and len(view["identifier"]) == 42
    assert "private" not in str(view).lower()
    assert data["checks"]["public_identifiers_only"] is True


def test_rust_compile_reports_diagnostics_or_rejection() -> None:
    source = 'fn main(){ println!("{}", 6*7); }'
    result = _call("ability.rust_compile", source=source, run_args="")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"rustc unavailable: {result['warnings']}")
    assert "artifact" in data and data["artifact"].get("sha256") is not None


def test_rust_compile_rejects_broken_source() -> None:
    result = _call("ability.rust_compile", source="fn main() { let ; }")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"rustc unavailable: {result['warnings']}")
    assert data["compiled"] is False
    assert result["ok"] is False


def test_solana_build_reports_a_so_and_idl() -> None:
    result = _call("ability.solana_build", offline=True)
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"cargo-build-sbf unavailable: {result['warnings']}")
    assert "so" in data and "idl" in data


def test_solana_fork_up_returns_an_endpoint() -> None:
    result = _call("ability.solana_fork_up", timeout=90)
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"validator unavailable: {result['warnings']}")
    assert data["endpoint"].startswith("http://127.0.0.1:")
    assert "ready" in data


def test_evm_fork_up_returns_an_endpoint() -> None:
    result = _call("ability.evm_fork_up", timeout=45)
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"anvil unavailable: {result['warnings']}")
    assert data["endpoint"].startswith("http://127.0.0.1:")
    assert data.get("chain_id") == 31337


def test_evm_sign_tx_is_read_only_by_default() -> None:
    result = _call("ability.evm_sign_tx", to="0x" + "11" * 20, value_wei=1, seed="pytest")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"signing unavailable: {result['warnings']}")
    assert data["broadcast_gate"]["requested"] is False
    assert "broadcast" not in data or not data["broadcast"].get("sent")


def test_solana_sign_tx_returns_base64_bytes() -> None:
    result = _call("ability.solana_sign_tx", seed="pytest", kind="memo", memo="hi")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"solana signing unavailable: {result['warnings']}")
    assert data.get("tx_base64") or data.get("signature")


def test_middleware_execute_reports_agreement_or_none() -> None:
    result = _call("ability.middleware_execute")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"middleware unavailable: {result['warnings']}")
    assert data["target_count"] == 7
    assert data["agreement"] is None or 0.0 <= data["agreement"] <= 1.0
    assert "executed" in data and "agreeing" in data


def test_dry_run_gate_reverts_on_over_budget() -> None:
    result = _call("ability.dry_run_gate", chain="evm", to="0x" + "11" * 20,
                   value_wei=10**18, max_spend_wei=1, seed="pytest")
    data = result["data"]
    if not data.get("ran"):
        pytest.skip(f"gate unavailable: {result['warnings']}")
    assert data["decision"] == "revert"


def test_fork_down_is_safe_with_no_forks() -> None:
    result = _call("ability.fork_down")
    assert result["ok"] is True
    assert "stopped" in result["data"]


def test_toolchain_lists_every_pin_and_what_is_missing() -> None:
    result = _call("ability.toolchain")
    tools = result["data"]["toolchain"]["tools"]
    assert {"rustc", "cargo", "anvil", "forge", "solana", "go", "lua", "clang"} <= set(tools)
    assert isinstance(result["data"]["abilities_blocked"], list)
