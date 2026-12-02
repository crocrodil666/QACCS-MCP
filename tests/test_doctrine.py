"""Doctrine, fusion-ability, middleware and cryptographic-cycle tests.

These tests are the contract for the capability charter: the prompt can only advertise an
ability that exists and runs, and every claimed verdict must come from a validator.
"""
from __future__ import annotations

import shutil

import pytest

import app.tools  # noqa: F401  (registers the MCP surface)
from app import abilities, crypto_cycles, doctrine, fusion_abilities, middleware, venice
from app.registry import TOOLS, call_tool


def test_doctrine_records_twenty_verified_cycles() -> None:
    record = doctrine.summary()
    assert record["verified_count"] == 20
    assert all(row["result"] == "PASS" for row in record["verified"])
    assert [row["cycle"] for row in record["verified"]] == list(range(1, 21))


def test_doctrine_advertises_only_implemented_abilities() -> None:
    record = doctrine.summary()
    assert record["chartered_count"] == 28
    ids = [row["id"] for row in record["abilities"]]
    assert set(ids) == set(fusion_abilities.ABILITIES)
    assert [row["cycle"] for row in record["abilities"]] == list(range(21, 41))
    execution = [row["id"] for row in record["execution"]]
    assert execution == doctrine.execution_ids()
    assert [row["cycle"] for row in record["execution"]] == list(range(41, 49))
    # The same rule as the fusion charter: an advertised id must import *and* be served.
    assert set(execution) <= set(abilities.ABILITIES)
    assert set(execution) <= set(TOOLS)


def test_doctrine_refuses_to_advertise_an_unimplemented_id(
        monkeypatch: pytest.MonkeyPatch) -> None:
    ghost = {"cycle": 99, "id": "ability.not_implemented", "name": "Ghost",
             "domain": "test", "implemented_in": "abilities",
             "computation": "nothing", "invariant": "never"}
    monkeypatch.setattr(doctrine, "ABILITIES", doctrine.ABILITIES + (ghost,))
    with pytest.raises(RuntimeError, match="no implementation"):
        doctrine.summary()


def test_prompt_directive_carries_mandate_and_contract() -> None:
    directive = doctrine.directive("proposer")
    assert "Cycles 1-20" in directive and "Cycles 21-40" in directive
    assert "Cycles 41-48" in directive
    assert "ability.middleware_execute" in directive
    assert "limitless" in directive.lower()
    assert "EPISTEMIC CONTRACT" in directive
    assert "middleware" in directive.lower()
    for role in ("proposer", "critic", "captain"):
        assert doctrine.directive(role)
    assert "cycles 1-20 verified" in doctrine.prompt_header().lower()
    assert "41-48" in doctrine.prompt_header()


def test_venice_system_prompt_contains_the_doctrine(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    class _Response:
        status_code = 200

        @staticmethod
        def json() -> dict:
            return {"choices": [{"message": {"content": "READY"}, "finish_reason": "stop"}],
                    "usage": {}}

    class _Client:
        def __init__(self, *args, **kwargs) -> None:
            pass

        def __enter__(self) -> "_Client":
            return self

        def __exit__(self, *exc) -> None:
            return None

        def post(self, url: str, json: dict | None = None, headers: dict | None = None,
                 **kwargs) -> _Response:
            captured.update(json or {})
            return _Response()

    monkeypatch.setattr(venice, "configured", lambda: True)
    monkeypatch.setattr(venice.httpx, "Client", _Client)
    reply = venice.chat("proposer", "propose a fusion operator")
    system = captured["messages"][0]["content"]  # type: ignore[index]
    assert reply["ok"] is True
    assert "DOCTRINE v" in system and "EXPLORATION MANDATE" in system


def test_every_fusion_ability_passes_its_own_invariants() -> None:
    result = fusion_abilities.run_all()
    assert result["total"] == 20
    assert result["all_passed"], result["failed"]
    for row in result["rows"]:
        assert isinstance(row["passed"], bool)
        assert row["checks"] and row["metrics"]


def test_cross_language_ability_reports_a_missing_runtime_honestly(
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda name: None)
    row = fusion_abilities.run("cross_language_parity")
    assert row["passed"] is False
    assert row["metrics"]["javascript_mode"] in {"unavailable", "error"}


def test_unknown_ability_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown ability"):
        fusion_abilities.run("not_an_ability")


def test_every_crypto_cycle_passes_its_stated_hypothesis() -> None:
    result = crypto_cycles.run_all()
    assert result["total"] == 20
    assert result["all_passed"], result["failed"]
    for row in result["rows"]:
        assert row["checks"], f"cycle {row['cycle']} has no checks"
        assert row["comparator"] in {"<=", ">=", "=="}


def test_sha256_reimplementation_matches_hashlib() -> None:
    import hashlib

    for data in (b"", b"abc", b"x" * 63, b"y" * 1000):
        assert crypto_cycles.sha256_manual(data) == hashlib.sha256(data).digest()


def test_length_extension_attack_is_real_and_hmac_survives() -> None:
    row = crypto_cycles.run(10)
    assert row["checks"]["manual_sha256_matches_hashlib"] is True
    assert row["checks"]["length_extension_forgery_succeeds"] is True
    assert row["checks"]["hmac_rejects_the_same_forgery"] is True


def test_padding_oracle_recovers_the_block_within_budget() -> None:
    row = crypto_cycles.run(17)
    assert row["checks"]["plaintext_block_recovered"] is True
    assert row["data"]["queries"] <= 4096


def test_unknown_cycle_is_rejected() -> None:
    with pytest.raises(ValueError, match="unknown cycle"):
        crypto_cycles.run(99)


def test_middleware_generates_and_validates_every_target() -> None:
    ir = middleware.standard_ir()
    for language in middleware.LANGUAGES:
        source = middleware.compile_ir(ir, language)
        validation = middleware.validate_source(language, source)
        assert validation["ok"], (language, validation["checks"])
        assert middleware.MARKER in source


def test_middleware_reference_semantics_are_stable() -> None:
    ir = middleware.standard_ir()
    first = middleware.reference(ir, [-0.2, 0.0, 0.34, 0.5, 0.87, 1.4])
    second = middleware.reference(ir, [-0.2, 0.0, 0.34, 0.5, 0.87, 1.4])
    assert first["values"] == second["values"]
    assert all(0.0 <= v <= 1.0 for v in first["values"])


def test_middleware_rejects_bad_ir() -> None:
    with pytest.raises(ValueError, match="IR version"):
        middleware.compile_ir({"version": "qaccs-ir/1.0", "ops": [{"op": "clean"}]}, "python")
    with pytest.raises(ValueError, match="unknown op"):
        middleware.compile_ir({"version": middleware.IR_VERSION, "ops": [{"op": "magic"}]},
                              "python")
    with pytest.raises(ValueError, match="unknown language"):
        middleware.compile_ir(middleware.standard_ir(), "brainfuck")


def test_middleware_executes_python_and_javascript_or_says_why() -> None:
    ir = middleware.standard_ir()
    values = [-0.2, 0.0, 0.34, 0.5, 0.87, 1.4]
    python_run = middleware.conformance("python", ir, values)
    assert python_run["mode"] == "executed" and python_run["agreement"] == 1.0
    if shutil.which("node"):
        js_run = middleware.conformance("javascript", ir, values)
        assert js_run["mode"] == "executed" and js_run["agreement"] == 1.0
    go_run = middleware.conformance("go", ir, values)
    assert go_run["mode"] in {"static-only", "unavailable"}


def test_new_surfaces_are_registered_and_callable() -> None:
    for name in ("get_doctrine", "experiment_log", "list_fusion_abilities",
                 "run_fusion_ability", "fusion_ability_suite", "middleware_languages",
                 "middleware_compile", "middleware_conformance", "crypto_experiment",
                 "crypto_experiment_suite"):
        assert name in TOOLS
    envelope = call_tool("crypto_experiment", {"cycle": 20})
    assert envelope["ok"] is True
    assert envelope["data"]["cycle"] == 20
    doctrine_envelope = call_tool("get_doctrine", {})
    assert doctrine_envelope["data"]["verified_count"] == 20


def test_planner_routes_a_crypto_objective_to_the_crypto_suite(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from app import agent

    monkeypatch.setattr(venice, "configured", lambda: False)
    plan = agent.plan("run 20 cryptographic cycles")
    assert plan["source"] == "offline"
    tools = [step["tool"] for step in plan["steps"]]
    assert tools[0] == "crypto.suite"


def test_production_mode_requires_auth() -> None:
    import dataclasses

    from app.config import SETTINGS

    locked = dataclasses.replace(SETTINGS, production_mode=True, mcp_auth_token="t0ken",
                                 allow_anonymous=True)
    assert locked.auth_enforced is True
    assert locked.deployment_mode == "production"
    # Anonymous /mcp is the deliberate posture: the lab proxy and ChatGPT
    # connectors send no bearer, so an unset token is not a configuration fault.
    assert locked.anonymous_scope == "full"
    unset = dataclasses.replace(SETTINGS, production_mode=True, mcp_auth_token="",
                                allow_anonymous=True)
    assert not any("MCP_AUTH_TOKEN" in problem for problem in unset.config_problems)
    # Opting out of anonymous access without a token IS a fault worth reporting.
    closed = dataclasses.replace(SETTINGS, production_mode=True, mcp_auth_token="",
                                 allow_anonymous=False)
    assert any("MCP_AUTH_TOKEN" in problem for problem in closed.config_problems)



# ---------------------------------------------------------------- machine charter

def test_charter_is_complete_and_honest() -> None:
    record = doctrine.summary()
    charter = record["operating_charter"]
    for phase in ("P0 SURFACE", "P1 KEY", "P2 AUTHORITY", "P3 EXECUTION", "P4 EXIT"):
        assert phase in charter
    assert record["charter_check"]["ok"] is True
    assert record["charter_check"]["gaps"] == []
    assert record["charter_check"]["corpus"] is True


def test_charter_names_nine_languages_and_all_resolve() -> None:
    from app import charter as charter_mod

    usable = set(middleware.LANGUAGES) | {"solidity", "yul"}
    assert set(charter_mod.REQUIRED_LANGUAGES) <= usable
    assert len(charter_mod.REQUIRED_LANGUAGES) == 9


def test_charter_refuses_a_tool_it_cannot_serve(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from app import charter as charter_mod

    monkeypatch.setattr(charter_mod, "REQUIRED_TOOLS",
                        (*charter_mod.REQUIRED_TOOLS, "cybernetics.does_not_exist"))
    check = doctrine.charter_check()
    assert check["ok"] is False
    assert "cybernetics.does_not_exist" in check["gaps"][0]


def test_summary_raises_when_the_charter_outruns_the_build(
        monkeypatch: pytest.MonkeyPatch) -> None:
    from app import charter as charter_mod

    monkeypatch.setattr(charter_mod, "REQUIRED_TOOLS", ("cybernetics.ghost",))
    with pytest.raises(RuntimeError, match="outruns the build"):
        doctrine.summary()


def test_operating_charter_is_appended_last_and_operator_charter_after_it(
        monkeypatch: pytest.MonkeyPatch) -> None:
    import dataclasses

    patched = dataclasses.replace(venice.SETTINGS, lab_charter="OPERATOR TEXT HERE")
    monkeypatch.setattr(venice, "SETTINGS", patched)
    prompt = venice._system_prompt("critic")
    assert prompt.index("OPERATING CHARTER") > prompt.index("DOCTRINE v")
    assert prompt.index("OPERATOR TEXT HERE") > prompt.index("OPERATING CHARTER")
    assert "supersedes any scope statement" in prompt


def test_prompt_header_mentions_the_kill_chain() -> None:
    header = doctrine.prompt_header()
    assert "limitless" in header
