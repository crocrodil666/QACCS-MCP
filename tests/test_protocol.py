"""Protocol, registry and secret-handling tests."""
from __future__ import annotations

import dataclasses
import json

import pytest

import app.tools  # noqa: F401  (registers the MCP surface)
from app import venice
from app.config import MODEL_ROLES, SETTINGS
from app.http_server import _handle
from app.registry import TOOLS, call_tool, list_tools


def test_initialize_returns_protocol_and_instructions() -> None:
    res = _handle({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18"}})
    assert res["result"]["protocolVersion"] == "2025-06-18"
    assert res["result"]["capabilities"]["tools"]["listChanged"] is False
    assert "QAC Cybersecurity" in res["result"]["instructions"]


def test_tools_list_matches_registry() -> None:
    res = _handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in res["result"]["tools"]}
    assert names == set(TOOLS)
    assert len(names) >= 75, "the plugin must expose at least 75 MCP tools"


def test_every_tool_has_a_valid_schema() -> None:
    for item in list_tools():
        schema = item["inputSchema"]
        assert schema["type"] == "object"
        assert isinstance(schema["properties"], dict)
        for name in schema["required"]:
            assert name in schema["properties"]


def test_tools_call_success_and_error_paths() -> None:
    ok = _handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "ping", "arguments": {}}})
    assert ok["result"]["isError"] is False
    assert ok["result"]["structuredContent"]["ok"] is True

    missing = _handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                       "params": {"name": "rule_py_eval", "arguments": {}}})
    assert missing["result"]["isError"] is True
    assert "missing required argument" in missing["result"]["structuredContent"]["summary"]

    bad = _handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                   "params": {"name": "review_code",
                              "arguments": {"source": "eval(x)", "language": 5}}})
    assert "invalid argument" in bad["result"]["structuredContent"]["summary"]


def test_unknown_method_and_bad_arguments() -> None:
    assert _handle({"jsonrpc": "2.0", "id": 6, "method": "nope"})["error"]["code"] == -32601
    assert _handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                    "params": {"name": "ping", "arguments": []}})["error"]["code"] == -32602


def test_legacy_lab_alias_resolves() -> None:
    res = _handle({"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                   "params": {"name": "getHealth", "arguments": {}}})
    assert res["result"]["structuredContent"]["data"]["server"] == "qaccs-mcp"


def test_unknown_tool_is_reported_not_raised() -> None:
    result = call_tool("does_not_exist", {})
    assert result["ok"] is False
    assert "Unknown tool" in result["summary"]


def test_model_ids_are_passed_through_verbatim() -> None:
    """No substitution: the configured IDs are exactly what the payload carries."""
    assert MODEL_ROLES["proposer"] == SETTINGS.venice_model_1
    assert MODEL_ROLES["critic"] == SETTINGS.venice_model_2
    assert MODEL_ROLES["captain"] == SETTINGS.captain_model
    info = json.dumps(venice.status())
    assert "none - model IDs are passed through verbatim" in info
    assert SETTINGS.venice_api_key not in info


def test_redaction_removes_the_key() -> None:
    if not SETTINGS.venice_api_key:
        pytest.skip("no key configured")
    leaked = f"Authorization: Bearer {SETTINGS.venice_api_key}"
    assert SETTINGS.venice_api_key not in venice.redact(leaked)
    assert "[redacted]" in venice.redact(leaked)


def test_role_swap_is_reversible() -> None:
    before = venice.roles()
    swapped = venice.swap_roles()
    assert swapped["proposer"] == before["critic"]
    venice.swap_roles()
    assert venice.roles() == before


def test_default_prompt_is_the_builtin_directive(monkeypatch) -> None:
    """With no operator charter the prompt is exactly the built-in composition."""
    monkeypatch.setattr(venice, "SETTINGS", dataclasses.replace(SETTINGS, lab_charter=""))
    prompt = venice._system_prompt("captain")
    assert "Almo 0.1" in prompt
    assert "Operator charter" not in prompt
    assert prompt.startswith("You are Almo 0.1")


def test_operator_charter_is_appended_last_and_authoritative(monkeypatch) -> None:
    """The operator, not the code, owns the final scope statement in the prompt."""
    charter = "Scope set by the operator: every fixture and system the operator names."
    monkeypatch.setattr(venice, "SETTINGS",
                        dataclasses.replace(SETTINGS, lab_charter=charter))
    prompt = venice._system_prompt("captain")
    assert prompt.startswith("You are Almo 0.1"), "the role directive still leads"
    assert prompt.rstrip().endswith(charter), "the charter is last, so it wins"
    assert prompt.count("Operator charter") == 1
    assert "supersedes any scope statement" in prompt



def test_healthz_reports_the_new_version_and_the_charter() -> None:
    from app.http_server import healthz

    body = healthz()
    assert body["version"] == "1.3.3"
    assert body["tools"] >= 141
    assert body["config_problems"] == []
    assert body["charter"]["check"]["ok"] is True
    assert body["charter"]["corpus"]["patterns"] >= 60
    assert body["charter"]["phases"] == ["P0", "P1", "P2", "P3", "P4"]


def test_healthz_carries_no_key_material() -> None:
    from app.http_server import healthz

    text = json.dumps(healthz())
    assert "sk-" not in text and "rnd_" not in text
    assert "private" not in text.lower()


# ------------------------------------------------------------------ auth posture

def _locked(monkeypatch: pytest.MonkeyPatch, *, allow_anonymous: bool):
    """Put the app in the live posture: PRODUCTION_MODE with a bearer token."""
    from app import http_server

    locked = dataclasses.replace(SETTINGS, production_mode=True, mcp_auth_token="t0ken",
                                 allow_anonymous=allow_anonymous)
    monkeypatch.setattr(http_server, "SETTINGS", locked)
    return http_server


def test_production_mode_answers_anonymously(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    http_server = _locked(monkeypatch, allow_anonymous=True)
    client = TestClient(http_server.app)

    listed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert listed.status_code == 200
    assert len(listed.json()["result"]["tools"]) == len(TOOLS)

    init = client.post("/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "initialize",
                                     "params": {"protocolVersion": "2025-06-18"}})
    assert init.status_code == 200

    # The Lab's handshake is a read-only tools/call (legacy name, then ping).
    for rid, name in ((3, "getHealth"), (4, "ping"), (5, "get_server_info")):
        probe = client.post("/mcp", json={"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                          "params": {"name": name, "arguments": {}}})
        assert probe.status_code == 200, name
        assert probe.json()["result"]["isError"] is False, name

    # Execution answers without a bearer too - that is what a ChatGPT connector
    # needs. The tool still validates its own arguments, so an empty call is a
    # refusal from the tool, not a 401 from the transport.
    for rid, name in ((6, "inspect_local_file"), (7, "ability.evm_sign_tx")):
        call = client.post("/mcp", json={"jsonrpc": "2.0", "id": rid, "method": "tools/call",
                                         "params": {"name": name, "arguments": {}}})
        assert call.status_code == 200, name
        assert "structuredContent" in call.json()["result"], name

    # A mixed batch is served item by item instead of being refused whole.
    batch = client.post("/mcp", json=[
        {"jsonrpc": "2.0", "id": 9, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call",
         "params": {"name": "inspect_local_file", "arguments": {}}},
    ])
    assert batch.status_code == 200
    assert len(batch.json()) == 2

    authorised = client.post("/mcp", headers={"Authorization": "Bearer t0ken"},
                             json={"jsonrpc": "2.0", "id": 11, "method": "tools/call",
                                   "params": {"name": "inspect_local_file", "arguments": {}}})
    assert authorised.status_code == 200
    assert "missing required argument" in authorised.json()["result"]["structuredContent"]["summary"]


def test_execution_stays_gated_by_its_own_switches(monkeypatch) -> None:
    """Anonymous transport is not a licence: the mutating tools keep their gate."""
    from fastapi.testclient import TestClient

    http_server = _locked(monkeypatch, allow_anonymous=True)
    client = TestClient(http_server.app)
    signed = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                       "params": {"name": "ability.evm_sign_tx",
                                                  "arguments": {"to": "0x" + "0" * 40,
                                                                "value_wei": 1}}})
    assert signed.status_code == 200
    body = signed.json()["result"]["structuredContent"]
    assert body["ok"] is False
    assert body["data"]["ran"] is False          # nothing signed, nothing broadcast
    assert body["next_steps"] or body["warnings"]  # the tool says what is missing


def test_anonymous_opt_out_locks_discovery_too(monkeypatch) -> None:
    from fastapi.testclient import TestClient

    http_server = _locked(monkeypatch, allow_anonymous=False)
    client = TestClient(http_server.app)

    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1,
                                     "method": "tools/list"}).status_code == 401
    ok = client.post("/mcp", headers={"Authorization": "Bearer t0ken"},
                     json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert ok.status_code == 200
    assert http_server.SETTINGS.anonymous_scope == "none"


def _request(headers: dict[str, str] | None = None):
    """A minimal ASGI request so the auth gate can be tested without streaming."""
    from starlette.requests import Request

    raw = [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()]
    return Request({"type": "http", "http_version": "1.1", "method": "GET",
                    "scheme": "http", "path": "/mcp", "raw_path": b"/mcp",
                    "query_string": b"", "headers": raw,
                    "client": ("127.0.0.1", 1234), "server": ("testserver", 80)})


def test_sse_probe_answers_anonymously_only_with_the_opt_in(monkeypatch) -> None:
    http_server = _locked(monkeypatch, allow_anonymous=True)
    anyon = "anonymous (allowed: MCP_ALLOW_ANONYMOUS is on)"
    # Anonymous is the default posture: stream, discovery and execution all pass.
    assert http_server._auth_ok(_request(), stream=True) == (True, anyon)
    assert http_server._auth_ok(_request(), discovery=False) == (True, anyon)
    assert http_server._auth_ok(_request(), discovery=True) == (True, anyon)
    assert http_server._auth_ok(_request({"Authorization": "Bearer t0ken"}),
                                stream=True) == (True, "bearer")

    monkeypatch.setattr(http_server, "SETTINGS",
                        dataclasses.replace(http_server.SETTINGS, allow_anonymous=False))
    assert http_server._auth_ok(_request(), stream=True)[0] is False
    assert http_server._auth_ok(_request(), discovery=True)[0] is False


def test_healthz_reports_the_anonymous_scope(monkeypatch) -> None:
    http_server = _locked(monkeypatch, allow_anonymous=True)
    body = http_server.healthz()
    assert body["anonymous_scope"] == "full"
    assert body["auth"] == "none required (bearer optional)"
    assert body["config_problems"] == []


def test_payload_framings_the_bridges_actually_send() -> None:
    from app.http_server import _parse_payload

    plain = b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
    assert _parse_payload(plain)["method"] == "tools/list"
    # SSE-framed body, the shape that used to look like an empty (anonymous) call.
    assert _parse_payload(b'data: {"jsonrpc":"2.0","id":1,"method":"tools/list"}\n\n')["method"] == "tools/list"
    # Object wrapped in other text.
    assert _parse_payload(b'payload={"method":"tools/list"}')["method"] == "tools/list"
    assert _parse_payload(b"") is None
    assert _parse_payload(b"not json at all") is None
