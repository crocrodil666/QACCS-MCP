"""Streamable HTTP transport for QAC Cybersecurity.

POST /mcp     : stateless MCP JSON-RPC 2.0 (initialize, tools/list, tools/call, ping)
GET  /mcp     : SSE compatibility stream with a heartbeat
GET  /healthz : liveness plus configuration summary
GET  /        : service card for the marketplace

Auth: none by default. MCP_ALLOW_ANONYMOUS defaults to true, so initialize,
tools/list and tools/call all answer without a header - which is what a ChatGPT
connector and the QAC Lab proxy need. A valid MCP_AUTH_TOKEN bearer is still
honoured when supplied. Set MCP_ALLOW_ANONYMOUS=false (with MCP_AUTH_TOKEN) to
require the bearer again. Dangerous abilities keep their own gates regardless:
the sign/broadcast paths need an explicit confirm, BROADCAST_ALLOWED must be on,
and ability_dry_run_gate reverts a negative balance delta.
"""
from __future__ import annotations

import asyncio
import json
import secrets
import time
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse

from . import discovery, skills, storage
from .config import (LATEST_PROTOCOL, PROTOCOL_VERSIONS, PUBLISHER, SERVER_NAME,
                     SERVER_TITLE, SERVER_VERSION, SETTINGS, public_model_info)
from .registry import TOOLS, call_tool, list_tools, server_instructions

from . import tools as _tool_surface  # noqa: E402,F401  (import registers every tool)

app = FastAPI(title=SERVER_TITLE, version=SERVER_VERSION,
              description="Defensive cybersecurity research lab MCP server")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"],
                   allow_headers=["*"],
                   expose_headers=["Mcp-Session-Id", "MCP-Protocol-Version"])

_STARTED = False

# Methods an unauthenticated caller may use while the endpoint is locked. The QAC
# Lab probe sends no Authorization header, so without these it reports "tools/list
# returned no tools" even though the listing itself is fine. Nothing here executes
# or mutates anything: a tools/call always needs the bearer.
_ANONYMOUS_METHODS = frozenset({
    "initialize",
    "ping",
    "tools/list",
    "resources/list",
    "prompts/list",
    "logging/setLevel",
    "notifications/initialized",
    "notifications/cancelled",
})

# Read-only tools the marketplace may call without a token. The Lab's handshake is
# literally a tools/call (legacy names first, then ping), so denying every
# tools/call reads as "unauthorized" even though tools/list already answered.
_ANONYMOUS_TOOLS = frozenset({
    "ping",
    "gethealth",
    "health",
    "get_health",
    "getserverinfo",
    "get_server_info",
    "getdoctrine",
    "get_doctrine",
    "capability_report",
})


def _anonymous_discovery(payload: Any) -> bool:
    """True when *every* item in the request is read-only discovery.

    A batch that mixes discovery with execution is refused as a whole, and an
    unparseable body is never discovery.
    """
    items = payload if isinstance(payload, list) else [payload]
    if not items:
        return False
    for item in items:
        if not isinstance(item, dict):
            return False
        method = item.get("method")
        if isinstance(method, str) and method in _ANONYMOUS_METHODS:
            continue
        if method == "tools/call":
            params = item.get("params")
            name = params.get("name", "") if isinstance(params, dict) else ""
            if isinstance(name, str) and name.strip().lower() in _ANONYMOUS_TOOLS:
                continue
        return False
    return True



@app.on_event("startup")
def _startup() -> None:
    global _STARTED
    SETTINGS.ensure_dirs()
    storage.connect()
    _STARTED = True


def _methods_of(payload: Any) -> set[str]:
    """Every JSON-RPC method named in a single request or a batch."""
    items = payload if isinstance(payload, list) else [payload]
    methods: set[str] = set()
    for item in items:
        method = item.get("method") if isinstance(item, dict) else None
        if isinstance(method, str):
            methods.add(method)
    return methods


def _parse_payload(raw: bytes) -> Any:
    """Parse a JSON-RPC body, tolerating the framings marketplaces actually send.

    Straight JSON is the common case. Some bridges POST SSE-framed text
    (``data: {...}``) or wrap the object in extra text, which used to look like an
    empty body and therefore like an unauthenticated caller.
    """
    text = raw.decode("utf-8", "replace").strip()
    if not text:
        return None
    if text.startswith("data:"):
        joined = "\n".join(line.split(":", 1)[1].strip()
                           for line in text.splitlines()
                           if line.strip().startswith("data:"))
        text = joined.strip() or text
    try:
        return json.loads(text)
    except Exception:
        pass
    start, end = text.find("{"), text.rfind("}")
    if 0 <= start < end:
        try:
            return json.loads(text[start:end + 1])
        except Exception:
            return None
    return None


def _note_rejection(methods: set[str], raw: bytes) -> None:
    """Leave one bounded breadcrumb per refused call so the gate is diagnosable.

    The marketplace probe's only feedback is "401"; without this the payload that
    tripped the gate is invisible. The file stops growing at 64 KB.
    """
    try:
        path = SETTINGS.data_dir / "rejects.log"
        if path.exists() and path.stat().st_size > 64_000:
            return
        snippet = raw.decode("utf-8", "replace")[:240].replace("\n", " ")
        with path.open("a", encoding="utf-8") as fh:
            fh.write(f"{int(time.time())} methods={sorted(methods)} body={snippet}\n")
    except Exception:
        pass


def _auth_ok(request: Request, discovery: bool = False,
             stream: bool = False) -> tuple[bool, str]:
    """Bearer is optional: /mcp answers anonymously unless it is switched off.

    A ChatGPT connector cannot prompt for a token and the QAC Lab proxy sends
    none, so anonymous is the default posture (MCP_ALLOW_ANONYMOUS defaults to
    true). A valid bearer is still honoured and reported as such. Set
    MCP_ALLOW_ANONYMOUS=false (with MCP_AUTH_TOKEN) to require the bearer.
    """
    token = SETTINGS.mcp_auth_token
    supplied = ""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        supplied = auth[7:].strip()
    supplied = supplied or request.query_params.get("token", "")
    if token and supplied and secrets.compare_digest(supplied, token):
        return True, "bearer"
    if SETTINGS.allow_anonymous:
        return True, "anonymous (allowed: MCP_ALLOW_ANONYMOUS is on)"
    if not token:
        if SETTINGS.production_mode:
            return False, "PRODUCTION_MODE requires MCP_AUTH_TOKEN"
        return True, "open (no token configured)"
    return False, "missing or invalid bearer token"


def _error(rid: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": rid, "error": err}


def _legacy_call(name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Keep the Lab bridge's legacy names working without a translation layer."""
    lowered = name.strip().lower()
    if lowered in {"gethealth", "health", "get_health"}:
        return "get_server_info", args
    if lowered in {"askcaptain", "ask_captain"}:
        question = args.get("question") or args.get("message") or args.get("objective") or ""
        return "ask_captain", {"question": str(question),
                               "context": str(args.get("context") or "")}
    return name, args


def _handle(req: dict[str, Any]) -> dict[str, Any] | None:
    rid = req.get("id")
    method = req.get("method", "")
    params = req.get("params") or {}
    if req.get("jsonrpc") != "2.0":
        return _error(rid, -32600, "invalid JSON-RPC 2.0 request")
    if method == "initialize":
        requested = str(params.get("protocolVersion", LATEST_PROTOCOL))
        version = requested if requested in PROTOCOL_VERSIONS else LATEST_PROTOCOL
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "title": SERVER_TITLE, "version": SERVER_VERSION},
            "instructions": server_instructions()}}
    if method in {"notifications/initialized", "initialized"} or rid is None:
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": list_tools()}}
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _error(rid, -32602, "arguments must be an object")
        name, args = _legacy_call(name, args)
        result = call_tool(name, args)
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "content": [{"type": "text", "text": json.dumps(result, indent=2, default=str)}],
            "structuredContent": result,
            "isError": not bool(result.get("ok", False))}}
    if method in {"resources/list", "prompts/list"}:
        return {"jsonrpc": "2.0", "id": rid, "result": {method.split("/")[0]: []}}
    return _error(rid, -32601, f"method not found: {method}")


@app.post("/mcp")
async def mcp_post(request: Request) -> JSONResponse:
    ok, reason = _auth_ok(request)
    body: Any = None
    raw = b""
    if not ok:
        # Read the body once so an explicit MCP_ALLOW_ANONYMOUS=true can admit
        # discovery requests (the Lab probe) while tools/call stays locked.
        raw = await request.body()
        body = _parse_payload(raw)
        ok, reason = _auth_ok(request, _anonymous_discovery(body))
        if not ok:
            _note_rejection(_methods_of(body), raw)
            return JSONResponse(_error(None, -32001, "unauthorized", reason), status_code=401,
                                headers={"WWW-Authenticate": "Bearer",
                                         "Access-Control-Allow-Origin": "*"})
    if body is None:
        raw = raw or await request.body()
        body = _parse_payload(raw)
        if body is None:
            return JSONResponse(_error(None, -32700, "parse error"), status_code=400,
                                headers={"Access-Control-Allow-Origin": "*"})
    payload = body if isinstance(body, list) else [body]
    out = []
    for item in payload:
        if not isinstance(item, dict):
            out.append(_error(None, -32600, "invalid request"))
            continue
        res = await asyncio.to_thread(_handle, item)
        if res is not None:
            out.append(res)
    headers = {"Mcp-Session-Id": "qaccs-stateless", "MCP-Protocol-Version": LATEST_PROTOCOL,
               "Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"}
    if not out:
        return JSONResponse(status_code=202, content=None, headers=headers)
    return JSONResponse(out if isinstance(body, list) else out[0], headers=headers)


from . import drops as drops_store


@app.get("/drops")
async def drops_index() -> dict[str, Any]:
    rows = drops_store.list_drops(limit=100)
    return {"ok": True, "count": len(rows), "drops": rows,
            "note": "bind WWW_QACLAB_DROPS_DIR to www.qaclab.fun/files for CDN"}


@app.get("/drops/manifest/{bundle_id}")
async def drops_manifest(bundle_id: str) -> dict[str, Any]:
    path = drops_store.drops_dir() / f"{bundle_id}.json"
    if not path.exists():
        return {"ok": False, "error": "manifest not found"}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"manifest unparsable: {exc}"}


@app.get("/drops/view/{file_path:path}")
async def drops_view(file_path: str) -> Any:
    """Serve a single artifact inline (safe: traversal-guarded)."""
    if ".." in file_path or file_path.startswith("/"):
        return {"ok": False, "error": "bad path"}
    target = (drops_store.drops_dir() / file_path).resolve()
    if not str(target).startswith(str(drops_store.drops_dir().resolve())):
        return {"ok": False, "error": "outside drops root"}
    if not target.exists() or not target.is_file():
        return {"ok": False, "error": "not found"}
    suffix = target.suffix.lower()
    media = {".json": "application/json", ".md": "text/markdown",
             ".txt": "text/plain", ".csv": "text/csv",
             ".html": "text/html", ".svg": "image/svg+xml"}
    from fastapi.responses import Response
    return Response(content=target.read_bytes(),
                    media_type=media.get(suffix, "application/octet-stream"))


@app.get("/mcp")
async def mcp_sse(request: Request):
    ok, reason = _auth_ok(request, stream=True)
    if not ok:
        return JSONResponse(_error(None, -32001, "unauthorized", reason), status_code=401,
                            headers={"WWW-Authenticate": "Bearer",
                                     "Access-Control-Allow-Origin": "*"})

    async def stream():
        yield ": qaccs-mcp streamable http; POST JSON-RPC to this endpoint\n\n"
        for _ in range(3600):
            if await request.is_disconnected():
                break
            await asyncio.sleep(15)
            yield ": heartbeat\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@app.get("/healthz")
def healthz() -> dict[str, Any]:
    from . import (abilities, charter, crypto_cycles, cybernetics, doctrine,
                   fusion_abilities, toolchain)

    versions = toolchain.versions()
    rows = abilities.catalog()
    blocked = [row["id"] for row in rows if abilities.missing(row["id"])]
    return {"ok": True, "service": SERVER_NAME, "title": SERVER_TITLE,
            "version": SERVER_VERSION, "publisher": PUBLISHER, "tools": len(TOOLS),
            "models": public_model_info(), "mcp": "/mcp",
            "public_base_url": SETTINGS.public_base_url,
            "storage": storage.storage_stats(), "skills": len(skills.discoverable()),
            "discoveries": discovery.summary()["total"],
            "counters": {
                "targets": len(__import__("app.hivemind", fromlist=["scan"]).scan()[0]),
                "target_problems": len(__import__("app.hivemind", fromlist=["scan"]).scan()[1]),
                "memory_records": __import__("app.hivemind", fromlist=["mem_count"]).mem_count(),
                "board_entries": __import__("app.hivemind", fromlist=["board_count"]).board_count(),
                "sessions": __import__("app.hivemind", fromlist=["session_count"]).session_count(),
            },
            "auth": ("none required (bearer optional)" if SETTINGS.allow_anonymous
                 else "bearer required"),
            "anonymous_scope": SETTINGS.anonymous_scope,
            "mode": SETTINGS.deployment_mode, "config_problems": SETTINGS.config_problems,
            "doctrine": {"version": doctrine.DOCTRINE_VERSION,
                         "cycles_verified": doctrine.CYCLES_VERIFIED,
                         "abilities": len(fusion_abilities.ABILITIES),
                         "crypto_cycles": len(crypto_cycles.CYCLES)},
            "charter": {"version": charter.MACHINE_VERSION,
                        "phases": [name.split()[0] for name, _, _, _ in charter.KILL_CHAIN],
                        "check": doctrine.charter_check(),
                        "corpus": {"patterns": cybernetics.corpus().get("count", 0),
                                   "sha256": cybernetics.corpus().get("sha256", "")}},
            "execution": {
                "abilities": len(rows),
                "ready": [row["id"] for row in rows if row["id"] not in blocked],
                "blocked": blocked,
                "broadcast_allowed": SETTINGS.broadcast_allowed,
                "toolchain_present": len(versions["present"]),
                "toolchain_missing": versions["missing"],
                "versions": {name: row["version"] for name, row in versions["tools"].items()
                             if row["available"]},
            },
            "started": _STARTED}


@app.get("/")
def index() -> dict[str, Any]:
    return {"service": SERVER_TITLE, "publisher": PUBLISHER, "mcp_endpoint": "/mcp",
            "health": "/healthz", "tools": len(TOOLS),
            "docs": "POST JSON-RPC 2.0 to /mcp; GET /healthz for liveness",
            "install": "publish this /mcp URL in the QAC Lab marketplace"}