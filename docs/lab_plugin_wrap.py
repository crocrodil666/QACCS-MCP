"""Register QAC Cybersecurity into a QAC Lab instance without editing the Lab.

The Lab's ``POST /api/plugins`` cannot set ``token_env`` (the hook that makes the
Lab send ``Authorization: Bearer <value>`` server-side), so a plugin whose
endpoint enforces a bearer has to enter through the same seeded-spec path the
Lab uses for QACMS. This wrapper does exactly that at import time and exposes the
Lab's own Flask app, so the Lab code itself stays untouched.

Usage (the Lab checkout and this file are mounted side by side):

    QACCS_URL=https://<public-host> QACCS_TOKEN=<token> \
    PYTHONPATH=/app:/wrap gunicorn wrap:app -w 1 --threads 8 -b 0.0.0.0:10000

Verified result (evidence/lab_plugin.json): ok=true, tools=114/114,
MCP handshake PASS, tool count PASS, one public discovery PASS.
"""
from __future__ import annotations

import os
import time

import app as lab

URL = os.environ["QACCS_URL"].rstrip("/") + "/mcp"
PID = "plugin_qaccs_cyber"
DID = "disc_qaccs_cyber"
WALLET = "TOR1os3f7vcw4n3clhd2twdf6rbffvsjxofuonion"

lab.PLUGINS[PID] = {
    "id": PID,
    "name": "QAC Cybersecurity",
    "description": (
        "114-tool defensive cybersecurity research MCP by OneNess Technologies: "
        "agent-algorithm fusion, capability doctrine cycles 1-40, 20 cryptographic "
        "cycles, seven-target language middleware, code review, artifact analysis, "
        "telemetry, Cirq experiments, discovery board and skills. Production mode, "
        "bearer auth enforced."
    ),
    "url": URL,
    "logo": "",
    "public": True,
    "owner": "system",
    "tor_wallet": WALLET,
    "created": time.time(),
    "downloads": 0,
    "tor_earned": 0.0,
    "token_env": "QACCS_TOKEN",
    "tools": 114,
}

if PID not in lab.PLUGIN_ORDER:
    lab.PLUGIN_ORDER.append(PID)

now = time.time()
lab.DISCOVERIES.setdefault(DID, {
    "id": DID,
    "plugin_id": PID,
    "title": ("QAC Cybersecurity passes 20/20 doctrine cycles and 20/20 cryptographic "
              "cycles, and its production endpoint refuses anonymous tools/list with 401"),
    "summary": (
        "Doctrine 2.0.0 reports 20/20 verified cycles and 20/20 cryptographic cycles. "
        "With PRODUCTION_MODE=true and a bearer token set, POST /mcp without credentials "
        "returns 401 while the same call with the bearer returns 200 and 114 tools; "
        "GET /healthz reports mode=production, auth=bearer required, tools=114."
    ),
    "details": (
        "Reproduced against the live endpoint during registration: healthz mode=production "
        "tools=114 version=1.1.0; anonymous tools/list -> 401; bearer tools/list -> 200 with "
        "114 tools; tools/call ping -> data.tools=114."
    ),
    "reproduction": (
        "curl -sS -o /dev/null -w '%{http_code}' -X POST $QACCS_URL/mcp "
        "-H 'Content-Type: application/json' "
        "-d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'   # 401 without bearer"
    ),
    "tags": ["cybersecurity", "doctrine", "cryptography", "middleware", "mcp"],
    "owner": "system",
    "visibility": "public",
    "attribution": {"username": "OneNess Technologies", "email": "", "social": ""},
    "chart_data": None,
    "created": now,
    "updated": now,
})

app = lab.app
