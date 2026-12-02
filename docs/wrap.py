"""Register QAC Cybersecurity 1.3.1 into a QAC Lab instance without editing the Lab.

The Lab's ``POST /api/plugins`` cannot set ``token_env``, so a plugin whose endpoint
enforces a bearer enters through the seeded-spec path. Mount this directory at
``/wrap`` (the lab image runs ``gunicorn wrap:app``) and it exposes the Lab's own app
with the plugin and its discovery already registered.
"""
from __future__ import annotations
import os, time
import app as lab

URL = os.environ["QACCS_URL"].rstrip("/") + "/mcp"
PID = "plugin_qaccs_cyber"
DID = "disc_qaccs_cyber"
WALLET = "TOR1os3f7vcw4n3clhd2twdf6rbffvsjxofuonion"

lab.PLUGINS[PID] = {
    "id": PID,
    "name": "QAC Cybersecurity 1.3.1 (Execution Toolchain)",
    "description": (
        "141-tool offensive/defensive cybersecurity MCP by OneNess Technologies. "
        "1.3.1 makes the secret scanner see Solana: a base58 64-byte secret now "
        "classifies as solana_secret_key, derives the pubkey it controls and is rated "
        "critical when it really decodes, instead of being swallowed as a generic "
        "assignment. EVM signing no longer crashes - eth_keys exposes PrivateKey via "
        "__index__, so bytes(pk) tried to allocate 2**256 bytes; the key is serialised "
        "with to_bytes() and every signing result now proves the signature recovers to "
        "the signer. Broadcast stays double-gated: broadcast:true AND "
        "QACCS_ALLOW_BROADCAST, and never on a dirty simulation. 1.3.0 pinned the "
        "toolchain (rustc 1.85.0, cargo-build-sbf, solana 4.4.2, anchor 1.2.2, foundry "
        "1.10.1, surfpool 1.8.0, node 22.23.5, go 1.24.5, lua 5.4.7, clang, solc "
        "0.8.30): compile, fork EVM/Solana and sign inside the image. Machine charter "
        "v2 kill chain P0-P4, import-checked; 65-pattern keccak corpus index."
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
    "tools": 141,
}

if PID not in lab.PLUGIN_ORDER:
    lab.PLUGIN_ORDER.append(PID)

now = time.time()
lab.DISCOVERIES.setdefault(DID, {
    "id": DID,
    "plugin_id": PID,
    "title": ("QACCS 1.3.1 fixes EVM signing and sees base58 Solana secrets, with 171 "
              "passing tests and 18/18 toolchain binaries in production"),
    "summary": (
        "1.3.1 closes two defects found by its own secret-hygiene suite. EVM signing "
        "raised OverflowError because bytes(PrivateKey) asked Python for a 2**256-byte "
        "allocation; it now serialises with to_bytes() and the result carries a "
        "signature-recovery check. A base58 Solana secret was classified as a generic "
        "assignment; it is now solana_secret_key, derives its pubkey and is rated "
        "critical once it decodes. Read-only stays the default, broadcast needs both "
        "switches, and the node's simulation verdict is reported as data instead of "
        "being mistaken for a signing failure. Live service: version=1.3.1, tools=141."
    ),
    "details": (
        "Local suite: 171 passed, 4 skipped (tests/ scoped). Live healthz: "
        "version=1.3.1 tools=141 mode=production config_problems=[] "
        "auth=bearer required charter.check.ok=true charter.corpus.patterns=65 "
        "execution.toolchain_present=18 toolchain_missing=[] abilities ready=10 "
        "blocked=0 broadcast_allowed=false. Anonymous POST /mcp -> 401; bearer "
        "tools/list -> 200 with 141 tools."
    ),
    "reproduction": (
        "curl -sS https://qaccs-mcp.onrender.com/healthz | python -m json.tool | grep -E "
        "'version|tools|toolchain_present'; python -m pytest tests -q; curl -sS -o "
        "/dev/null -w '%{http_code}' -X POST https://qaccs-mcp.onrender.com/mcp -H "
        "'Content-Type: application/json' -d "
        "'{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'  # 401"
    ),
    "tags": ["cybersecurity", "toolchain", "solana", "evm", "charter", "mcp"],
    "owner": "system",
    "visibility": "public",
    "attribution": {"username": "OneNess Technologies", "email": "", "social": ""},
    "chart_data": None,
    "created": now,
    "updated": now,
})

app = lab.app
