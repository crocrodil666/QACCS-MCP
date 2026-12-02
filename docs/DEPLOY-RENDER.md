# Deploying QAC Cybersecurity to Render

Status: **deployed and verified.** Service `srv-dc7kc515efls739u70rg` in owner
`tea-dc73d517lnhs73bk3jeg` ("My Workspace", team), branch `main`, docker runtime, plan
`starter`, region `oregon`, health check `/healthz`, 1 GB disk `qaccs-data` mounted at
`/var/data`, `autoDeploy=commit`. Public base URL: **https://qaccs-mcp.onrender.com**.

What was verified against the live host on 2026-12-01:

| Check | Result |
|---|---|
| `GET /healthz` | `ok=true`, `mode=production`, `auth=bearer required`, `anonymous_scope=discovery`, `tools=141`, `version=1.3.2`, `config_problems=[]` |
| anonymous `POST /mcp` `tools/list` | **200**, **141** tools (discovery only; the Lab probe sends no bearer) |
| anonymous `POST /mcp` `getHealth` / `get_server_info` / `ping` | **200** (the Lab's handshake is a read-only `tools/call`) |
| anonymous `POST /mcp` `ability.evm_sign_tx` / `inspect_local_file` | **401** + `WWW-Authenticate: Bearer` |
| bearer `POST /mcp` `tools/list` | **200**, **141** tools |
| QAC Lab `POST /api/plugins/plugin_e1a415ae6d24/verify` | **3/3 PASS** - handshake `tools=141` in 0.2 s, tool count 141 live, one public discovery |
| `POST /mcp` `tools/call crypto_experiment_suite` | **200**, `ok=true`, **20/20** cycles passed |
| QAC Lab `POST /api/plugins/plugin_qaccs_cyber/verify` | **ok=true**, **114/114** tools, 3/3 checks PASS, handshake 0.2 s |

Raw record: `evidence/lab_plugin.json`. The earlier Cloudflare quick tunnel
(`trycloudflare.com`) was only a stopgap: its hostname changed on every restart and died
with the container, so it is retired now that a durable Render host exists.

`PUBLIC_BASE_URL` must match the hostname that fronts the service — it is baked into the
`base_url` reported by `/healthz` and into every advertised MCP endpoint.

## 0. Production environment (version 1.1.0)

Set these before the first production deploy. `PRODUCTION_MODE=true` makes the server
require a bearer token for anything that executes; `/healthz` reports `config_problems`
if anything is missing.

| Variable | Value | Why |
|---|---|---|
| `PRODUCTION_MODE` | `true` | locks the endpoint, sets `auth_enforced` |
| `MCP_AUTH_TOKEN` | long random string | required in production; rotate per environment |
| `MCP_ALLOW_ANONYMOUS` | `true` here | while locked it opens **discovery only** - `initialize`, `tools/list`, `ping`, `resources/list`, `prompts/list`, `GET /mcp` and the read-only tools the marketplace handshake calls (`getHealth`, `get_server_info`, `ping`) - so the QAC Lab probe reads the tool count; anything that executes still needs the bearer, and `/healthz` reports `anonymous_scope=discovery` |
| `VENICE_API_KEY` | *(secret)* | the only credential; never committed |
| `VENICE_BASE_URL` | `https://api.venice.ai/api/v1` | provider endpoint |
| `VENICE_MODEL_1` / `VENICE_MODEL_2` | `glm-5-3-flash-uncensored` / `deepseek-v4-1-flash-1017-uncensored` | proposer / critic, verbatim IDs |
| `CAPTAIN_MODEL` | `glm-5-3-flash-uncensored` | Almo 0.1 captain pin |
| `DATA_DIR` | `/var/data` | Render disk mount |
| `PUBLIC_BASE_URL` | `https://qaccs-mcp.onrender.com` | advertised MCP endpoint |
| `PORT` | `8000` | Render injects it, the app honours it |
| `QACCS_LAB_CHARTER` | *(unset by default)* | the lab owner's scope statement; when set it is appended last to every role system prompt and marked authoritative, so the operator - not the code - defines what the models work on |

Nothing in the request path filters or rewrites model output. `venice.chat` records
`outcome="refusal"` when the provider declines, but the text is returned as-is; there is
no post-processing, no blocked-word list and no silent model substitution. What the
deployed service can work on is therefore decided by two things only: the provider's
own policy, and the scope statement the operator puts in `QACCS_LAB_CHARTER`.

Verify the locked mode locally before deploying:

```powershell
$env:PRODUCTION_MODE="true"; $env:MCP_AUTH_TOKEN="test-token"; $env:MCP_ALLOW_ANONYMOUS="true"
python -c "from app.config import SETTINGS; print(SETTINGS.deployment_mode, SETTINGS.auth_enforced, SETTINGS.anonymous_scope, SETTINGS.config_problems)"
# production True discovery []   (discovery = anonymous tools/list yes, tools/call no)
```

## 1. Push the repository

```powershell
cd qaccs-mcp
git add -A
git commit -m "QAC Cybersecurity"
git branch -M main
git remote add origin https://github.com/OneNessTORBlockchain/QACCS-MCP.git
git push -u origin main
```

## 2. Create the service

Dashboard route (no API key needed):

1. Render → **New** → **Blueprint** → select the repository → Render reads `render.yaml`.
2. It creates `qaccs-mcp` (Docker runtime, starter plan, 1 GB disk at `/var/data`).
3. Set the secret: **Environment** → `VENICE_API_KEY` → paste the key → **Save**.

API route (needs `RENDER_API_KEY`):

```bash
curl -sS -X POST https://api.render.com/v1/services \
  -H "Authorization: Bearer $RENDER_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"type":"web_service","name":"qaccs-mcp","ownerId":"<owner-id>",
       "repo":"https://github.com/OneNessTORBlockchain/QACCS-MCP",
       "branch":"main","autoDeploy":"yes","serviceDetails":{
         "env":"docker","plan":"starter","region":"oregon",
         "healthCheckPath":"/healthz","disk":{
           "name":"qaccs-data","mountPath":"/var/data","sizeGB":1}}}'
```

Then set the secret (the API never echoes it back):

```bash
curl -sS -X PUT https://api.render.com/v1/services/<service-id>/env-vars/VENICE_API_KEY \
  -H "Authorization: Bearer $RENDER_API_KEY" -H 'Content-Type: application/json' \
  -d '{"value":"<VENICE_API_KEY>"}'
```

## 3. Verify the deployment

```bash
curl -sS https://qaccs-mcp.onrender.com/healthz | jq '.ok, .tools, .models.roles'
curl -sS -X POST https://qaccs-mcp.onrender.com/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | jq '.result.tools | length'
curl -sS -X POST https://qaccs-mcp.onrender.com/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"venice_verify","arguments":{}}}' \
  | jq '.result.structuredContent.data.presence'
```

Expected: `ok: true`, `tools: 114`, `presence` showing `proposer/critic/captain: true`, and
`doctrine` showing `cycles_verified: 20`, `abilities: 20`, `crypto_cycles: 20`. With
`PRODUCTION_MODE=true`, an unauthenticated call must return HTTP 401 — verify that too:

```bash
curl -sS -o /dev/null -w '%{http_code}\n' -X POST https://qaccs-mcp.onrender.com/mcp \
  -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":9,"method":"tools/list"}'
# expect 401 in production mode, 200 in open mode
```

Run the new surfaces once the service is live:

```bash
curl -sS -X POST https://qaccs-mcp.onrender.com/mcp -H "Authorization: Bearer $MCP_AUTH_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"crypto_experiment_suite","arguments":{}}}' \
  | jq '.result.structuredContent.summary'
```

## 4. Register the plugin in the QAC Lab

The plugin directory works with just `POST /api/plugins` and an operator session token, but
a plugin whose endpoint enforces a bearer token also needs the Lab to hold that token.
`create_plugin` does not accept `token_env`, so the supported path is the Lab's **seeded
spec** (the same mechanism QACMS uses): `url` from `QACCS_URL`, `token_env: "QACCS_TOKEN"`,
and `QACCS_TOKEN` set in the Lab's own environment — the Lab then sends
`Authorization: Bearer <QACCS_TOKEN>` and never exposes the value through `/api/plugins`.

```bash
# 1. operator session (promo ANON = unlimited)
curl -sS -X POST https://<lab-host>/api/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"qaccs","password":"<random>","promo":"ANON"}'      # -> .token

# 2. publish the pointer (works even without the token wiring)
curl -sS -X POST https://<lab-host>/api/plugins \
  -H "X-Session-Token: <token>" -H 'Content-Type: application/json' \
  -d '{"name":"QAC Cybersecurity",
       "description":"114-tool defensive cybersecurity research lab: agent-algorithm fusion, doctrine cycles 1-40, 20 crypto cycles, language middleware, code review, artifact analysis, telemetry.",
       "url":"https://<public-host>/mcp",
       "tor_wallet":"TOR1os3f7vcw4n3clhd2twdf6rbffvsjxofuonion","public":true}'

# 3. exactly one public discovery for that plugin id (the verifier cites it)
curl -sS -X POST https://<lab-host>/api/discoveries \
  -H "X-Session-Token: <token>" -H 'Content-Type: application/json' \
  -d '{"plugin_id":"plugin_qaccs_cyber","title":"...","summary":"...","visibility":"public"}'

# 4. let the Lab handshake it
curl -sS -X POST https://<lab-host>/api/plugins/plugin_qaccs_cyber/verify \
  -H "X-Session-Token: <token>"
```

Measured result (`evidence/lab_plugin.json`): `ok=true`, `tools=114`,
`MCP handshake PASS (0.5 s)`, `Tool count PASS (114 live / 114 expected)`,
`One public discovery PASS`.

`docs/lab_plugin_wrap.py` reproduces that registration without touching the Lab
checkout — it injects the plugin record (including `token_env`) into the Lab's
registries and exposes the Lab's own app:

```bash
QACCS_URL=https://<public-host> QACCS_TOKEN=<token> \
PYTHONPATH=/app:/wrap gunicorn wrap:app -w 1 --threads 8 -b 0.0.0.0:10000
```

The Lab bridge calls `ping`, `get_server_info` (mapped from `getHealth`) and `askCaptain`
(mapped to `ask_captain`). `ping` returns `data.tools`, which is the count the verifier
reads. Session tokens live in the Lab's memory, so a redeploy invalidates them — re-register
and re-run step 2 if you get 401 from the Lab.

## 5. Durable storage

`DATA_DIR=/var/data` is the Render disk. It holds `qaccs.sqlite3` (Discovery Board,
skills, runs, events, graph versions) and the skill registry directories. Without the
disk, state survives only for the life of the container.

## 6. Rollback

Render → **Deploys** → pick the previous build → **Redeploy**. The disk is untouched,
so board records and installed skills roll forward with the older image.
