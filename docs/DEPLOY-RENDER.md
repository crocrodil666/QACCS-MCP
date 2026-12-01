# Deploying QAC Cybersecurity to Render

Status: **prepared, not executed.** The build host had no Render API key and no dashboard
session, so no deployment was performed and `https://qaccs-mcp.onrender.com` is *not yet
live*. The version-1.1.0 image (114 tools, doctrine + crypto surfaces) is untested on Render.

Production mode itself **was** exercised end to end on a local HTTP server: with
`PRODUCTION_MODE=true` and `MCP_AUTH_TOKEN` set, an anonymous `tools/list` returns **401**,
the bearer call returns **200 with 114 tools**, and `/healthz` reports
`mode=production`, `auth=bearer required` plus the `MCP_ALLOW_ANONYMOUS` warning. The raw
record is `evidence/production_mode.json`.

## 0. Production environment (version 1.1.0)

Set these before the first production deploy. `PRODUCTION_MODE=true` makes the server
require a bearer token even when `MCP_ALLOW_ANONYMOUS` is set, and `/healthz` reports
`config_problems` if anything is missing.

| Variable | Value | Why |
|---|---|---|
| `PRODUCTION_MODE` | `true` | locks the endpoint, sets `auth_enforced` |
| `MCP_AUTH_TOKEN` | long random string | required in production; rotate per environment |
| `MCP_ALLOW_ANONYMOUS` | `false` | ignored while production mode is on, kept explicit |
| `VENICE_API_KEY` | *(secret)* | the only credential; never committed |
| `VENICE_BASE_URL` | `https://api.venice.ai/api/v1` | provider endpoint |
| `VENICE_MODEL_1` / `VENICE_MODEL_2` | `glm-5-3-flash-uncensored` / `deepseek-v4-1-flash-1017-uncensored` | proposer / critic, verbatim IDs |
| `CAPTAIN_MODEL` | `glm-5-3-flash-uncensored` | Almo 0.1 captain pin |
| `DATA_DIR` | `/var/data` | Render disk mount |
| `PUBLIC_BASE_URL` | `https://qaccs-mcp.onrender.com` | advertised MCP endpoint |
| `PORT` | `8000` | Render injects it, the app honours it |

Verify the locked mode locally before deploying:

```powershell
$env:PRODUCTION_MODE="true"; $env:MCP_AUTH_TOKEN="test-token"; $env:MCP_ALLOW_ANONYMOUS="true"
python -c "from app.config import SETTINGS; print(SETTINGS.deployment_mode, SETTINGS.auth_enforced, SETTINGS.config_problems)"
# production True ['PRODUCTION_MODE is on but MCP_ALLOW_ANONYMOUS is true']  (or just the key warning)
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

```bash
curl -sS -X POST https://<lab-host>/api/plugins \
  -H "X-Session-Token: <operator session token>" -H 'Content-Type: application/json' \
  -d '{"name":"QAC Cybersecurity",
       "description":"A defensive cybersecurity research lab for agent-algorithm fusion, Cirq experiments, code review, artifact analysis, telemetry, and reproducible skill discovery.",
       "url":"https://qaccs-mcp.onrender.com/mcp","public":true}'
```

The Lab bridge calls `ping`, `getHealth` and `askCaptain`; all three are mapped.

## 5. Durable storage

`DATA_DIR=/var/data` is the Render disk. It holds `qaccs.sqlite3` (Discovery Board,
skills, runs, events, graph versions) and the skill registry directories. Without the
disk, state survives only for the life of the container.

## 6. Rollback

Render → **Deploys** → pick the previous build → **Redeploy**. The disk is untouched,
so board records and installed skills roll forward with the older image.
