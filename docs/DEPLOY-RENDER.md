# Deploying QAC Cybersecurity to Render

Status: **prepared, not executed.** The build host had no Render API key, so no
deployment was performed and `https://qaccs-mcp.onrender.com` is *not yet live*.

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

Expected: `ok: true`, `tools: 104`, `presence` showing `proposer/critic/captain: true`.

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
