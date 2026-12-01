# QAC Cybersecurity

**Publisher:** OneNess Technologies · **MCP server:** `qaccs-mcp` · **Version:** 1.0.0

A defensive cybersecurity research lab for **agent–algorithm fusion**, **dynamic graph
construction**, **Cirq experiments**, generated-code review, local artifact analysis,
offline telemetry triage and **reproducible skill discovery**.

MCP endpoint `POST /mcp` (Streamable HTTP) · health `GET /healthz` · local `--stdio`.

---

## What is actually verified

Everything in this table was produced on the build machine (Windows 11, Python 3.11.9,
Cirq 1.7.0, Node 24.19.0, Docker 29.8.0) and is reproducible with the command shown.

| Claim | Measured | Command |
|---|---|---|
| MCP tools exposed | **104** | `python scripts/live_http_check.py` |
| Hermes agent toolbelt | **212** tools (23 mutating) | `python -c "from app import agent; print(agent.toolbelt().counts())"` |
| Test suite | **36 passed** | `python -m pytest tests -q` |
| Live HTTP protocol | initialize, tools/list, 4 × tools/call, invalid-request rejection, SSE — **0 failures** | `python scripts/live_http_check.py` |
| Docker image | builds (975 MB) and serves 104 tools; in-container tool call returns `ok` | `docker build -t qaccs-mcp:local .` |
| Venice model IDs | endpoint HTTP 200, **142 models**, both IDs present, all three roles answered "READY" | `python scripts/probe_models.py` |
| Seeded telemetry pattern | precision **1.0**, recall **1.0**, 0 false positives on clean captures | `python scripts/e2e_demo.py` |
| Code review fixtures | 26 findings across Python/Rust/JS, **0 false positives** on benign fixtures | `pytest tests/test_engine.py -q` |
| CHSH witness | S = **2.828428** (classical bound 2.0) | `pytest -k entanglement` |
| Teleportation fidelity | **1.00000001** at zero noise, **0.9552** at p=0.01; classical estimate 0.5867 | `pytest -k teleportation` |
| Cross-language parity | Python ↔ JavaScript agree on every value | `pytest -k interop` |
| End-to-end | **9/9 steps** incl. install → fresh-process invoke → restart persistence | `python scripts/e2e_demo.py` |

### Where it does **not** win (read this before quoting numbers)

The benchmark task is session-level detection of a seeded cloud-telemetry pattern,
scored with one fixed rule (F1) over seeds `[42, 7, 13]`:

| Arm | Description | Mean F1 |
|---|---|---|
| **A** | fixed classical pipeline (union of four rules) | **1.000** |
| B | independent workers, majority vote | 0.667 |
| C | agents as data, traced transformations | 0.667 |
| D | agents as operators processing agents | 0.418 |
| E | fused + coupled agents | 0.667 |
| F | dynamic graph from intermediate results | 0.667 |
| G | F with a Cirq decision operator | 0.667 |

**Arm A wins. The agent/quantum arms do not beat the classical baseline on this task.**
The mechanism is recorded: the second positive session is a single-signal attack (five
auth failures and nothing else), so OR-logic catches it and averaging fusion dilutes it
to 0.25 and misses it. That is a property of the fusion rule, not of agents. Ablations
confirm: disabling fusion and freezing operators each cost −0.167 F1, while removing
feedback costs 0.0 (the signals were already independent).

Cirq matrix decoding is also an honest negative: exhaustive classical search scores
**1.000**, the 2-qubit Cirq encoding scores **0.979** — a symmetric depolarizing channel
cannot reorder candidates by fidelity, so no advantage exists there. Quantum work here is
**classical simulation** and is labelled as such in every payload.

**No breakthrough is claimed.** The defensible results are: the detector pipeline works
on known-answer fixtures with zero false positives, and the skill lifecycle is real
(evidence → tests → install → fresh-process invoke → restart persistence).

---

## Quick start

### Windows

```powershell
cd qaccs-mcp
copy .env.example .env          # then paste VENICE_API_KEY
.\scripts\launch.ps1 -Test      # runs the suite first, then serves on :8000
.\scripts\launch.ps1 -Stdio     # stdio for a local MCP client
```

### Linux / macOS

```bash
cd qaccs-mcp
cp .env.example .env && $EDITOR .env
./scripts/launch.sh --test      # install, test, serve on ${PORT:-8000}
./scripts/launch.sh --stdio
```

### Docker

```bash
docker build -t qaccs-mcp:local .
docker run --rm -p 8000:8000 --env-file .env -v qaccs-data:/var/data qaccs-mcp:local
curl -s localhost:8000/healthz
```

### Smoke test the protocol by hand

```bash
curl -sS -X POST localhost:8000/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}'

curl -sS -X POST localhost:8000/mcp -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"telemetry_seeded_pattern","arguments":{"seed":42}}}'
```

---

## Models

Two Venice-hosted models, configured independently, **IDs passed through verbatim**
(no substitution, no fallback model, no silent retry against a different ID):

| Role | Default ID | Purpose |
|---|---|---|
| `proposer` | `glm-5-3-flash-uncensored` | proposes operators, experiments, rules |
| `critic` | `deepseek-v4-1-flash-1017-uncensored` | critiques results, asks for independent reruns |
| `captain` (Almo 0.1) | `glm-5-3-flash-uncensored` | Lab chatbox persona |

`CAPTAIN_MODEL` is pinned to Model 1 and can be overridden per deployment. Roles are
swappable at runtime (`venice_swap_roles`) for benchmarking.

`VENICE_API_KEY` and `VENICE_BASE_URL` are read from the environment only. Provider
errors, timeouts, empty completions and refusals are **recorded as run outcomes** —
never converted into a fake success. Pass/fail always comes from a deterministic
validator, a held-out fixture or a runtime record.

---

## Tool surface

`tools/list` groups (the full list is available at runtime):

* **lab** — `ping`, `get_server_info`, `server_health`, `capability_report`, `ask_captain`, `ask_hermes`
* **models** — `venice_verify`, `venice_propose`, `venice_critique`, `venice_swap_roles`, …
* **review** — 28 per-rule tools (`rule_py_eval`, `rule_rs_transmute`, `rule_js_innerhtml`, …), `review_code`, `remediate_code`, `verify_patch`, `review_known_answer`
* **artifact** — `inspect_bytes`, `inspect_local_file`, `artifact_signature_benchmark`, `artifact_similarity`, `synthetic_artifact_corpus`
* **telemetry** — `telemetry_seeded_pattern`, `telemetry_analyze`, `telemetry_normalize`, `telemetry_evidence`
* **graph / fusion / interop** — `run_graph`, `dynamic_graph`, `fork_graph`, `replay_compare`, `fuse_states`, `compare_execution_modes`, `interop_matrix`, `interop_checks`
* **quantum / matrix** — `quantum_superposition`, `quantum_entanglement`, `quantum_teleportation`, `quantum_noise_sweep`, `quantum_circuit_record`, `matrix_compare`, `matrix_recover`
* **skills / discovery** — `draft_skill_from_discovery`, `validate_skill`, `install_skill`, `quarantine_skill`, `rollback_skill`, `run_installed_skill`, `search_discovery_board`, `link_skill_to_discovery`
* **bench / runs** — `benchmark_arms`, `benchmark_ablations`, `benchmark_known_answer`, `benchmark_held_out`, `benchmark_control`, `run_event_log`, `compare_run_replay`

The Hermes toolbelt is a superset: every MCP tool plus granular engine operations
(`rule.*`, `artifact.probe.*`, `graph.*`, `fusion.*`, `telemetry.*`, `skill.*`, …).

---

## Architecture

```
server.py                 entry point: HTTP (:PORT, /mcp + /healthz) or --stdio
app/config.py             env config, model roles, public_model_info (no secrets)
app/venice.py             two-model gateway, verbatim IDs, redaction, outcomes
app/graph.py              versioned graph, agent-as-data/operator/author, fork+replay
app/fusion.py             state/operator/graph fusion, coupled vs shared vs independent
app/events.py             run-scoped typed event log, dense seq, deterministic digest
app/bench.py              arms A-G, ablations, control, known-answer, held-out
app/quantum.py            Cirq: superposition, CHSH witness, teleportation, noise sweep
app/interop.py            Python/JS/Rust workers, shared schema, boundary checks
app/cyber/rules.py        28 review rules (python/rust/javascript) with patches
app/cyber/review.py       review, behavioural probes, verified remediation
app/cyber/artifacts.py    format/entropy/strings, signatures, FP rate, path guard
app/cyber/telemetry.py    synthetic 3-source capture, normalise, correlate, detect, evidence
app/cyber/matrix.py       classical recovery vs Cirq encoding
app/skills.py             draft -> validate -> install -> quarantine -> rollback -> run
app/discovery.py          durable Discovery Board
app/agent.py              Hermes toolbelt (212 tools), planner, executor
app/tools/*.py            the 104 MCP tools, registered by import
app/storage.py            SQLite: runs, events, discoveries, skills, graph versions
interop/js/operator.mjs   JavaScript worker (scrubbed env, stdin/stdout JSON)
interop/rust/             Rust worker source (untested: no toolchain on the build host)
kali/setup-kali.sh        Kali analyst workstation provisioning (unverified)
```

---

## Skill lifecycle

1. `record_discovery` writes the hypothesis, seeds, measurements, model IDs and reproduction steps.
2. A finding becomes a skill **only** if its status is `reproduced`.
3. `draft_skill_from_discovery` writes `skill.py`, `test_skill.py`, `manifest.json`, `fixtures.json`.
4. `validate_skill` runs the tests in a **separate process with a scrubbed environment**;
   failures are **quarantined with the exact failing check** and cannot be installed.
5. `install_skill` copies into the lab registry and pins the version.
6. `run_installed_skill` invokes it; `rollback_skill` restores the previous version.

`skill_version_pins` records the skill versions, model IDs, operator versions and graph
versions a run used, so any result can be tied to the exact code that produced it.

---

## Security posture

* No credential is committed. `.env` is gitignored; Render injects `VENICE_API_KEY`.
* `venice.redact()` strips the key from every model reply before it leaves the process.
* Cross-language workers run with a **scrubbed environment** (no API keys), a wall-clock
  timeout, and a recorded execution boundary.
* `inspect_local_file` only reads inside the workspace, the data dir or the temp dir and
  refuses files above `MAX_FIXTURE_BYTES`.
* Artifact fixtures are **synthetic**; no real malware is used anywhere.
* `capability_report` states the boundary the server operates within.

---

## Known gaps (not hidden)

| Gap | Status |
|---|---|
| **Render deployment** | `Dockerfile` + `render.yaml` ready; **not deployed** — needs a Render API key. `plugin/manifest.json` already points at `https://qaccs-mcp.onrender.com`. |
| **Kali Linux workstation** | `kali/setup-kali.sh` provided (150+ packages); **unverified** — no hypervisor on the build host. |
| **Rust worker** | Toolchain present (cargo 1.99.1) but the **MSVC linker is missing**, so the worker compiles and fails at link. Reported as a build failure with the linker error, never simulated. Python ↔ JavaScript parity is verified. |
| **GitHub push** | The repo is private and no credential is stored on the build host (`git ls-remote` → *Repository not found*). Commits are local; push with your PAT. |
| **"Breakthrough"** | Not achieved and not claimed. Arm A beats every agent arm; Cirq does not beat exhaustive search. |
| **Venice key** | The pasted key is in plain-text chat history — **rotate it** and re-enter it only through Render env vars. |

---

## Push to your repository

```powershell
cd qaccs-mcp
git add -A
git commit -m "QAC Cybersecurity: 104 MCP tools, 212-tool toolbelt, verified skill lifecycle"
git branch -M main
git remote add origin https://github.com/OneNessTORBlockchain/QACCS-MCP.git
git push -u origin main      # paste the PAT as the password when prompted
```

The repository contains **no API keys**. Set `VENICE_API_KEY` in Render → Environment.

---

## Evidence

`evidence/` holds the raw records: `model_check.json` (provider verification),
`live_http.json` (protocol transcript), `e2e_report.json` (9-step demonstration with
every payload), `server_stdout.log` (uvicorn log from the live check).

License: proprietary, OneNess Technologies.


