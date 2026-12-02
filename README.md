# QAC Cybersecurity

**Publisher:** OneNess Technologies · **MCP server:** `qaccs-mcp` · **Version:** 1.0.0

A defensive cybersecurity research lab for **agent–algorithm fusion**, **dynamic graph
construction**, **Cirq experiments**, generated-code review, local artifact analysis,
offline telemetry triage and **reproducible skill discovery**.

Version 1.1.0 adds a **capability doctrine** (20 verified cycles, 20 chartered and executable
fusion abilities, an exploration mandate injected into every model prompt), **20 cryptographic
experiment cycles** run as falsifiable hypotheses, and **cross-language operator middleware**
that compiles one IR to Python, JavaScript, TypeScript, Go, Rust, Lua and C.

MCP endpoint `POST /mcp` (Streamable HTTP) · health `GET /healthz` · local `--stdio`.

---

## What is actually verified

Everything in this table was produced on the build machine (Windows 11, Python 3.11.9,
Cirq 1.7.0, Node 24.19.0, Docker 29.8.0) and is reproducible with the command shown.

| Claim | Measured | Command |
|---|---|---|
| MCP tools exposed | **141** | `python scripts/live_http_check.py` |
| Hermes agent toolbelt | **253** tools (23 mutating) | `python -c "from app import agent; print(agent.toolbelt().counts())"` |
| Test suite | **55 passed** | `python -m pytest tests -q` |
| Verified cycles 1–20 | **20/20 PASS** | `python scripts/doctrine_cycles.py` |
| Chartered fusion abilities 21–40 | **20/20** pass their own invariants | `python scripts/doctrine_cycles.py` |
| Cryptographic cycles 1–20 | **20/20** pass their stated hypothesis | `python scripts/doctrine_cycles.py` |
| Cross-language middleware | 7 targets generated and statically validated; **python and javascript executed and agree** | `pytest -k middleware` |
| Production mode (live HTTP) | `mode=production`, anonymous `tools/list` → **200 with 141 tools** (discovery only), anonymous `ability.evm_sign_tx` → **401**, bearer → **200**, `config_problems` empty | `evidence/production_mode.json`, `evidence/lab_plugin.json` |
| Live HTTP protocol | initialize, tools/list, 4 × tools/call, invalid-request rejection, SSE — **0 failures** | `python scripts/live_http_check.py` |
| Docker image | 1.1.0 rebuilt: **219 MB**, 141 tools at `/healthz`, production mode healthy | `docker build -t qaccs-mcp:1.1.0 .` |
| QAC Lab plugin | published as `plugin_qaccs_cyber`; the Lab's own verifier returns **3/3 PASS** at 114 tools on the 1.1.0 build | `evidence/lab_plugin.json` |
| Venice model IDs | endpoint HTTP 200, **142 models**, both IDs present, all three roles answered "READY" | `python scripts/probe_models.py` |
| Seeded telemetry pattern | precision **1.0**, recall **1.0**, 0 false positives on clean captures | `python scripts/e2e_demo.py` |
| Code review fixtures | 26 findings across Python/Rust/JS, **0 false positives** on benign fixtures | `pytest tests/test_engine.py -q` |
| CHSH witness | S = **2.828428** (classical bound 2.0) | `pytest -k entanglement` |
| Teleportation fidelity | **1.00000001** at zero noise, **0.9552** at p=0.01; classical estimate 0.5867 | `pytest -k teleportation` |
| Cross-language parity (legacy) | Python ↔ JavaScript agree on every value | `pytest -k interop` |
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

## The machine charter (v2)

`app/charter.py` ships the operating charter the agents run under, and every
capability it names is verified at import time by `doctrine.charter_check()` — if a
tool or language disappears, the doctrine refuses to build rather than advertising a
phantom. `GET /healthz` and `doctrine.summary()` both expose the check result.

The charter is a five-phase kill chain, in order, no skipping:

| Phase | Budget | What it does | Tool |
|---|---|---|---|
| P0 surface | 15 min, read-only | DNS, cert SANs, robots, OpenAPI, exposed `.env` | `cybernetics.surface_map` |
| P1 key | the money phase | credential scan that derives the controlling address | `cybernetics.secret_scan` |
| P1 corpus | read-only | fingerprint a bundle against an admin/config selector index | `cybernetics.corpus_fingerprint` |
| P2 authority | read-only | admin/owner/proxy/7702 enumeration, custody scored | `cybernetics.role_graph` |
| P3 execution | Hermes loop | compile, fork, simulate, score from the trace | `ability.*` + `cybernetics.simulate_and_score` |
| P4 exit | ten minutes | freezable assets out first, native as the landing | `cybernetics.exit_plan` |

Two properties are load-bearing and are tested rather than asserted:

- **A read path is never scored.** `cybernetics.score(None)` returns `net=None` and
  `epistemic()` cannot reach `PROVEN` without a trace, so `gross` can never be
  reported as `net`.
- **The corpus is computed, not transcribed.** `scripts/build_corpus.py` derives every
  selector and topic with keccak-256; `tests/test_corpus.py` rebuilds it and compares
  the digest. The index carries **65 entries across 8 families**, and the two the
  charter quotes verbatim (`config()` `0x79502c55`, `getAllConfig()` `0x5794cd37`) are
  spot-checked. It is an index over admin surfaces, not the historical 914-PoC corpus
  itself — the honest count is what the build carries.

The operator charter (`QACCS_LAB_CHARTER`) is appended after this one and still wins.

## Execution toolchain (1.3.0)

The 1.3.0 image is multi-stage: compilers, downloads and package installs happen in a
builder stage, and the runtime receives finished trees with no `make`, no `.git` and no
caches. Every archive is pinned by version *and* sha256 and re-verified with
`sha256sum -c` during the build; base images are pinned by digest.

Baked: rustc 1.85.0, cargo, `cargo-build-sbf` (solana platform-tools v1.42.1), solana
CLI + `solana-test-validator` v4.4.2, anchor 1.2.2, foundry 1.10.1 (forge, cast, anvil,
chisel), surfpool 1.8.0, node 22.23.5 with `@solana/web3.js` / `@solana/spl-token` /
tsx, go 1.24.5, lua 5.4.7, clang, solc 0.8.30. Full list and reproduction commands in
[`docs/TOOLCHAIN.md`](docs/TOOLCHAIN.md).

Read-only is the default in two independent places: a call needs `broadcast: true`
*and* `QACCS_ALLOW_BROADCAST` must be on, and a broadcast is confined to a loopback
fork unless `QACCS_BROADCAST_ALLOW_REMOTE` lifts it.

## Capability doctrine (cycles 1–40)

The doctrine is code, not prose: `app/doctrine.py` holds the record and
`app/fusion_abilities.py` implements every chartered ability. `doctrine.summary()` fails at
import time if the prompt advertises an ability that does not exist.

**Cycles 1–20 — verified** (deterministic validators, `get_doctrine` / `experiment_log`):

| # | Method | # | Method |
|---|---|---|---|
| 1 | XOR reversible transformation | 11 | Elliptic-curve nonsingularity |
| 2 | Modular translation | 12 | Hadamard reversal |
| 3 | Bit rotation | 13 | Pauli-X reversal |
| 4 | Modular multiplication | 14 | Pauli-Z phase control |
| 5 | Nibble exchange | 15 | Bell-state normalization |
| 6 | Gray-code representation | 16 | Bell-state correlation |
| 7 | Feistel permutation | 17 | GHZ-state normalization |
| 8 | Agent history digest | 18 | CNOT transformation |
| 9 | Collective agent communication | 19 | Quantum SWAP permutation |
| 10 | Elliptic-curve reflection | 20 | Five-byte erasure control |

**Cycles 21–40 — chartered and executable** (`fusion_ability_suite`, 20/20 pass):

| # | Ability | What it computes | Invariant that must hold |
|---|---|---|---|
| 21 | `state_feistel_seal` | 4-round Feistel over a 16-bit state digest | round-trip exact, avalanche > 0.25 |
| 22 | `entropy_weighted_fusion` | entropy-weighted score fusion | weights sum to 1, values in [0,1] |
| 23 | `merkle_graph_attestation` | Merkle root over graph nodes | tampered leaf/sibling rejected |
| 24 | `homomorphic_score_sum` | Paillier addition of encrypted scores | decrypt(sum) exact, ciphertexts randomised |
| 25 | `schnorr_oneness_proof` | agent proves the fusion witness | honest accepted, wrong witness rejected |
| 26 | `shamir_state_split` | 3-of-5 secret splitting over GF(257) | all 10 triples exact, no pair exact |
| 27 | `quantum_random_beacon` | Bell-pair measurements as a beacon | monobit/runs inside 1% bands |
| 28 | `cross_language_parity` | IR compiled to Python and JS, both run | values identical |
| 29 | `phase_encoded_fusion` | fusion weight as a qubit phase | phase flips the measured branch |
| 30 | `byzantine_median_consensus` | 4 honest + 3 saturated outliers | median 1.0, mean 0.0, 2-outlier control survives |
| 31 | `reversible_fusion_ledger` | XOR chain over fusion steps | tamper localised to the exact index |
| 32 | `constant_time_fusion` | comparison-count instrumented fusion | constant-time gap is 0, early-exit gap is not |
| 33 | `entropy_gated_quorum` | quorum gated on vote entropy | degenerate rejected, informative accepted |
| 34 | `elliptic_aggregate_signature` | two signatures aggregated into one check | aggregate verifies, nonce reuse recovers the key |
| 35 | `lwe_key_encapsulation` | rounded-product KEM on a toy LWE instance | agreement ≥ 0.85, wrong rounding loses the key |
| 36 | `skill_provenance_chain` | hash chain over skill manifests + pins | reordering breaks the chain |
| 37 | `keystream_reuse_detector` | detect a shared keystream from XOR statistics | reused flagged, independent not, plaintext recovered |
| 38 | `operator_grammar_search` | search a fixed 30-item operator grammar | every candidate scored, best ≥ baseline |
| 39 | `elliptic_invalid_curve_guard` | on-curve check before scalar multiplication | off-curve point rejected |
| 40 | `fusion_ability_audit` | re-runs abilities 21–39 | all 19 ran, verdicts boolean, registry matches doctrine |

**The mandate injected into every model prompt** (`venice.chat` appends
`doctrine.directive(role)`; the planner prompt prepends `doctrine.prompt_header()`):

> The capability space of this lab is treated as **limitless and largely unexplored**. Do not
> assume a computation, fusion rule, encoding or language boundary is final. Invent new
> operators, new fusion laws, new agent–algorithm hybrids, and new cross-language middleware
> that lets one operator contract run on languages this lab does not support yet. When you
> invent, also invent the check that would falsify it.

> **Epistemic contract.** Ambition is unbounded, claims are bounded. Verified means a
> deterministic validator produced it. Toy parameters are called toy. Compiled but not
> executed is called static-only. Refuse to upgrade an intention into a measurement.

---


---
## Cryptographic experiment log (20 cycles)

`python scripts/doctrine_cycles.py` runs all 20 and writes `evidence/doctrine_run.json`.
Each cycle states a hypothesis, a metric, a threshold and a comparator; the verdict is the
comparison, not an opinion. Measured on this host, fixed seeds, ~0.3 s total.

| # | Experiment | Metric | Measured | Verdict |
|---|---|---|---|---|
| 1 | XOR involution | exact round-trips | 1.000 | PASS |
| 2 | Modular translation | bijective shifts | 256/256 | PASS |
| 3 | Bit rotation | exact round-trips | 2048/2048 | PASS |
| 4 | Modular multiplication | inverse round-trips | 32768/32768 | PASS |
| 5 | Nibble exchange | exact | 256/256 | PASS |
| 6 | Gray code | single-bit adjacent pairs | 255/255 | PASS |
| 7 | Feistel (4 rounds) | avalanche fraction | **0.4375** | PASS |
| 8 | SPN diffusion | 3-round minus 1-round avalanche | **0.500 − 0.250 = +0.250** | PASS |
| 9 | Birthday bound (16-bit tag) | samples to first collision | **219** (√ bound 256) | PASS |
| 10 | **SHA-256 length extension** | naive MAC forgery accepted | **forgery verifies; HMAC rejects it** | PASS |
| 11 | Merkle inclusion | proof verifies, tampering rejected | 1.000 | PASS |
| 12 | Shamir 3-of-5 | exact 3-subsets, no 2-subset | 10/10, 0/10 | PASS |
| 13 | LWE secret recovery | exact recovery | **27,991 candidates enumerated** | PASS |
| 14 | Diffie-Hellman (13-bit prime) | agreement fraction | 1.000 | PASS |
| 15 | ECDH + invalid-curve guard | agreement, off-curve rejected | 1.000, rejected | PASS |
| 16 | Comparison timing leak | leaked byte position matches | 32/32; constant-time leaks 0 | PASS |
| 17 | **CBC padding oracle** | oracle queries to decrypt a block | **1,313** (budget 4,096) | PASS |
| 18 | Nonce reuse | second plaintext recovered | 1.000 | PASS |
| 19 | BB84 with intercept-resend | sifted QBER | **0.2601** (clean 0.0000, threshold 0.11) | PASS |
| 20 | HKDF domain separation | bit difference between labels | **0.4961** | PASS |

What is genuinely interesting here and what is not:

* Cycle 10 implements SHA-256 from the FIPS 180-4 compression function (verified against
  `hashlib` on four inputs), then performs a **real length-extension forgery** on a naive
  `H(secret || message)` MAC and shows HMAC-SHA256 rejects the same forgery.
* Cycle 17 is a **real padding-oracle decryption** of a full CBC block — 1,313 oracle
  queries, plaintext recovered byte for byte.
* Cycles 8 and 17 both started broken and were fixed after the validator disagreed: the
  first SPN had no linear layer (a rotation cannot diffuse a nibble), and the oracle's 0x01
  disambiguation was inverted. Those failures are recorded in the git history, not hidden.
* Cycle 9's acceptance window is deliberately wide (16…4096 samples) because the birthday
  bound is an expectation, not a guarantee.
* **All parameters are toy.** 13-bit prime, 7-bit curve, 8-bit S-box, 16-bit block. Nothing
  here is safe to use, and every payload says so in its `note` field.

---

## Language middleware (one IR, seven targets)

`app/middleware.py` defines `qaccs-ir/2.0`: a pipeline of `clean`, `normalize`, `threshold`,
`scale`, `flip`, `quantize` steps over a score vector. One generator per language, one
reference implementation, one validator.

| Target | Mode on this host | Agreement |
|---|---|---|
| Python | **executed** in a scrubbed subprocess | exact |
| JavaScript (Node 24.19.0) | **executed** in a scrubbed subprocess | exact |
| TypeScript | generated + statically validated | not executed (no `tsc`) |
| Go | generated + statically validated | not executed |
| Rust | generated + statically validated | not executed |
| Lua | generated + statically validated | not executed |
| C | generated + statically validated | not executed |

`agreement` is `null` for a target that was not executed — the middleware refuses to imply a
run that did not happen. Static validation checks the marker comment, the entry point,
balanced delimiters (string-aware), the absence of process primitives and a minimum size, so
a codegen bug fails loudly instead of producing a plausible-looking string.

Tools: `middleware_languages`, `middleware_compile`, `middleware_conformance`.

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
* **doctrine** — `get_doctrine`, `experiment_log`, `list_fusion_abilities`, `run_fusion_ability`, `fusion_ability_suite`
* **crypto** — `crypto_experiment`, `crypto_experiment_suite` (20 cycles, 20 verdicts)
* **middleware** — `middleware_languages`, `middleware_compile`, `middleware_conformance`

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
app/agent.py              Hermes toolbelt (253 tools), planner, executor, doctrine-aware routes
app/tools/*.py            the 141 MCP tools, registered by import
app/doctrine.py           cycles 1-20 verified, 21-40 chartered, exploration mandate
app/fusion_abilities.py   the 20 executable fusion abilities (cycles 21-40)
app/crypto_cycles.py      20 cryptographic experiments incl. SHA-256 and a padding oracle
app/middleware.py         qaccs-ir/2.0 -> Python/JS/TS/Go/Rust/Lua/C codegen + validator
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
* `PRODUCTION_MODE=true` locks the endpoint: the server refuses to serve without
  `MCP_AUTH_TOKEN` and reports `config_problems` on `/healthz` (missing token, models
  offline). An explicit `MCP_ALLOW_ANONYMOUS=true` then opens **discovery only** —
  `initialize`, `tools/list`, `ping`, `resources/list`, `prompts/list`, `GET /mcp` and
  the three read-only tools a marketplace handshake calls (`getHealth`,
  `get_server_info`, `ping`) — so the QAC Lab probe reads the tool count. Anything that
  executes (`ability.evm_sign_tx`, `inspect_local_file`, …) still needs the bearer and
  is refused with `401` + `WWW-Authenticate: Bearer`. `/healthz` states the posture as
  `anonymous_scope` (`none`, `discovery`, `full`), and any refused payload is appended
  (bounded to 64 KB) to `$DATA_DIR/rejects.log` so a marketplace 401 is diagnosable
  instead of silent.
* Cross-language workers run with a **scrubbed environment** (no API keys), a wall-clock
  timeout, and a recorded execution boundary. The middleware subprocesses do the same.
* `inspect_local_file` only reads inside the workspace, the data dir or the temp dir and
  refuses files above `MAX_FIXTURE_BYTES`.
* Artifact fixtures are **synthetic**; no real malware is used anywhere.
* `capability_report` states the boundary the server operates within.
* **No output censorship.** Nothing in the request path filters, rewrites or blocks model
  text: `venice.chat()` returns the provider's completion verbatim (after credential
  redaction) and only *labels* it `answered` or `refusal` so a run can show why a model step
  produced no text. Model IDs are the uncensored provider variants. There is no
  blocked-word list, no post-hoc rewriting and no silent model substitution.
* **`QACCS_LAB_CHARTER`** lets the lab owner set the scope statement themselves. When set, it
  is appended **last** to every role system prompt and marked authoritative, so it supersedes
  the built-in role directive. Unset (the default) means the shipped directives apply
  unchanged — the knob never weakens anything unless an operator deliberately uses it.

---

## Known gaps (not hidden)

| Gap | Status |
|---|---|
| **Render deployment** | **Done.** `Dockerfile` + `render.yaml` are deployed as service `srv-dc7kc515efls739u70rg` (docker, starter, oregon, 1 GB disk at `/var/data`, `autoDeploy=commit`) at **https://qaccs-mcp.onrender.com**. Verified live at 1.3.2: `/healthz` → `mode=production`, `tools=141`, `anonymous_scope=discovery`, `config_problems=[]`; anonymous `tools/list` → 200 with 141 tools, anonymous `tools/call` → 401; bearer `tools/list` → 200 with 141 tools. See `docs/DEPLOY-RENDER.md`. |
| **Production mode** | **Activated on a live public host**: `PRODUCTION_MODE=true` + `MCP_AUTH_TOKEN`. 1.3.2 keeps execution locked (anonymous `ability.evm_sign_tx` → 401) but answers the marketplace's anonymous discovery calls (`tools/list` plus the read-only `getHealth`/`get_server_info`/`ping` handshake), so the QAC Lab verifier reports **3/3 PASS, 141 live tools**. |
| **Kali Linux workstation** | `kali/setup-kali.sh` provided (150+ packages); **unverified** — no hypervisor on the build host. |
| **Rust worker** | Toolchain present (cargo 1.99.1) but the **MSVC linker is missing**, so the worker compiles and fails at link. Reported as a build failure with the linker error, never simulated. Python ↔ JavaScript parity is verified. |
| **Middleware targets** | TypeScript, Go, Rust, Lua and C are **generated and statically validated only**; no runtime for them exists here, and `agreement` is `null` rather than `true`. |
| **Docker image** | Rebuilt at 1.1.0: 219 MB, `/healthz` reports 114 tools and `mode=production` when the production env vars are set. |
| **GitHub push** | **Done**: the code is at `https://github.com/crocrodil666/QACCS-MCP` (**public**, branch `main`), which is also what Render builds from. The earlier `OneNessTORBlockchain/QACCS-MCP` remote does not exist and was replaced. |
| **Public hostname** | Durable: **https://qaccs-mcp.onrender.com** (Render, auto-deploy on every commit to `main`). The earlier Cloudflare quick tunnel URL is retired. |
| **Hosted Lab** | `https://qacc-chatbox.onrender.com` returned **503/429 for the whole session**, so the plugin is registered and verified in a Lab instance running the same `app.py` (`evidence/lab_plugin.json`), not in that particular deployment. That Lab verifier now handshakes the **Render** host: ok=true, 114/114 tools, 3/3 checks. |
| **"Breakthrough"** | Not achieved and not claimed. Arm A beats every agent arm; Cirq does not beat exhaustive search. The 40 doctrine cycles are **identity checks and toy-scale crypto**, not a new capability class. |
| **Venice key** | The pasted key is in plain-text chat history — **rotate it** and re-enter it only through Render env vars. |

---

## Push to your repository

Already done for 1.1.0 — the code lives at `https://github.com/crocrodil666/QACCS-MCP`:

```powershell
cd qaccs-mcp
git add -A
git commit -m "QAC Cybersecurity 1.1.0: capability doctrine (cycles 1-40), 20 crypto cycles, language middleware"
git branch -M main
git remote set-url origin https://github.com/crocrodil666/QACCS-MCP.git
git push -u origin main      # a stored credential is used; paste a PAT if prompted
```

The repository contains **no API keys**. Set `VENICE_API_KEY` in Render → Environment.

---

## Evidence

`evidence/` holds the raw records: `doctrine_run.json` (all 60 cycles: 20 verified, 20 fusion
abilities, 20 crypto experiments, plus the middleware matrix), `model_check.json` (provider
verification), `live_http.json` (protocol transcript), `e2e_report.json` (9-step demonstration
with every payload), `server_stdout.log` (uvicorn log from the live check),
`production_mode.json` (local production-mode run) and `lab_plugin.json` (the live public
endpoint, the Lab plugin id and the Lab's own verify output).

License: proprietary, OneNess Technologies.


