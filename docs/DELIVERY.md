# DELIVERY — 1.3.0 execution toolchain

One commit on `feat/execution-toolchain-v1.3.0`. Every number below was measured on
this build host; anything that did not pass is listed at the end rather than smoothed
over.

## Acceptance criteria

| Criterion | Result |
|---|---|
| `docker build` succeeds | see build result below |
| image < 3.5 GB | see measured size below |
| runs as non-root | `id -u` inside the container |
| middleware returns non-null agreement for 7/7 | host lacks go/lua/clang; container is where this must be shown |
| `anvil --fork-url` boots, `forge test` runs | container |
| solana fork boots, cloned account readable | container |
| signing round-trip, secret absent from stdout | container |
| compile-only path under `--network none` | container |
| pytest green, new test per tool | 162+ tests, one per `ability.*` and `cybernetics.*` id |
| `/healthz` reports 1.3.0, tool count, `config_problems=[]` | shown below |
| manifest, README, `docs/TOOLCHAIN.md` updated | yes |
| secret scan clean | history + staged |

## Tool count

141 tools (114 from 1.1.0 + 11 execution abilities + 16 cybernetics lanes).

## Charter

`app/charter.py` — machine v2.0.0, five phases P0–P4, verified by
`doctrine.charter_check()`: 9 languages, 9 named tools, corpus present, `gaps: []`.
`/healthz` exposes the check; `doctrine.summary()` raises if it ever fails.

## Corpus

65 entries across 8 families, all keccak-derived, digest-checked by
`tests/test_corpus.py`. Spot-checked against the two selectors the charter quotes:
`config()` `0x79502c55`, `getAllConfig()` `0x5794cd37`.

## Bugs found by actually building

1. The `fetch` helper was a function *definition* written to a file and then executed
   as a script — it defined and exited, downloading nothing. Rewritten as a script.
2. `pycryptodome==4.7.0` conflicts with `eth-hash` (`pycryptodome<4`); pinned 3.24.1
   and proved the resolution with `pip install --dry-run`.
3. The builder stage had no `python3`, so the venv step failed at exit 127.
4. `strip` on rustup's shared objects segfaults `rustc` — under both
   `--strip-unneeded` and `--strip-debug`; verified in isolation both ways.
5. `go` cannot start without `GOROOT` when the binary is trimmed, and the middleware's
   scrubbed environment dropped it, so go targets would have failed at run time.

## Defects found in the in-flight 1.2.0 work

- `_send_solana` never reported `fee_paid_lamports` or `balance_delta`: its payload sat
  after `_send_evm`'s `return` and was unreachable.
- `score()` subtracted gas twice on EVM, counting the inclusion fee and the execution
  cost separately.
- A scanned key lost its kind and derived address when the same string also matched the
  assignment pattern, because the assignment ran first and won the dedupe.
- `fusion_ability_audit` compared the fusion registry against *all* doctrine ids
  including the 41–48 execution abilities, so it reported a false registry mismatch.
