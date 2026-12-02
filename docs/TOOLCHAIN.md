# TOOLCHAIN

Every version the image carries, and how each one is verified. `toolchain/pins.json`
is the machine-readable form; `tests/test_toolchain_pins.py` fails the suite if this
document, the pins file and the Dockerfile disagree.

## Resolved versions

The checksums were downloaded and hashed on the build host on 2026-12-02, and the
Dockerfile re-verifies every one with `sha256sum -c` before unpacking. A mismatch
aborts the build instead of producing a silently different image.

| Component | Version | Verified by |
|---|---|---|
| rust (rustc, cargo, std) | 1.85.0 | rustup minimal profile, pinned toolchain |
| solana platform-tools | v1.42.1 | sha256 `ae4e51c3…5f06` (367,743,139 B) |
| solana CLI + validator | v4.4.2 | sha256 `165d29fa…7b1b` (82,914,063 B) |
| anchor CLI | 1.2.2 | sha256 `e2c35a97…e741` (22,886,016 B) |
| foundry (forge, cast, anvil, chisel) | 1.10.1 | sha256 `577ba554…06bc` (131,411,237 B) |
| surfpool | 1.8.0 | sha256 `2431373c…9f46` (36,032,085 B) |
| node | 22.23.5 | sha256 `cdeb8670…d240` (31,062,912 B) |
| go | 1.24.5 | sha256 `10ad9e86…ecdc` (78,563,580 B) |
| lua (built from source) | 5.4.7 | sha256 `9fbf5e28…1e30` (374,097 B) |
| solc | 0.8.30 | sha256 `f3e987dc…28f7` (16,791,816 B) |
| @solana/web3.js | 3.2.1 | npm pin |
| @solana/spl-token | 0.4.15 | npm pin |
| tsx | 4.23.15 | npm pin |
| typescript | 7.0.2 | npm pin |
| solders / solana / web3 / eth-account / eth-abi / pycryptodome | see `requirements.lock` | exact pip pins |

Base images are pinned by digest, not tag:
`python:3.11.9-slim-bookworm@sha256:8fb099199b9f2d70…`,
`debian:12-slim@sha256:e67eeead736ff7bb…`.

## Stage split

`toolchain` (the builder) installs compilers, downloads and verifies the archives,
builds lua from source, installs the python venv and the npm packages, and then
compiles the bundled `sbf/counter` program once. Building it inside the builder proves
the SBF toolchain works *and* warms the crate registry, which is then copied to the
runtime so `cargo-build-sbf` still resolves dependencies with no network.

`runtime` receives finished trees only. It has no `build-essential`, no `make`, no
`.git`, no pip cache, no npm cache, no `target/` directories.

The runtime *does* keep rustc, cargo, go, clang and lua. That is deliberate: the
middleware executes generated operators in those languages, so removing them would
leave a middleware that cannot run. `clang` is accompanied only by the link inputs it
needs (`libc6-dev`, `binutils`), not by a full build system.

## Size

Budget is 3.5 GB and is enforced by `toolchain/pins.json`. Measured size is recorded
in `docs/DELIVERY.md` per build; the largest single contributor is `platform-tools`
(367 MB compressed, unpacked into `/opt/platform-tools`) because the SBF compiler is
a full LLVM toolchain.

## Offline behaviour

With `docker run --network none`, these paths work because nothing is fetched at run
time:

- `ability.rust_compile` (rustc + std are local)
- `ability.solana_build` (platform-tools cached, crate registry pre-warmed)
- every middleware target (go, clang, lua, node, python all local)
- `ability.evm_fork_up` / `ability.solana_fork_up` in local mode
- `cybernetics.corpus_fingerprint` (corpus index is a shipped file)

These need a network and say so when they do not have one: `--fork-url` forks,
`cybernetics.surface_map`, `cybernetics.backend_probe`, RPC-backed signing.

## Secrets

Nothing is baked. Keys arrive at run time through `SOLANA_KEYPAIR_PATH` and
`EVM_PRIVATE_KEY_PATH`; key files are enforced to mode 0600 on read and the bytes are
registered with the redactor, so they cannot appear in a tool result, a fork log or
`/healthz`.

## Reproducing

```bash
docker build --progress=plain -t qaccs-mcp:local .
docker run --rm --network none -v "$PWD":/w -w /w qaccs-mcp:local \
  python -c "from app import toolchain; print(toolchain.versions()['present'])"
docker run --rm qaccs-mcp:local id -u          # must not be 0
docker image inspect qaccs-mcp:local --format '{{.Size}}'
```
