# syntax=docker/dockerfile:1.7
#
# QACCS 1.2.0 - execution-capable image.
#
# Two stages. Everything that compiles, downloads or builds happens in `toolchain`;
# the runtime stage receives finished trees and carries no build system of its own
# (no make, no package caches, no .git).
#
# The compilers that *are* in the runtime (rustc, cargo, go, clang, lua) are there
# because the middleware executes generated operators in those languages. That is
# the whole reason this image is large; a smaller image would be a middleware that
# cannot run. Nothing else from the builder survives.
#
# Every version and sha256 below is mirrored from toolchain/pins.json, and
# tests/test_toolchain_pins.py fails if the two ever disagree. No tag says `latest`.
#
# Secrets are never baked: keys arrive at run time through SOLANA_KEYPAIR_PATH /
# EVM_PRIVATE_KEY_PATH, so the image is identical on every host.

ARG BUILD_BASE=debian:12-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e

# ---------------------------------------------------------------------------
# Stage 1: toolchain. Pinned, checksum-verified, pruned, stripped.
# ---------------------------------------------------------------------------
FROM ${BUILD_BASE} AS toolchain

ARG RUST_VERSION=1.85.0
ARG PLATFORM_TOOLS_VERSION=v1.42.1
ARG PLATFORM_TOOLS_SHA256=ae4e51c3fc2ad6638dfad54f8eed4c6854e36ff81b3ff7015a5eb9ce1a045f06
ARG SOLANA_VERSION=v4.4.2
ARG SOLANA_SHA256=165d29fa81f8a0bce57c647124e38b3e0f1a03fedbb29c2d197df1a780467b1b
ARG ANCHOR_VERSION=1.2.2
ARG ANCHOR_SHA256=e2c35a973bcfe476f3a89b120e99820f917229faf33d3e71f6625bd94199e741
ARG FOUNDRY_VERSION=1.10.1
ARG FOUNDRY_SHA256=577ba5548f74748c7e75bd324a98084b8812b1a34001b5c9527c832975ad06bc
ARG SURFPOOL_VERSION=1.8.0
ARG SURFPOOL_SHA256=2431373caf9445f1e7fabfa4c1ab198381879124843d20678b16df77c2139f46
ARG NODE_VERSION=22.23.5
ARG NODE_SHA256=cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8
ARG GO_VERSION=1.24.5
ARG GO_SHA256=10ad9e86233e74c0f6590fe5426895de6bf388964210eac34a6d83f38918ecdc
ARG LUA_VERSION=5.4.7
ARG LUA_SHA256=9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30
ARG SOLC_VERSION=0.8.30
ARG SOLC_SHA256=f3e987dc6ecebd4bd350c48edcbc320b46cf9e3109bd3fc3d88f1acaf4c428f7
ARG WEB3JS_VERSION=3.2.1
ARG SPL_TOKEN_VERSION=0.4.15
ARG TSX_VERSION=4.23.15
ARG TYPESCRIPT_VERSION=7.0.2

ENV DEBIAN_FRONTEND=noninteractive \
    CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    GOROOT=/opt/go \
    PATH=/usr/local/cargo/bin:/opt/go/bin:/opt/node/bin:/opt/bin:/usr/local/bin:/usr/bin:/bin

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl xz-utils bzip2 build-essential pkg-config \
      libssl-dev zlib1g-dev file unzip jq python3 python3-venv python3-pip \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/build

# One helper: download, verify the expected sha256, keep the file. A checksum
# mismatch aborts the build here rather than surfacing as a mystery at run time.
RUN printf '%s\n' \
    '#!/bin/bash' \
    'set -euo pipefail' \
    'url="$1"; sha="$2"; out="$3"' \
    'curl -fsSL --retry 3 --retry-delay 2 -o "$out" "$url"' \
    'echo "${sha}  ${out}" | sha256sum -c - >/dev/null' \
    'echo "verified ${out}"' \
    > /usr/local/bin/fetch && chmod +x /usr/local/bin/fetch

# --- rust (minimal profile: rustc + cargo + std, no docs, no clippy) ---------
RUN curl -fsSL -o rustup-init "https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init" \
 && chmod +x rustup-init \
 && ./rustup-init -y --no-modify-path --profile minimal --default-toolchain "${RUST_VERSION}" >/dev/null \
 && rm -f rustup-init \
 && rustup component add llvm-tools-preview >/dev/null \
 && rm -rf "${RUSTUP_HOME}/downloads" "${RUSTUP_HOME}/tmp" \
 && find "${RUSTUP_HOME}/toolchains" -maxdepth 4 -type d -name doc -prune -exec rm -rf {} + \
 && find "${RUSTUP_HOME}/toolchains" -maxdepth 4 -type d -name src -prune -exec rm -rf {} +

# --- solana platform-tools (the SBF compiler kit cargo-build-sbf drives) -----
RUN set -eux; fetch "https://github.com/anza-xyz/platform-tools/releases/download/${PLATFORM_TOOLS_VERSION}/platform-tools-linux-x86_64.tar.bz2" \
          "${PLATFORM_TOOLS_SHA256}" platform-tools.tar.bz2; \
    bzip2 -dkf platform-tools.tar.bz2; \
    mkdir -p /opt/platform-tools; \
    tar -xf platform-tools.tar -C /opt/platform-tools --strip-components=1 --no-same-owner; \
    rm -f platform-tools.tar platform-tools.tar.bz2; \
    rm -rf /opt/platform-tools/dependencies/*/include /opt/platform-tools/llvm*/share \
           /opt/platform-tools/rust/share; \
    du -sh /opt/platform-tools

# --- solana cli + validator ------------------------------------------------
RUN set -eux; fetch "https://github.com/anza-xyz/agave/releases/download/${SOLANA_VERSION}/solana-release-x86_64-unknown-linux-gnu.tar.bz2" \
          "${SOLANA_SHA256}" solana.tar.bz2; \
    bzip2 -dkf solana.tar.bz2; \
    mkdir -p /opt/solana; \
    tar -xf solana.tar -C /opt/solana --strip-components=1 --no-same-owner; \
    rm -f solana.tar solana.tar.bz2; \
    mkdir -p /opt/bin; \
    for b in solana solana-keygen solana-test-validator cargo-build-sbf cargo-test-sbf spl-token; do \
      if [ -f "/opt/solana/bin/$b" ]; then cp "/opt/solana/bin/$b" /opt/bin/; fi; done; \
    rm -rf /opt/solana

# --- anchor ----------------------------------------------------------------
RUN fetch "https://github.com/coral-xyz/anchor/releases/download/v${ANCHOR_VERSION}/anchor-${ANCHOR_VERSION}-x86_64-unknown-linux-gnu" \
          "${ANCHOR_SHA256}" anchor \
 && install -m 0755 anchor /opt/bin/anchor

# --- foundry (forge, cast, anvil, chisel) ----------------------------------
RUN fetch "https://github.com/foundry-rs/foundry/releases/download/v${FOUNDRY_VERSION}/foundry_v${FOUNDRY_VERSION}_linux_amd64.tar.gz" \
          "${FOUNDRY_SHA256}" foundry.tar.gz \
 && mkdir -p /tmp/build/foundry \
 && tar -xzf foundry.tar.gz -C /tmp/build/foundry \
 && for b in forge cast anvil chisel; do install -m 0755 "/tmp/build/foundry/$b" "/opt/bin/$b"; done \
 && rm -rf foundry.tar.gz foundry

# --- surfpool (Solana fork engine) ----------------------------------------
RUN fetch "https://github.com/txtx/surfpool/releases/download/v${SURFPOOL_VERSION}/surfpool-linux-x64.tar.gz" \
          "${SURFPOOL_SHA256}" surfpool.tar.gz \
 && mkdir -p /tmp/build/surfpool \
 && tar -xzf surfpool.tar.gz -C /tmp/build/surfpool \
 && install -m 0755 "$(find /tmp/build/surfpool -type f -name 'surfpool*' -perm -u+x | head -1)" /opt/bin/surfpool \
 && rm -rf surfpool.tar.gz /tmp/build/surfpool

# --- solc ----------------------------------------------------------------
RUN fetch "https://binaries.soliditylang.org/linux-amd64/solc-linux-amd64-v${SOLC_VERSION}+commit.73712a01" \
          "${SOLC_SHA256}" solc \
 && install -m 0755 solc /opt/bin/solc

# --- node 22 + the JS SDK surface + tsx -----------------------------------
RUN set -eux; fetch "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-x64.tar.xz" \
          "${NODE_SHA256}" node.tar.xz; \
    mkdir -p /opt/node; \
    tar -xJf node.tar.xz -C /opt/node --strip-components=1 --no-same-owner; \
    rm -f node.tar.xz; \
    rm -rf /opt/node/include /opt/node/share/doc /opt/node/share/man \
           /opt/node/CHANGELOG.md /opt/node/README.md; \
    npm install --global --no-fund --no-audit >/dev/null \
      "@solana/web3.js@${WEB3JS_VERSION}" "@solana/spl-token@${SPL_TOKEN_VERSION}" \
      "tsx@${TSX_VERSION}" "typescript@${TYPESCRIPT_VERSION}"; \
    npm cache clean --force >/dev/null 2>&1 || true; \
    node --version; tsx --version | head -1

# --- go (std sources kept: `go build` needs them; docs/tests dropped) -----
RUN fetch "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" "${GO_SHA256}" go.tar.gz \
 && tar -xzf go.tar.gz -C /opt \
 && rm go.tar.gz \
 && rm -rf /opt/go/test /opt/go/doc /opt/go/api /opt/go/misc /opt/go/lib

# --- lua 5.4 (built from source, installed under the Debian binary name) --
RUN fetch "https://www.lua.org/ftp/lua-${LUA_VERSION}.tar.gz" "${LUA_SHA256}" lua.tar.gz \
 && tar -xzf lua.tar.gz \
 && rm lua.tar.gz \
 && make -C "lua-${LUA_VERSION}" linux MYCFLAGS="-O2 -fPIC" >/dev/null \
 && install -m 0755 "lua-${LUA_VERSION}/src/lua" /opt/bin/lua5.4 \
 && ln -sf /opt/bin/lua5.4 /opt/bin/lua \
 && rm -rf "lua-${LUA_VERSION}"

# --- strip what stripping cannot break ------------------------------------
# Only /opt/bin. rustup's shared objects break under *both* `--strip-unneeded` and
# `--strip-debug` (verified: rustc segfaults immediately afterwards), so the rustup
# tree keeps its debug info and is simply left alone.
RUN for f in /opt/bin/* ; do if file "$f" | grep -q ELF; then strip --strip-unneeded "$f" || true; fi; done \
 && find /opt -type d -name '__pycache__' -prune -exec rm -rf {} + 2>/dev/null || true

# --- python dependencies into a self-contained venv -----------------------
COPY requirements.lock /tmp/build/requirements.lock
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --no-compile -r /tmp/build/requirements.lock \
 && find /opt/venv -type d -name '__pycache__' -prune -exec rm -rf {} + \
 && find /opt/venv -type d -name 'tests' -prune -exec rm -rf {} +

# --- prove the toolchain works before anything is copied to the runtime ---
COPY sbf /tmp/build/sbf
RUN set -eux; \
    export HOME=/tmp/build/home; mkdir -p "$HOME/.cache/solana/${PLATFORM_TOOLS_VERSION}"; \
    ln -s /opt/platform-tools "$HOME/.cache/solana/${PLATFORM_TOOLS_VERSION}/platform-tools"; \
    rustc --version; cargo --version; go version; lua5.4 -v; clang --version | head -1; \
    node --version; tsx --version | head -1; forge --version; anvil --version; \
    solana --version; solana-test-validator --version; surfpool --version | head -1; \
    solc --version | tail -1; \
    cd /tmp/build/sbf/counter; rm -rf target; \
    cargo-build-sbf --tools-version "${PLATFORM_TOOLS_VERSION}" 2>&1 | tail -4; \
    ls -l target/deploy/; \
    test -n "$(ls target/deploy/*.so 2>/dev/null)"

# The counter fixture has no dependencies, so cargo-build-sbf keeps its registry inside
# platform-tools and no $HOME/.cargo appears. Create the directory the runtime expects
# and keep any registry that a dependency-carrying crate would have left behind.
RUN set -eu; if [ -d /tmp/build/home/.cargo/registry ]; then \
        cp -a /tmp/build/home/.cargo/registry /opt/cargo-home-registry; fi; \
    mkdir -p /opt/cargo-home-registry; rm -rf /opt/cargo-home/target

# ---------------------------------------------------------------------------
# Stage 2: runtime. Non-root, no build system, no caches from the builder.
# ---------------------------------------------------------------------------
FROM python:3.11.9-slim-bookworm@sha256:8fb099199b9f2d70342674bd9dbccd3ed03a258f26bbd1d556822c6dfc60c317 AS runtime

ARG SOLANA_PLATFORM_TOOLS_VERSION=v1.42.1

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PATH=/opt/venv/bin:/opt/bin:/usr/local/cargo/bin:/opt/go/bin:/opt/node/bin:/usr/local/bin:/usr/local/sbin:/usr/sbin:/usr/bin:/sbin:/bin \
    CARGO_HOME=/usr/local/cargo \
    RUSTUP_HOME=/usr/local/rustup \
    GOROOT=/opt/go \
    PORT=8000 \
    DATA_DIR=/var/data \
    PUBLIC_BASE_URL=http://localhost:8000 \
    HOME=/home/qac \
    # /opt/venv ships packages but its bin/python symlinks point at the builder's
    # interpreter and do not survive COPY --from, so the base python is used with
    # the venv's site-packages on the path.
    PYTHONPATH=/opt/venv/lib/python3.11/site-packages

# Runtime libraries only: libgomp1 for scipy, libssl3 for the validators, and the
# clang link inputs (crt objects, headers, ld) because C is a middleware target.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      libgomp1 libssl3 libc6-dev binutils clang ca-certificates \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/*

# toolchains, in dependency order
COPY --from=toolchain /usr/local/cargo /usr/local/cargo
COPY --from=toolchain /usr/local/rustup /usr/local/rustup
COPY --from=toolchain /opt/platform-tools /opt/platform-tools
COPY --from=toolchain /opt/bin /opt/bin
COPY --from=toolchain /opt/node /opt/node
COPY --from=toolchain /opt/go /opt/go
COPY --from=toolchain /opt/venv /opt/venv
COPY --from=toolchain /opt/cargo-home-registry /usr/local/cargo/registry

# The SBF toolchain resolves platform-tools at this exact path under $HOME.
RUN mkdir -p "/home/qac/.cache/solana/${SOLANA_PLATFORM_TOOLS_VERSION}" \
 && ln -s /opt/platform-tools "/home/qac/.cache/solana/${SOLANA_PLATFORM_TOOLS_VERSION}/platform-tools"

RUN useradd --create-home --uid 10002 --shell /bin/bash qac \
 && mkdir -p /var/data /app/artifacts \
 && chown -R qac:qac /var/data /app /home/qac /usr/local/cargo

WORKDIR /app

# application
COPY --chown=qac:qac app ./app
COPY --chown=qac:qac interop ./interop
COPY --chown=qac:qac sbf ./sbf
COPY --chown=qac:qac corpus ./corpus
COPY --chown=qac:qac toolchain ./toolchain
COPY --chown=qac:qac skills ./skills
COPY --chown=qac:qac requirements.txt requirements.lock ./
COPY --chown=qac:qac server.py ./
COPY --chown=qac:qac plugin ./plugin

USER qac

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=6s --start-period=40s --retries=3 \
    CMD python -c "import os,urllib.request,sys; \
sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('PORT','8000'), timeout=5).status==200 else 1)"

ENTRYPOINT ["python", "server.py"]
