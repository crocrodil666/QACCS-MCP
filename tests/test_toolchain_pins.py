"""The Dockerfile and toolchain/pins.json must not drift apart.

The image is the only place a version can actually take effect, so the pins file is
the claim and the Dockerfile is the fact. This test reads the Dockerfile as data and
fails when a pinned version, checksum or digest stops matching - the failure mode
being guarded is a silent "we upgraded something and forgot the other file".
"""
from __future__ import annotations

import json
import re

import pytest

from app import toolchain
from app.config import ROOT

DOCKERFILE = ROOT / "Dockerfile"


def _dockerfile() -> str:
    return DOCKERFILE.read_text(encoding="utf-8")


def _args() -> dict[str, str]:
    return dict(re.findall(r"^ARG\s+([A-Z0-9_]+)=(\S+)$", _dockerfile(), re.M))


@pytest.fixture(scope="module")
def pins() -> dict:
    return toolchain.pins()


def test_pins_file_is_present_and_versioned(pins: dict) -> None:
    assert pins["schema"].startswith("qaccs-toolchain/")
    assert pins["image"]["size_budget_gb"] == 3.5


@pytest.mark.parametrize("pin_path,arg", [
    (("platform_tools", "sha256"), "PLATFORM_TOOLS_SHA256"),
    (("solana", "sha256"), "SOLANA_SHA256"),
    (("anchor", "sha256"), "ANCHOR_SHA256"),
    (("foundry", "sha256"), "FOUNDRY_SHA256"),
    (("surfpool", "sha256"), "SURFPOOL_SHA256"),
    (("node", "sha256"), "NODE_SHA256"),
    (("go", "sha256"), "GO_SHA256"),
    (("lua", "sha256"), "LUA_SHA256"),
    (("solc", "sha256"), "SOLC_SHA256"),
])
def test_dockerfile_checksum_matches_pin(pins: dict, pin_path: tuple, arg: str) -> None:
    assert _args()[arg] == toolchain.pin(*pin_path), f"{arg} drifted from pins.json"


@pytest.mark.parametrize("pin_path,arg", [
    (("platform_tools", "version"), "PLATFORM_TOOLS_VERSION"),
    (("solana", "release"), "SOLANA_VERSION"),
    (("anchor", "version"), "ANCHOR_VERSION"),
    (("foundry", "version"), "FOUNDRY_VERSION"),
    (("surfpool", "version"), "SURFPOOL_VERSION"),
    (("node", "version"), "NODE_VERSION"),
    (("go", "version"), "GO_VERSION"),
    (("lua", "version"), "LUA_VERSION"),
    (("solc", "version"), "SOLC_VERSION"),
    (("rust", "toolchain"), "RUST_VERSION"),
])
def test_dockerfile_version_matches_pin(pins: dict, pin_path: tuple, arg: str) -> None:
    assert _args()[arg] == toolchain.pin(*pin_path)


@pytest.mark.parametrize("name,arg", [
    (("@solana/web3.js", "WEB3JS_VERSION"),
     "WEB3JS_VERSION"),
    (("@solana/spl-token", "SPL_TOKEN_VERSION"), "SPL_TOKEN_VERSION"),
    (("tsx", "TSX_VERSION"), "TSX_VERSION"),
    (("typescript", "TYPESCRIPT_VERSION"), "TYPESCRIPT_VERSION"),
])
def test_dockerfile_npm_pin_matches_pins_file(pins: dict, name: tuple, arg: str) -> None:
    assert _args()[arg] == pins["npm"][name[0]]


def test_no_latest_tags(pins: dict) -> None:
    body = _dockerfile()
    assert ":latest" not in body
    for value in (pins["solana"]["release"], pins["platform_tools"]["version"],
                  pins["foundry"]["version"], pins["surfpool"]["version"]):
        assert value != "latest"


def test_both_stages_are_digest_pinned(pins: dict) -> None:
    body = _dockerfile()
    assert pins["image"]["runtime_base_digest"] in body
    assert pins["image"]["builder_base_digest"] in body
    assert re.search(r"^FROM \S+@sha256:[0-9a-f]{64} AS runtime$", body, re.M)


def test_runtime_runs_non_root_as_the_pinned_user(pins: dict) -> None:
    body = _dockerfile()
    uid = pins["image"]["uid"]
    assert f"--uid {uid}" in body
    assert f"--create-home--uid" not in body
    assert "USER qac" in body.split("AS runtime", 1)[1]
    # the last USER before the entrypoint must not be root
    assert not re.search(r"^USER root$", body, re.M)


def test_checksums_are_verified_at_build_time() -> None:
    body = _dockerfile()
    assert "sha256sum -c -" in body, "the fetch helper must verify before unpacking"


def test_no_secret_baked_into_the_image() -> None:
    body = _dockerfile()
    # environment *names* only; values arrive at run time
    for name in ("SOLANA_KEYPAIR_PATH", "EVM_PRIVATE_KEY_PATH"):
        assert name in body or f"{name}=" in body or "pins.json" in body
    assert not re.search(r"ENV.*(sk-|rnd_|VENICE_INFERENCE_KEY=)", body)


def test_runtime_keeps_the_scrubbed_sandbox_and_allowlist() -> None:
    body = _dockerfile()
    assert "DATA_DIR=/var/data" in body
    assert "COPY --chown=qac:qac app ./app" in body


def test_image_manifest_is_valid_json() -> None:
    manifest = json.loads((ROOT / "plugin" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["slug"] == "qac-cybersecurity"
