"""Pinned toolchain inventory, safe process execution and secret hygiene.

Every compiler, fork engine and signer the lab drives is named in
``toolchain/pins.json`` - one file, no ``latest`` tags. The runtime image is
built from those pins and :func:`versions` reports what actually resolved on
this host, so a claim about a compiler is always backed by a version string
that a process printed.

Two rules are enforced here rather than trusted to callers:

* **No secret leaves.** Every captured stream passes through :func:`redact`,
  which removes secret-shaped environment values, registered key material,
  bearer tokens and raw keypair arrays.
* **No inherited credentials.** Child processes get :func:`scrubbed_env`: a
  PATH/HOME/locale core plus toolchain variables only. Nothing whose name
  looks like a credential is ever forwarded.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .config import ROOT

PINS_PATH = ROOT / "toolchain" / "pins.json"

#: Environment variable names that must never reach a child process.
_SECRET_NAME = re.compile(
    r"(API_?KEY|SECRET|TOKEN|PASSW|PRIVATE_?KEY|MNEMONIC|SEED|CREDENTIAL)", re.I)

#: Variables that are safe (or required) for a hermetic toolchain invocation.
_ALLOWED_NAMES = {
    "PATH", "HOME", "LANG", "LANGUAGE", "LC_ALL", "TZ", "TERM", "TMPDIR",
    "LD_LIBRARY_PATH", "SYSTEMROOT", "SYSTEMDRIVE", "COMSPEC", "PATHEXT",
    "TEMP", "TMP", "USERPROFILE", "PYTHONPATH", "VIRTUAL_ENV",
}
_ALLOWED_PREFIXES = (
    "RUSTUP_", "CARGO_", "SOLANA_", "ANCHOR_", "FOUNDRY_", "SVM_", "AVM_",
    "GOROOT", "GOFLAGS", "GOPATH", "GOCACHE", "GOMODCACHE", "GOPROXY",
    "NODE_", "NPM_", "QACCS_", "SURFPOOL_",
)

_SECRETS: set[str] = set()
_LOCK = threading.Lock()


def pins() -> dict[str, Any]:
    """The pinned inventory as data. A missing file is an empty inventory."""
    try:
        return json.loads(PINS_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def pin(*path: str, default: Any = "") -> Any:
    """Look up one nested pin, e.g. ``pin("solana", "release")``."""
    node: Any = pins()
    for key in path:
        if not isinstance(node, dict) or key not in node:
            return default
        node = node[key]
    return node



# --------------------------------------------------------------------- secrets
def register_secret(value: str | None) -> None:
    """Remember a piece of key material so :func:`redact` can strip it."""
    if value and len(str(value)) >= 8:
        with _LOCK:
            _SECRETS.add(str(value))


def _secret_values() -> list[str]:
    values = set(_SECRETS)
    for name, value in os.environ.items():
        if value and len(value) >= 8 and _SECRET_NAME.search(name):
            values.add(value)
    return sorted(values, key=len, reverse=True)


def redact(text: str | bytes | None) -> str:
    """Strip credentials, bearer tokens and raw keypair arrays from a stream."""
    if text is None:
        return ""
    out = text.decode("utf-8", "replace") if isinstance(text, bytes) else str(text)
    for value in _secret_values():
        out = out.replace(value, "[redacted]")
    out = re.sub(r"(Bearer\s+)[A-Za-z0-9._\-]{8,}", r"\1[redacted]", out)
    out = re.sub(r"\b\d{1,3}(?:,\s*\d{1,3}){40,}", "[redacted keypair array]", out)
    out = re.sub(r"\b0x[0-9a-fA-F]{64}\b", "[redacted 32-byte key]", out)
    return out


def scrubbed_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """A child environment with no inherited credentials."""
    env: dict[str, str] = {}
    for name, value in os.environ.items():
        if _SECRET_NAME.search(name):
            continue
        if name in _ALLOWED_NAMES or name.startswith(_ALLOWED_PREFIXES):
            env[name] = value
    for name, value in (extra or {}).items():
        if _SECRET_NAME.search(name):
            continue
        env[name] = str(value)
    return env


# --------------------------------------------------------------------- process
def which(name: str) -> str:
    return shutil.which(name) or ""


def available(name: str) -> bool:
    return bool(which(name))


def run(argv: list[str], timeout: float = 60.0, cwd: str | Path | None = None,
        stdin: str | None = None, extra_env: dict[str, str] | None = None
        ) -> dict[str, Any]:
    """Run one command with a hard timeout, a scrubbed env and redacted output."""
    started = time.perf_counter()
    try:
        proc = subprocess.run([str(a) for a in argv], input=stdin, capture_output=True,
                              text=True, timeout=timeout, cwd=str(cwd) if cwd else None,
                              env=scrubbed_env(extra_env))
        elapsed = round((time.perf_counter() - started) * 1000, 1)
        return {"argv": [str(a) for a in argv], "code": proc.returncode, "timed_out": False,
                "stdout": redact(proc.stdout), "stderr": redact(proc.stderr),
                "elapsed_ms": elapsed}
    except subprocess.TimeoutExpired:
        elapsed = round((time.perf_counter() - started) * 1000, 1)
        return {"argv": [str(a) for a in argv], "code": None, "timed_out": True,
                "stdout": "", "stderr": f"timeout after {timeout}s", "elapsed_ms": elapsed}
    except FileNotFoundError:
        return {"argv": [str(a) for a in argv], "code": None, "timed_out": False,
                "stdout": "", "stderr": f"binary not found: {argv[0]}", "elapsed_ms": 0.0}
    except OSError as exc:
        return {"argv": [str(a) for a in argv], "code": None, "timed_out": False,
                "stdout": "", "stderr": f"{type(exc).__name__}: {exc}"[:300], "elapsed_ms": 0.0}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1 << 20), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()
#: binary -> argv that prints its version. Missing binaries report available=False.
VERSION_COMMANDS: dict[str, tuple[str, tuple[str, ...]]] = {
    "rustc": ("rustc", ("--version",)),
    "cargo": ("cargo", ("--version",)),
    "solana": ("solana", ("--version",)),
    "cargo-build-sbf": ("cargo-build-sbf", ("--version",)),
    "anchor": ("anchor", ("--version",)),
    "forge": ("forge", ("--version",)),
    "cast": ("cast", ("--version",)),
    "anvil": ("anvil", ("--version",)),
    "chisel": ("chisel", ("--version",)),
    "surfpool": ("surfpool", ("--version",)),
    "solana-test-validator": ("solana-test-validator", ("--version",)),
    "node": ("node", ("--version",)),
    "npm": ("npm", ("--version",)),
    "tsx": ("tsx", ("--version",)),
    "go": ("go", ("version",)),
    "lua": ("lua5.4", ("-v",)),
    "clang": ("clang", ("--version",)),
    "solc": ("solc", ("--version",)),
}

_VERSION_CACHE: dict[str, dict[str, Any]] = {}


class ToolchainMissing(RuntimeError):
    """Raised when an ability needs a binary this host does not have."""


def _parse_version(name: str, raw: str) -> str:
    # solc prints a banner line first ("solc, the solidity compiler...") and the
    # version only on the SECOND line ("Version: 0.8.30+commit..."), so search the
    # whole captured output, then cut to plain semver.
    if name == "solc":
        match = re.search(r"Version:\s*([\d]+\.[\d]+\.[\d]+)", raw)
        return match.group(1) if match else raw.strip().splitlines()[-1][:40]
    match = re.search(r"(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)", raw)
    return match.group(1) if match else raw


def probe(name: str, refresh: bool = False) -> dict[str, Any]:
    """Resolve one binary: path, printed version line and availability."""
    if not refresh and name in _VERSION_CACHE:
        return dict(_VERSION_CACHE[name])
    binary, args = VERSION_COMMANDS[name]
    path = which(binary)
    row: dict[str, Any] = {"name": name, "binary": binary, "path": path,
                           "available": bool(path), "version": "", "raw": ""}
    if path:
        result = run([path, *args], timeout=20)
        raw = " ".join(part for part in (result["stdout"], result["stderr"]) if part).strip()
        # Keep the whole (bounded) output: solc hides its version on line 2.
        row["raw"] = " | ".join(line.strip() for line in raw.splitlines() if line.strip())[:200]
        row["version"] = _parse_version(name, row["raw"])
    _VERSION_CACHE[name] = row
    return dict(row)


def versions(refresh: bool = False) -> dict[str, Any]:
    """Every tool the lab drives, with the version it actually printed."""
    rows = {name: probe(name, refresh=refresh) for name in VERSION_COMMANDS}
    present = sorted(n for n, r in rows.items() if r["available"])
    return {"tools": rows, "present": present, "missing": sorted(set(rows) - set(present)),
            "pins": pins(), "image": pin("image", default={})}


def require(name: str) -> str:
    """Path to a binary, or raise a message that names where the pin lives."""
    path = which(name)
    if not path:
        raise ToolchainMissing(
            f"{name} is not installed on this host; the runtime image pins it via "
            f"toolchain/pins.json (see docs/TOOLCHAIN.md)")
    return path

