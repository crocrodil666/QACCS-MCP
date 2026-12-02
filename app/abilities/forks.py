"""Fork processes: boot a local chain, hand back an endpoint, always reap it.

A fork is a child process with a lifetime. Three rules keep that honest:

* boot has a hard timeout - a validator that never answers is killed and
  reported as failed, never left running "probably starting",
* the process is registered before it is waited on, so :func:`stop_all` (run at
  interpreter exit) reaps it even if the caller walks away,
* the fork is bounded - at most :data:`MAX_PER_CHAIN` processes per chain; the
  oldest is retired first, so a long-lived server cannot accumulate validators.

Logs go to a file under the artifact allowlist and are read back through
:func:`app.toolchain.redact`, so a fork can never print a secret a tool passed
to it.
"""
from __future__ import annotations

import atexit
import json
import os
import secrets
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

from .. import toolchain
from ..config import SETTINGS
from . import ability, rpc

MAX_PER_CHAIN = 2
_FORKS: dict[str, dict[str, Any]] = {}
_LOCK = threading.Lock()


def _fork_dir() -> Path:
    """Pick the first writable scratch dir for fork ledgers/logs.

    PRIMARY comes from settings (DATA_DIR/work/abilities). Some managed hosts
    (Render disks in particular) intermittently remount read-only, which used
    to turn every fork boot into a PermissionError at birth. Fall back to the
    OS temp dir so a fork can always come up somewhere writable.
    """
    candidates = [SETTINGS.work_dir / "abilities"]
    tmp = os.environ.get("TMPDIR") or os.environ.get("TEMP") or "/tmp"
    candidates.append(Path(tmp) / "qaccs-work" / "abilities")
    for path in candidates:
        try:
            path.mkdir(parents=True, exist_ok=True)
            probe = path / ".write-probe"
            with probe.open("wb") as fh:
                fh.write(b"1")
            probe.unlink()
            return path
        except OSError:
            continue
    raise RuntimeError(
        "no writable work dir for forks (tried: "
        + ", ".join(str(c) for c in candidates) + ")"
    )


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _tail(path: Path, limit: int = 900) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return toolchain.redact(text[-limit:])


def list_forks() -> list[dict[str, Any]]:
    with _LOCK:
        return [{key: value for key, value in row.items() if key != "_log"} |
                {"alive": _alive(row)} for row in _FORKS.values()]


def _alive(row: dict[str, Any]) -> bool:
    proc: subprocess.Popen[bytes] | None = row.get("proc")
    return bool(proc) and proc.poll() is None


def _retire(chain: str) -> None:
    """Keep at most MAX_PER_CHAIN live forks per chain, oldest first."""
    with _LOCK:
        rows = [row for row in _FORKS.values() if row["chain"] == chain and _alive(row)]
    while len(rows) >= MAX_PER_CHAIN:
        oldest = min(rows, key=lambda row: row["started"])
        stop(oldest["fork_id"])
        rows = [row for row in rows if row is not oldest]


def _spawn(chain: str, argv: list[str], endpoint: str, port: int, meta: dict[str, Any]
           ) -> dict[str, Any]:
    fork_id = f"{chain}-{secrets.token_hex(4)}"
    log_path = _fork_dir() / f"fork-{fork_id}.log"
    handle = log_path.open("ab", buffering=0)
    proc = subprocess.Popen(argv, stdout=handle, stderr=subprocess.STDOUT,
                            env=toolchain.scrubbed_env(), cwd=str(_fork_dir()))
    row = {"fork_id": fork_id, "chain": chain, "endpoint": endpoint, "port": port,
           "pid": proc.pid, "argv": argv, "started": time.time(), "proc": proc,
           "_log": log_path, "meta": meta, "_handle": handle}
    with _LOCK:
        _FORKS[fork_id] = row
    return row


def stop(fork_id: str) -> dict[str, Any]:
    """Terminate one fork (SIGTERM, then SIGKILL after 5 s)."""
    with _LOCK:
        row = _FORKS.pop(fork_id, None)
    if not row:
        return {"fork_id": fork_id, "stopped": False, "reason": "unknown fork id"}
    proc: subprocess.Popen[bytes] = row["proc"]
    alive = proc.poll() is None
    if alive:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    try:
        row["_handle"].close()
    except OSError:
        pass
    return {"fork_id": fork_id, "stopped": True, "was_alive": alive,
            "exit_code": proc.returncode, "log_tail": _tail(row["_log"])}


def stop_all() -> int:
    with _LOCK:
        ids = list(_FORKS)
    for fork_id in ids:
        stop(fork_id)
    return len(ids)


atexit.register(stop_all)


def _wait_for(endpoint: str, method: str, params: list[Any] | None, row: dict[str, Any],
              timeout: float, label: str) -> dict[str, Any]:
    """Poll one RPC method until it answers or the hard timeout expires."""
    deadline = time.time() + timeout
    last = ""
    while time.time() < deadline:
        proc: subprocess.Popen[bytes] = row["proc"]
        if proc.poll() is not None:
            return {"ready": False, "error": f"{label} exited with {proc.returncode}",
                    "log_tail": _tail(row["_log"], 1200)}
        probe = rpc.probe(endpoint, method, params, timeout=2.0)
        if probe["ok"]:
            return {"ready": True, "probe": probe["result"], "method": method}
        last = probe["error"]
        time.sleep(0.2)
    stop(row["fork_id"])
    return {"ready": False, "error": f"{label} did not answer {method} within {timeout}s: "
                                     f"{last}", "log_tail": _tail(row["_log"], 1200)}



def _endpoint(port: int) -> str:
    return f"http://127.0.0.1:{port}"


@ability("ability.evm_fork_up", "EVM fork (anvil)", 46, requires=("anvil",), chain="evm")
def evm_fork_up(fork_url: str = "", port: int = 0, chain_id: int = 31337,
                state_path: str = "", block: str = "", timeout: int = 60) -> dict[str, Any]:
    """Boot anvil (optionally forking another node) and return its endpoint."""
    anvil = toolchain.require("anvil")
    _retire("evm")
    url = (fork_url or os.environ.get("EVM_RPC_URL", "")).strip()
    chosen = port or _free_port()
    argv = [anvil, "--host", "127.0.0.1", "--port", str(chosen),
            "--chain-id", str(chain_id), "--silent"]
    mode = "local"
    if url:
        argv += ["--fork-url", url]
        mode = "fork"
        if block:
            argv += ["--fork-block-number", str(block)]
    elif state_path:
        argv += ["--load-state", state_path]
        mode = "state"
    endpoint = _endpoint(chosen)
    row = _spawn("evm", argv, endpoint, chosen, {"fork_url": url, "mode": mode})
    ready = _wait_for(endpoint, "eth_chainId", [], row, timeout, "anvil")
    if not ready["ready"]:
        return {"ready": False, "chain": "evm", "mode": mode, "endpoint": endpoint,
                "error": ready["error"], "log_tail": ready.get("log_tail", ""),
                "passed": False}
    chain_hex = ready["probe"]
    block_hex = rpc.probe(endpoint, "eth_blockNumber", [])["result"]
    accounts = rpc.probe(endpoint, "eth_accounts", [])["result"] or []
    return {"ready": True, "chain": "evm", "mode": mode, "endpoint": endpoint,
            "fork_id": row["fork_id"], "pid": row["pid"],
            "chain_id": int(str(chain_hex), 16) if chain_hex else chain_id,
            "block_number": int(str(block_hex), 16) if block_hex else 0,
            "fork_url": url, "state_path": state_path if mode == "state" else "",
            "accounts": accounts[:5], "account_count": len(accounts),
            "log_tail": _tail(row["_log"], 400), "passed": True}


@ability("ability.solana_fork_up", "Solana fork (validator)", 44,
         requires=("solana-test-validator",), chain="solana")
def solana_fork_up(clone: str = "", rpc_url: str = "", port: int = 0,
                   account_pubkey: str = "", account_file: str = "", timeout: int = 120
                   ) -> dict[str, Any]:
    """Boot solana-test-validator; clone accounts from a URL or from a snapshot file."""
    validator = toolchain.require("solana-test-validator")
    _retire("solana")
    chosen = port or _free_port()
    faucet = _free_port()
    base = _free_port()
    gossip = _free_port()
    ledger = _fork_dir() / f"ledger-{secrets.token_hex(4)}"
    ledger.mkdir(parents=True, exist_ok=True)
    argv = [validator, "--ledger", str(ledger), "--rpc-port", str(chosen),
            "--faucet-port", str(faucet), "--gossip-port", str(gossip),
            "--dynamic-port-range", f"{base}-{base + 120}",
            "--reset", "--quiet"]
    targets = [item.strip() for item in clone.split(",") if item.strip()]
    source_url = (rpc_url or os.environ.get("SOLANA_RPC_URL", "")).strip()
    mode = "local"
    if targets and source_url:
        for t in targets:
            argv += ["--clone", t]
        argv += ["--url", source_url]
        mode = "clone"
    elif targets and account_file and account_pubkey:
        argv += ["--account", account_pubkey, account_file]
        mode = "account-file"
    elif targets:
        raise ValueError("cloning needs rpc_url, or account_pubkey + account_file for an "
                         "offline account snapshot")
    endpoint = _endpoint(chosen)
    extra = [a for a in (os.environ.get("SOLANA_VALIDATOR_EXTRA_ARGS", "").split()
                         if os.environ.get("SOLANA_VALIDATOR_EXTRA_ARGS") else [])
             if a]
    argv = argv + extra
    row = _spawn("solana", argv, endpoint, chosen,
                 {"mode": mode, "targets": targets, "ledger": str(ledger)})
    ready = _wait_for(endpoint, "getHealth", [], row, timeout, "solana-test-validator")
    if not ready["ready"]:
        inner = ""
        try:
            vlog = ledger / "validator.log"
            if vlog.exists():
                inner = toolchain.redact(vlog.read_text(errors="replace")[-3000:])
        except OSError:
            pass
        return {"ready": False, "chain": "solana", "mode": mode, "endpoint": endpoint,
                "error": ready["error"], "log_tail": _tail(row["_log"], 2000),
                "ledger_log_tail": inner,
                "argv": argv, "passed": False}
    genesis = rpc.probe(endpoint, "getGenesisHash", [])
    return {"ready": True, "chain": "solana", "mode": mode, "endpoint": endpoint,
            "fork_id": row["fork_id"], "pid": row["pid"], "health": ready["probe"],
            "genesis_hash": genesis["result"], "clone_targets": targets,
            "source_url": source_url, "ledger": str(ledger), "faucet_port": faucet,
            "log_tail": _tail(row["_log"], 400), "passed": True}


@ability("ability.fork_down", "Retire forks", 0, requires=(), chain="any")
def fork_down(fork_id: str = "") -> dict[str, Any]:
    """Stop one fork by id, or every fork when no id is given."""
    if fork_id:
        stopped = stop(fork_id)
        return {"stopped": [stopped], "remaining": list_forks(),
                "passed": bool(stopped["stopped"])}
    return {"stopped": stop_all(), "remaining": list_forks(), "passed": True}
