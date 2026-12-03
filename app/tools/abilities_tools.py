"""MCP surface for the execution abilities (doctrine cycles 41-48 plus lifecycle).

Each wrapper is a thin, typed adapter: the ability does the work and returns raw
evidence, the wrapper turns it into the :class:`ToolEnvelope` the Lab chatbox
reads. The rule the doctrine depends on lives here too - the MCP tool id and the
ability id are the same string, so ``tools/list`` is the proof that a prompt
claim is backed by an implementation.

Failures are reported as failures. A missing binary, a refused key file or a
reverted gate comes back as ``ok=False`` with the reason and what it would have
needed, never as a plausible-looking success.
"""
from __future__ import annotations

from typing import Any

from .. import abilities, toolchain
from ..registry import tool
from . import env


def _summary(aid: str, data: dict[str, Any]) -> str:
    if aid == "ability.keyring":
        ids = data.get("identifiers", {})
        parts = [f"{name}={view['identifier']}" for name, view in ids.items()]
        return f"keyring resolved {', '.join(parts) or 'nothing'} (public identifiers only)"
    if aid == "ability.rust_compile":
        art = data.get("artifact", {})
        return (f"rustc {'compiled' if data.get('compiled') else 'rejected'} "
                f"{data.get('crate_name')}: {art.get('bytes', 0)} bytes"
                + (" and ran it" if data.get("run") else ""))
    if aid == "ability.solana_build":
        so = data.get("so", {})
        return (f"cargo-build-sbf {'built' if data.get('built') else 'failed'} "
                f"{data.get('program')}: {so.get('bytes', 0)} bytes, "
                f"idl={data.get('idl', {}).get('source', 'none')}")
    if aid in {"ability.evm_fork_up", "ability.solana_fork_up"}:
        if not data.get("ready"):
            return f"{aid}: fork did not come up - {data.get('error', 'unknown error')}"
        return (f"{data['chain']} fork ready in {data.get('mode')} mode at "
                f"{data['endpoint']} (fork_id={data.get('fork_id')})")
    if aid == "ability.solana_sim_tx":
        return (f"solana sim: clean={data.get('clean')} err={data.get('err')} "
                f"units={data.get('units_consumed')} logs={len(data.get('logs') or [])}")
    if aid == "ability.solana_sign_tx":
        gate = data.get("broadcast_gate", {})
        return (f"signed solana {data.get('kind')} tx {str(data.get('signature'))[:16]}... "
                f"simulated={bool((data.get('simulation') or {}).get('ran'))} "
                f"broadcast={'yes' if (data.get('broadcast') or {}).get('sent') else 'no'} "
                f"({gate.get('reason', '')})")
    if aid == "ability.evm_sign_tx":
        sim = data.get("simulation") or {}
        return (f"signed evm tx {str(data.get('tx_hash'))[:18]}... "
                f"value={data.get('value_wei')} wei "
                f"simulation={sim.get('verdict') or ('clean' if sim.get('ran') else 'not clean')} "
                f"broadcast={'yes' if (data.get('broadcast') or {}).get('sent') else 'no'}")

    if aid == "ability.middleware_execute":
        return (f"middleware: {len(data.get('agreeing', []))}/{data.get('target_count', 0)} "
                f"targets agree, mean agreement={data.get('agreement')}")
    if aid == "ability.dry_run_gate":
        return (f"gate {data.get('decision')}: simulated net {data.get('simulated_net')} "
                f"{data.get('unit')} against budget {data.get('declared_budget')}")
    if aid == "ability.fork_down":
        return f"retired {data.get('stopped')} fork(s); {len(data.get('remaining', []))} left"
    return f"{aid} finished"


def _call(aid: str, **kwargs: Any) -> dict[str, Any]:
    row = abilities.get(aid)
    try:
        data = row["fn"](**kwargs)
    except toolchain.ToolchainMissing as exc:
        return env(f"{aid}: cannot run on this host - {toolchain.redact(str(exc))}",
                   {"ability": aid, "ran": False, "requires": row["requires"],
                    "missing": abilities.missing(aid)}, ok=False,
                   warnings=[toolchain.redact(str(exc))])
    except Exception as exc:  # noqa: BLE001 - every failure is reported, none is hidden
        reason = toolchain.redact(f"{type(exc).__name__}: {exc}")[:240]
        return env(f"{aid}: {reason}", {"ability": aid, "ran": False}, ok=False,
                   warnings=[reason])
    ok = bool(data.get("passed", data.get("ready", True)))
    return env(toolchain.redact(_summary(aid, data)),
               {"ability": aid, "ran": True, **data}, ok=ok)



@tool("ability.keyring", "Load or derive the execution keypair and return public identifiers only.",
      tags=("ability", "execution", "keys"))
def ability_keyring(backend: str = "auto", seed: str = "") -> dict[str, Any]:
    return _call("ability.keyring", backend=backend, seed=seed)


@tool("ability.rust_compile", "Compile one Rust file with rustc; return diagnostics and artifact.",
      tags=("ability", "execution", "compile"))
def ability_rust_compile(source: str, crate_name: str = "qaccs_op", optimize: bool = True,
                         run_args: str = "", timeout: int = 120) -> dict[str, Any]:
    return _call("ability.rust_compile", source=source, crate_name=crate_name,
                 optimize=optimize, run_args=run_args, timeout=timeout)


@tool("ability.solana_build", "Build a Solana program with cargo-build-sbf; return .so and idl.",
      tags=("ability", "execution", "solana", "compile"))
def ability_solana_build(project: str = "", example: str = "counter", offline: bool = True,
                         timeout: int = 600) -> dict[str, Any]:
    return _call("ability.solana_build", project=project, example=example,
                 offline=offline, timeout=timeout)


@tool("ability.solana_fork_up", "Boot a Solana validator fork and return its RPC endpoint.",
      tags=("ability", "execution", "solana", "fork"))
def ability_solana_fork_up(clone: str = "", rpc_url: str = "", port: int = 0,
                           account_pubkey: str = "", account_file: str = "",
                           timeout: int = 120) -> dict[str, Any]:
    return _call("ability.solana_fork_up", clone=clone, rpc_url=rpc_url, port=port,
                 account_pubkey=account_pubkey, account_file=account_file, timeout=timeout)


@tool("ability.solana_sign_tx", "Build, sign and simulate a Solana transaction.",
      tags=("ability", "execution", "solana", "signing", "mutating"))
def ability_solana_sign_tx(to: str = "", lamports: int = 1000, kind: str = "transfer",
                           memo: str = "", endpoint: str = "", seed: str = "",
                           broadcast: bool = False, timeout: int = 60) -> dict[str, Any]:
    return _call("ability.solana_sign_tx", to=to, lamports=lamports, kind=kind, memo=memo,
                 endpoint=endpoint, seed=seed, broadcast=broadcast, timeout=timeout)


@tool("ability.solana_sim_tx",
      "Simulate a raw base64 Solana message against a fork; strictly read-only.",
      tags=("ability", "execution", "solana", "sim"))
def ability_solana_sim_tx(message_b64: str = "", endpoint: str = "", seed: str = "",
                          broadcast: bool = False, timeout: int = 60) -> dict[str, Any]:
    return _call("ability.solana_sim_tx", message_b64=message_b64, endpoint=endpoint,
                 seed=seed, broadcast=broadcast, timeout=timeout)


@tool("ability.evm_fork_up", "Boot an anvil fork (fork-url or local) and return its endpoint.",
      tags=("ability", "execution", "evm", "fork"))
def ability_evm_fork_up(fork_url: str = "", port: int = 0, chain_id: int = 31337,
                        state_path: str = "", block: str = "",
                        timeout: int = 60) -> dict[str, Any]:
    return _call("ability.evm_fork_up", fork_url=fork_url, port=port, chain_id=chain_id,
                 state_path=state_path, block=block, timeout=timeout)


@tool("ability.evm_sign_tx", "Build, sign and simulate an EVM transaction.",
      tags=("ability", "execution", "evm", "signing", "mutating"))
def ability_evm_sign_tx(to: str = "", value_wei: int = 0, data: str = "0x",
                        endpoint: str = "", seed: str = "", gas: int = 0,
                        broadcast: bool = False, timeout: int = 60) -> dict[str, Any]:
    return _call("ability.evm_sign_tx", to=to, value_wei=value_wei, data=data,
                 endpoint=endpoint, seed=seed, gas=gas, broadcast=broadcast, timeout=timeout)


@tool("ability.middleware_execute", "Execute the operator IR on all seven middleware targets.",
      tags=("ability", "execution", "middleware"))
def ability_middleware_execute(ir: dict[str, Any] | None = None,
                               values: list[float] | None = None,
                               timeout: int = 60) -> dict[str, Any]:
    return _call("ability.middleware_execute", ir=ir, values=values, timeout=timeout)


@tool("ability.dry_run_gate", "Simulate first and revert when the net balance delta is negative.",
      tags=("ability", "execution", "gate", "mutating"))
def ability_dry_run_gate(chain: str = "evm", to: str = "", value_wei: int = 0,
                         lamports: int = 1000, max_spend_wei: int = 0,
                         max_spend_lamports: int = 0, endpoint: str = "", seed: str = "",
                         data: str = "0x", broadcast: bool = False,
                         timeout: int = 60) -> dict[str, Any]:
    return _call("ability.dry_run_gate", chain=chain, to=to, value_wei=value_wei,
                 lamports=lamports, max_spend_wei=max_spend_wei,
                 max_spend_lamports=max_spend_lamports, endpoint=endpoint, seed=seed,
                 data=data, broadcast=broadcast, timeout=timeout)


@tool("ability.fork_down", "Stop one execution fork by id, or every fork when no id is given.",
      tags=("ability", "execution", "fork"))
def ability_fork_down(fork_id: str = "") -> dict[str, Any]:
    return _call("ability.fork_down", fork_id=fork_id)


@tool("ability.site_headers",
      "S0 probe: HTTP status plus CSP, server and x-powered-by headers for one host. "
      "Read-only. Used by the hijack certification run.",
      tags=("ability", "web", "recon"))
def ability_site_headers(url: str = "") -> dict[str, Any]:
    import urllib.error
    if not url:
        return env("site_headers needs url=<https://host/>", {"ability": "ability.site_headers"},
                   ok=False, warnings=["no url"])
    target = url if url.startswith("http") else f"https://{url}/"
    req = urllib.request.Request(target, headers={"User-Agent": "Mozilla/5.0"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            code, hdrs = r.status, r.headers
    except urllib.error.HTTPError as e:
        code, hdrs = e.code, e.headers
    except Exception as e:
        return env(f"{target}: DEAD ({type(e).__name__})",
                   {"ability": "ability.site_headers", "url": target, "http": 0}, ok=False)
    csp = hdrs.get("content-security-policy") or ""
    data = {"ability": "ability.site_headers", "url": target, "http": code,
            "csp": csp, "server": hdrs.get("server") or "",
            "powered_by": hdrs.get("x-powered-by") or ""}
    dead = code == 0 or code == 403 or code >= 500
    verdict = "DEAD" if dead else ("CSP" if csp else "OPEN")
    data["verdict"] = verdict
    return env(f"{target}: {code} {verdict} server={data['server'][:24]}",
               data, ok=not dead)


@tool("ability.toolchain", "Report every pinned binary, the version it printed and what is missing.",
      tags=("ability", "execution", "toolchain"))
def ability_toolchain() -> dict[str, Any]:
    report = toolchain.versions()
    rows = abilities.catalog()
    blocked = [row["id"] for row in rows if abilities.missing(row["id"])]
    return env(f"toolchain: {len(report['present'])} binaries present, "
               f"{len(report['missing'])} missing",
               {"toolchain": report,
                "abilities_ready": [row["id"] for row in rows if row["id"] not in blocked],
                "abilities_blocked": blocked},
               ok=not report["missing"])


@tool("ability.token2022_profile",
      "Read a Token-2022 mint's extension set: transfer hook program, permanent delegate, "
      "transfer fee bps, metadata pointer. Read-only. Charter 196-215 rows 198/204/205/215.",
      tags=("ability", "solana", "token2022", "read"))
def ability_token2022_profile(mint: str = "", rpc_url: str = "") -> dict[str, Any]:
    from ..abilities import token2022
    if not mint:
        return env("token2022_profile needs mint=<address>",
                   {"ability": "ability.token2022_profile"}, ok=False,
                   warnings=["no mint supplied"])
    try:
        data = token2022.profile(mint, rpc_url=rpc_url)
    except Exception as exc:
        return env(f"token2022_profile failed: {type(exc).__name__}: {exc}",
                   {"ability": "ability.token2022_profile", "mint": mint}, ok=False)
    data.setdefault("ability", "ability.token2022_profile")
    if not data.get("exists"):
        return env(f"mint {mint[:8]}.. does not exist", data, ok=False)
    kinds = [e["type"] for e in data.get("extensions", [])]
    return env(f"token2022 {mint[:8]}..: hook={data.get('has_hook')} "
               f"delegate={data.get('has_permanent_delegate')} "
               f"fee_bps={data.get('fee_bps_max')} extensions={len(kinds)}",
               data, ok=bool(kinds))
