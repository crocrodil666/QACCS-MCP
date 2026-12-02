"""MCP surface for the offensive-cybernetics lanes (L0-L3) and loop memory.

Every wrapper returns the lane it belongs to and the provenance the underlying
engine attached, because the point of a surface map or a role graph is that each
node can be re-checked by hand. Failures come back ``ok=False`` with the reason -
an unreachable host and a clean host are different facts.

Tool ids mirror ``app.cybernetics`` function names, so ``doctrine.charter_check``
and ``tools/list`` together prove the charter text is backed by an implementation.
"""
from __future__ import annotations

from typing import Any

from .. import cybernetics, toolchain
from ..registry import tool
from . import env


def _guarded(name: str, fn: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        return fn(**kwargs)
    except Exception as exc:  # noqa: BLE001 - every failure is reported
        reason = toolchain.redact(f"{type(exc).__name__}: {exc}")[:240]
        return env(f"cybernetics.{name}: {reason}", {"tool": name}, ok=False,
                   warnings=[reason])


@tool("cybernetics.surface_map", "L0: map DNS, cert SANs, robots, openapi and exposed .env.",
      tags=("cybernetics", "L0", "recon", "readonly"))
def cybernetics_surface_map(domain: str, ttl_hours: int = 24) -> dict[str, Any]:
    def run(domain: str, ttl_hours: int) -> dict[str, Any]:
        data = cybernetics.surface_map(domain, ttl_hours=ttl_hours)
        counts = data["counts"]
        detail = ", ".join(f"{k}={v}" for k, v in counts.items()) or "nothing"
        return env(f"L0 {data['domain']}: {sum(counts.values())} nodes ({detail})",
                   {"lane": "L0", **data}, ok=bool(data["nodes"]))

    return _guarded("surface_map", run, domain=domain, ttl_hours=ttl_hours)


@tool("cybernetics.backend_probe", "L1: read-only probe for backend signal classes.",
      tags=("cybernetics", "L1", "backend", "readonly"))
def cybernetics_backend_probe(endpoint: str, spec: dict[str, Any] | None = None
                              ) -> dict[str, Any]:
    def run(endpoint: str, spec: dict[str, Any] | None) -> dict[str, Any]:
        signals = cybernetics.backend_probe(endpoint, spec)
        classes = sorted({s["class_"] for s in signals})
        return env(f"L1 {endpoint}: {len(signals)} signal(s) across {len(classes)} "
                   f"class(es): {', '.join(classes) or 'none'}",
                   {"lane": "L1", "endpoint": endpoint, "signals": signals,
                    "signal_classes": classes, "read_only": True}, ok=bool(signals))

    return _guarded("backend_probe", run, endpoint=endpoint, spec=spec)


@tool("cybernetics.role_graph", "L2: enumerate admin/owner/proxy holders and score custody.",
      tags=("cybernetics", "L2", "signer", "readonly"))
def cybernetics_role_graph(address: str, chain: str = "evm", endpoint: str = ""
                           ) -> dict[str, Any]:
    default = cybernetics._endpoint  # noqa: SLF001 - documented internal
    if not default:
        return env("cybernetics.role_graph: no endpoint resolver", ok=False)
    return _guarded("role_graph", cybernetics.role_graph, address=address, chain=chain,
                    endpoint=endpoint)


@tool("cybernetics.delegation_check", "L2: EIP-7702 delegation for one EOA.",
      tags=("cybernetics", "L2", "signer", "readonly"))
def cybernetics_delegation_check(eoa: str, chain: str = "evm", endpoint: str = ""
                                 ) -> dict[str, Any]:
    return _guarded("delegation_check", cybernetics.delegation_check, eoa=eoa, chain=chain,
                    endpoint=endpoint)


@tool("cybernetics.secret_scan", "P1: scan extracted strings for keys and derive what they control.",
      tags=("cybernetics", "P1", "keys", "readonly"))
def cybernetics_secret_scan(text: str, context: str = "") -> dict[str, Any]:
    def run(text: str, context: str) -> dict[str, Any]:
        data = cybernetics.secret_scan(text, context)
        top = ", ".join(f"{k}={v}" for k, v in data["by_severity"].items() if v) or "none"
        return env(f"P1 {context or 'text'}: {data['count']} candidate(s) [{top}], "
                   f"{data['derivable']} derivable to an address",
                   {"lane": "P1", **data}, ok=bool(data["findings"]))

    return _guarded("secret_scan", run, text=text, context=context)


@tool("cybernetics.corpus_fingerprint", "P1: fingerprint a bundle or ABI against corpus families.",
      tags=("cybernetics", "P1", "corpus", "readonly"))
def cybernetics_corpus_fingerprint(text: str) -> dict[str, Any]:
    def run(text: str) -> dict[str, Any]:
        data = cybernetics.corpus_fingerprint(text)
        names = ", ".join(f"{f['family']}={f['hits']}" for f in data["families"][:3]) or "none"
        return env(f"corpus {data['index_count']} patterns: {len(data['selector_hits'])} "
                   f"selector(s), {len(data['topic_hits'])} topic(s); families {names}",
                   {"lane": "P1", **data}, ok=bool(data["families"]))

    return _guarded("corpus_fingerprint", run, text=text)


@tool("cybernetics.target_triage", "Gate: is this target $1M-shaped before any effort is spent.",
      tags=("cybernetics", "triage", "readonly"))
def cybernetics_target_triage(target_class: str, tvl_usd: float = 0.0, verifiers: int = 0,
                              admin_is_eoa: bool = False, timelock: bool = False,
                              asset_shape: bool = False) -> dict[str, Any]:
    def run(**kwargs: Any) -> dict[str, Any]:
        data = cybernetics.target_triage(**kwargs)
        return env(f"triage {data['score']}: {data['decision']}", data,
                   ok=data["shaped_for_1m"])

    return _guarded("target_triage", run, target_class=target_class, tvl_usd=tvl_usd,
                    verifiers=verifiers, admin_is_eoa=admin_is_eoa, timelock=timelock,
                    asset_shape=asset_shape)


@tool("cybernetics.freeze_exposure", "P4: split holdings into freezable and native.",
      tags=("cybernetics", "P4", "exit", "readonly"))
def cybernetics_freeze_exposure(holdings: dict[str, float]) -> dict[str, Any]:
    def run(holdings: dict[str, float]) -> dict[str, Any]:
        data = cybernetics.freeze_exposure(holdings)
        return env(f"P4 exposure: {data['freezable_share']:.0%} freezable, risk {data['risk']}",
                   {"lane": "P4", **data})

    return _guarded("freeze_exposure", run, holdings=holdings)


@tool("cybernetics.exit_plan", "P4: ordered exit plan, freezable out first, native as landing.",
      tags=("cybernetics", "P4", "exit", "readonly"))
def cybernetics_exit_plan(holdings: dict[str, float], fresh_eoa: bool = False
                          ) -> dict[str, Any]:
    def run(holdings: dict[str, float], fresh_eoa: bool) -> dict[str, Any]:
        data = cybernetics.exit_plan(holdings, fresh_eoa)
        return env(f"P4 plan: {len(data['steps'])} step(s), exposure risk "
                   f"{data['exposure']['risk']}"
                   + (f" - {data['warning']}" if data["warning"] else ""),
                   {"lane": "P4", **data}, ok=bool(data["steps"]))

    return _guarded("exit_plan", run, holdings=holdings, fresh_eoa=fresh_eoa)


@tool("cybernetics.emit", "Emit an intent across a middleware target and return agreement.",
      tags=("cybernetics", "middleware"))
def cybernetics_emit(intent: str = "clean,scale=0.5", target: str = "python"
                     ) -> dict[str, Any]:
    def run(intent: str, target: str) -> dict[str, Any]:
        ir = cybernetics.to_ir(intent)
        row = cybernetics.emit(ir, target)
        return env(f"emit {intent!r} -> {target}: mode={row['mode']} "
                   f"agreement={row['agreement']}",
                   {"lane": "middleware", "ir": ir, **row}, ok=row["agreement"] == 1.0)

    return _guarded("emit", run, intent=intent, target=target)


@tool("cybernetics.simulate_and_score", "L3: simulate a call and score net after fees.",
      tags=("cybernetics", "L3", "scoring", "readonly"))
def cybernetics_simulate_and_score(chain: str = "evm", to: str = "", value: int = 0,
                                   data: str = "0x", capital: int = 0,
                                   endpoint: str = "") -> dict[str, Any]:
    def run(chain: str, to: str, value: int, data: str, capital: int,
            endpoint: str) -> dict[str, Any]:
        data_row = cybernetics.simulate_and_score(chain, to=to, value=value, data=data,
                                                  capital=capital, endpoint=endpoint)
        return env(f"L3 score: net={data_row['score']['net']} {data_row['score']['unit']} "
                   f"label={data_row['label']}",
                   {"lane": "L3", **data_row}, ok=data_row["passed"],
                   warnings=[data_row["error"]] if data_row["error"] else [])


    return _guarded("simulate_and_score", run, chain=chain, to=to, value=value, data=data,
                    capital=capital, endpoint=endpoint)


@tool("cybernetics.broadcast", "L3: dry-run then broadcast only on an explicit confirm.",
      tags=("cybernetics", "L3", "signing", "mutating"))
def cybernetics_broadcast(chain: str = "evm", to: str = "", value: int = 0,
                          data: str = "0x", confirm: bool = False,
                          endpoint: str = "") -> dict[str, Any]:
    def run(**kwargs: Any) -> dict[str, Any]:
        confirm = bool(kwargs.get("confirm"))
        try:
            row = cybernetics.broadcast(**kwargs)
        except Exception as exc:  # noqa: BLE001 - report, do not lose the shape
            reason = toolchain.redact(f"{type(exc).__name__}: {exc}")[:240]
            row = {"chain": kwargs.get("chain", ""), "confirm": confirm, "gate": "unknown",
                   "reason": reason, "sent": False, "tx_signature": None, "fee_paid": None,
                   "balance_delta": None}
        return env(f"{row['chain']} gate={row['gate']} sent={row['sent']} ({row['reason']})",
                   {"lane": "L3", **row}, ok=row["sent"] or row["gate"] == "proceed")


    return _guarded("broadcast", run, chain=chain, to=to, value=value, data=data,
                    confirm=confirm, endpoint=endpoint)


@tool("cybernetics.hypothesis_open", "Open a persisted hypothesis so compaction cannot lose it.",
      tags=("cybernetics", "memory"))
def cybernetics_hypothesis_open(lane: str = "L0", target: str = "", claim: str = ""
                                ) -> dict[str, Any]:
    def run(**kwargs: Any) -> dict[str, Any]:
        row = cybernetics.hypothesis_open(**kwargs)
        return env(f"opened {row['id']} lane={row['lane']} target={row['target']}",
                   {"lane": row["lane"], "hypothesis": row})

    return _guarded("hypothesis_open", run, lane=lane, target=target, claim=claim)


@tool("cybernetics.hypothesis_note", "Record one hypothesis branch outcome, dead or alive.",
      tags=("cybernetics", "memory"))
def cybernetics_hypothesis_note(hypothesis_id: str, branch: str, result: str,
                                dead: bool = False) -> dict[str, Any]:
    def run(**kwargs: Any) -> dict[str, Any]:
        row = cybernetics.hypothesis_note(**kwargs)
        state = cybernetics.hypothesis(kwargs["hypothesis_id"])
        return env(f"{row['id']}: branch {branch!r} {'died' if dead else 'survived'} "
                   f"({state['dead']}/{len(state['branches'])} dead)",
                   {"note": row, "state": state})

    return _guarded("hypothesis_note", run, hypothesis_id=hypothesis_id, branch=branch,
                    result=result, dead=dead)


@tool("cybernetics.hypothesis_get", "Replay one hypothesis file into its current state.",
      tags=("cybernetics", "memory"))
def cybernetics_hypothesis_get(hypothesis_id: str) -> dict[str, Any]:
    def run(hypothesis_id: str) -> dict[str, Any]:
        state = cybernetics.hypothesis(hypothesis_id)
        return env(f"{state['id']} {state['label']}: {len(state['branches'])} branch(es)",
                   {"hypothesis": state})

    return _guarded("hypothesis_get", run, hypothesis_id=hypothesis_id)


@tool("cybernetics.skill", "Return the bundled offensive-cybernetics skill document.",
      tags=("cybernetics", "doctrine", "skill"))
def cybernetics_skill(include_text: bool = True) -> dict[str, Any]:
    data = cybernetics.skill()
    if not include_text:
        data.pop("text", None)
    return env(f"skill {'present' if data.get('present') else 'MISSING'} "
               f"({data.get('sections', 0)} sections)", {"skill": data},
               ok=bool(data.get("present")))
