"""Execution abilities: the tools that compile, fork, sign and gate.

Same registry rule as the fusion charter: an ability id is advertised in the
doctrine prompt only when its implementation imports and its MCP tool is
registered. :func:`catalog` is what the doctrine reads, so the prompt cannot
advertise a capability the image does not carry.

Every entry records ``requires`` - the binaries a real execution needs. When
they are absent the ability still answers, but it answers that it could not
run, which is a different statement from "it ran and agreed".
"""
from __future__ import annotations

from typing import Any, Callable

from .. import toolchain

ABILITIES: dict[str, dict[str, Any]] = {}


def ability(aid: str, name: str, cycle: int, requires: tuple[str, ...] = (),
            writes: bool = False, chain: str = "") -> Callable[[Callable[..., Any]],
                                                               Callable[..., Any]]:
    """Register one executable ability under its doctrine id."""

    def deco(fn: Callable[..., Any]) -> Callable[..., Any]:
        if aid in ABILITIES:
            raise RuntimeError(f"duplicate ability id: {aid}")
        ABILITIES[aid] = {"id": aid, "name": name, "cycle": cycle,
                          "requires": list(requires), "writes": writes,
                          "chain": chain, "fn": fn}
        return fn

    return deco


def ids() -> list[str]:
    return list(ABILITIES)


def get(aid: str) -> dict[str, Any]:
    if aid not in ABILITIES:
        raise KeyError(f"unknown ability '{aid}'; known: {', '.join(ids())}")
    return ABILITIES[aid]


def missing(aid: str) -> list[str]:
    """Binaries this host lacks for a real execution of ``aid``."""
    return [name for name in ABILITIES[aid]["requires"] if not toolchain.available(name)]


def catalog() -> list[dict[str, Any]]:
    """Doctrine-facing view: id, name, cycle and what it needs to run."""
    return [{"id": row["id"], "name": row["name"], "cycle": row["cycle"],
             "requires": list(row["requires"]), "writes": row["writes"],
             "chain": row["chain"], "ready": not missing(row["id"])}
            for row in ABILITIES.values()]


from . import compile, forks, gate, keyring, middleware_exec, signing  # noqa: E402,F401
