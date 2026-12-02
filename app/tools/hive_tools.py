"""MCP surface: target registry + memory journal + session resume."""
from __future__ import annotations

import json
from typing import Any

from .. import hivemind
from ..registry import tool
from . import env


@tool("target_add", "Register one engagement target (validated, file-backed).",
      tags=("hivemind", "target"))
def target_add(id: str = "", chain: str = "", program: str = "",
               filter: str = "", vault_offsets: str = "120,152",
               probe: str = "48,56,64,72,80,88,96,104",
               tier_caps: str = "400,2000,2500,5000",
               status: str = "candidate", confirmed: str = "",
               hypotheses: str = "", notes_ref: str = "") -> dict[str, Any]:
    if not id or not chain or not program:
        return env("target_add needs id=, chain=, program=",
                   {"ability": "target_add", "ran": False}, ok=False,
                   warnings=["missing required fields"])
    row = {"id": id, "chain": chain, "program": program, "filter": filter,
           "vault_offsets": vault_offsets, "probe": probe,
           "tier_caps": tier_caps, "status": status,
           "confirmed": [c for c in confirmed.split(";") if c],
           "hypotheses": [h for h in hypotheses.split(";") if h],
           "notes_ref": notes_ref}
    try:
        (hivemind.targets_dir() / (id + ".json")).write_text(
            json.dumps(row, indent=1), encoding="utf-8")
    except Exception as exc:  # noqa: BLE001
        return env(f"target_add failed: {exc}"[:200],
                   {"ability": "target_add", "ran": False}, ok=False,
                   warnings=[str(exc)])
    return env(f"target '{id}' registered ({chain}, status={status})",
               {"ability": "target_add", "ran": True, "target": row})


@tool("target_get", "Fetch one target record verbatim.",
      tags=("hivemind", "target"))
def target_get(id: str = "") -> dict[str, Any]:
    rows, _ = hivemind.scan()
    row = rows.get(id)
    if not row:
        return env(f"no target '{id}'", {"ability": "target_get", "ran": False},
                   ok=False, warnings=["unknown id"])
    return env(f"target {id}: {row['chain']} {row['program'][:12]}... "
               f"status={row['status']}",
               {"ability": "target_get", "ran": True, "target": row})


@tool("target_list", "List all registered targets.",
      tags=("hivemind", "target"))
def target_list(status: str = "") -> dict[str, Any]:
    rows, problems = hivemind.scan()
    if status:
        rows = {k: v for k, v in rows.items() if v["status"] == status}
    slim = [{k: r[k] for k in ("id", "chain", "status")} for r in rows.values()]
    return env(f"{len(slim)} target(s)" + (f", {len(problems)} problem(s)"
                                          if problems else ""),
               {"ability": "target_list", "ran": True, "targets": slim,
                "problems": problems})


@tool("target_set_status", "Flip one target's lifecycle status.",
      tags=("hivemind", "target"))
def target_set_status(id: str = "", status: str = "") -> dict[str, Any]:
    rows, _ = hivemind.scan()
    row = rows.get(id)
    if not row:
        return env(f"no target '{id}'", {"ability": "target_set_status", "ran": False},
                   ok=False, warnings=["unknown id"])
    if status not in hivemind.VALID_STATUS:
        return env("bad status", {"ability": "target_set_status", "ran": False},
                   ok=False, warnings=[f"valid: {sorted(hivemind.VALID_STATUS)}"])
    row["status"] = status
    (hivemind.targets_dir() / (id + ".json")).write_text(
        json.dumps(row, indent=1), encoding="utf-8")
    return env(f"target {id} -> {status}",
               {"ability": "target_set_status", "ran": True, "target": row})


@tool("board_post", "Post a note/discovery/skill-candidate to the learning board.",
      tags=("hivemind", "board"))
def board_post(kind: str = "note", title: str = "", body: str = "",
               label: str = "", evidence_ref: str = "") -> dict[str, Any]:
    if not title or not body:
        return env("board_post needs title= and body=",
                   {"ability": "board_post", "ran": False}, ok=False,
                   warnings=["missing title/body"])
    try:
        row = hivemind.board_post(kind, title, body, label, evidence_ref)
    except Exception as exc:  # noqa: BLE001
        return env(f"board_post failed: {exc}"[:180],
                   {"ability": "board_post", "ran": False}, ok=False,
                   warnings=[str(exc)])
    return env(f"posted {row['id']} ({kind})", {"ability": "board_post",
                                               "ran": True, "entry": row})


@tool("board_list", "List learning-board entries.",
      tags=("hivemind", "board"))
def board_list(kind: str = "") -> dict[str, Any]:
    rows = hivemind.board_all()
    if kind:
        rows = [r for r in rows if r["kind"] == kind]
    return env(f"{len(rows)} entr(y|ies)", {"ability": "board_list", "ran": True,
                                           "entries": rows[-25:]})


@tool("board_promote",
      "Promote a PROVEN discovery into a registered skill file.",
      tags=("hivemind", "board"))
def board_promote(entry_id: str = "") -> dict[str, Any]:
    res = hivemind.board_promote(entry_id)
    return env(("promoted -> " + res["skill"]) if res.get("promoted")
               else ("refused: " + res.get("reason", "?")),
               {"ability": "board_promote", "ran": True, "result": res},
               ok=bool(res.get("promoted")))


@tool("mission_resume",
      "Resume an interrupted session: target + memory + exact next action.",
      tags=("hivemind", "resume"))
def mission_resume(target_id: str = "") -> dict[str, Any]:
    if not target_id:
        return env("mission_resume needs target_id=",
                   {"ability": "mission_resume", "ran": False}, ok=False,
                   warnings=["no target id"])
    res = hivemind.mission_resume(target_id)
    ok = bool(res.get("resumed"))
    nxt = str(res.get("next_action"))[:120] if ok else str(res.get("reason"))
    return env(("resumed: next=" + nxt) if ok else ("cannot resume: " + nxt),
               {"ability": "mission_resume", "ran": True, "resume": res}, ok=ok)
