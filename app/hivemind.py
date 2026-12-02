"""Target registry: durable, file-backed engagement records.

targets/*.json - one file per target, validated at import. Missing or broken
files surface in ``config_problems`` (healthz) instead of crashing boot. The
active target is injected verbatim into role prompts under "ACTIVE TARGET"
so context loss can never erase it.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .config import SETTINGS

REQUIRED_KEYS = {"id", "chain", "program", "filter", "vault_offsets",
                 "probe", "tier_caps", "status", "confirmed", "hypotheses"}
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,40}$")
VALID_STATUS = {"candidate", "active", "paused", "dead", "proven"}


def targets_dir() -> Path:
    d = Path(SETTINGS.data_dir) / "targets"
    d.mkdir(parents=True, exist_ok=True)
    return d


def scan() -> tuple[dict[str, dict], list[str]]:
    """Load every target file; collect problems instead of raising."""
    rows: dict[str, dict] = {}
    problems: list[str] = []
    for f in sorted(targets_dir().glob("*.json")):
        try:
            row = json.loads(f.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            problems.append(f"targets/{f.name}: unparsable JSON ({exc})")
            continue
        missing = REQUIRED_KEYS - set(row)
        if missing:
            problems.append(f"targets/{f.name}: missing keys {sorted(missing)}")
            continue
        if not _ID_RE.match(str(row.get("id", ""))):
            problems.append(f"targets/{f.name}: bad id '{row.get('id')}'")
            continue
        if row.get("status") not in VALID_STATUS:
            problems.append(f"targets/{f.name}: bad status '{row.get('status')}'")
            continue
        rows[row["id"]] = row
    return rows, problems


def active_target() -> dict | None:
    rows, _ = scan()
    for row in rows.values():
        if row.get("status") == "active":
            return row
    return None


def prompt_block() -> str:
    """Verbatim injection block for role prompts; empty when nothing active."""
    tgt = active_target()
    if not tgt:
        return ""
    lines = ["ACTIVE TARGET (verbatim registry record - context-loss immune):",
             json.dumps(tgt, ensure_ascii=False)]
    return "\n".join(lines)


# ------------------------------ memory journal ------------------------------ #

MEMORY_KEEP = 400


def _mem_dir() -> Path:
    d = Path(SETTINGS.data_dir) / "memory"
    d.mkdir(parents=True, exist_ok=True)
    return d


def mem_append(target_id: str, record: dict) -> int:
    """Append one cycle record; rotate to newest MEMORY_KEEP rows."""
    import time as _time
    rec = {"ts": int(_time.time()), **record}
    path = _mem_dir() / f"{target_id}.jsonl"
    lines = []
    if path.exists():
        lines = [l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
    lines.append(json.dumps(rec, ensure_ascii=False))
    if len(lines) > MEMORY_KEEP:
        lines = lines[-MEMORY_KEEP:]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return len(lines)


def mem_recent(target_id: str, n: int = 12) -> list:
    path = _mem_dir() / f"{target_id}.jsonl"
    if not path.exists():
        return []
    out = []
    for l in path.read_text(encoding="utf-8").splitlines()[-n:]:
        try:
            out.append(json.loads(l))
        except Exception:  # noqa: BLE001
            continue
    return out


def mem_count() -> int:
    total = 0
    for p in _mem_dir().glob("*.jsonl"):
        total += sum(1 for l in p.read_text(encoding="utf-8").splitlines() if l.strip())
    return total


# ------------------------------ learning board ------------------------------ #

BOARD_KINDS = {"note", "discovery", "skill"}


def _board_path() -> Path:
    d = Path(SETTINGS.data_dir) / "board"
    d.mkdir(parents=True, exist_ok=True)
    return d / "board.json"


def board_all() -> list:
    p = _board_path()
    if not p.exists():
        return []
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - corrupt board restarts empty, never fatal
        return []


def board_post(kind: str, title: str, body: str, label: str = "",
               evidence_ref: str = "") -> dict:
    if kind not in BOARD_KINDS:
        raise ValueError(f"kind must be one of {sorted(BOARD_KINDS)}")
    import secrets as _secrets
    import time as _time
    rows = board_all()
    row = {"id": f"bd-{_secrets.token_hex(3)}", "kind": kind, "title": title,
           "body": body, "label": label, "evidence_ref": evidence_ref,
           "promoted_to": None, "ts": int(_time.time())}
    rows.append(row)
    _board_path().write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return row


def board_promote(entry_id: str) -> dict:
    """Only a PROVEN discovery carrying evidence becomes a skill. Ever."""
    rows = board_all()
    row = next((r for r in rows if r["id"] == entry_id), None)
    if not row:
        return {"promoted": False, "reason": "unknown id"}
    if row["kind"] != "discovery":
        return {"promoted": False, "reason": "only discoveries promote"}
    if str(row.get("label")).upper() != "PROVEN":
        return {"promoted": False,
                "reason": f"label '{row.get('label')}' is not PROVEN"}
    if not row.get("evidence_ref"):
        return {"promoted": False, "reason": "no provenance, no skill"}
    slug = re.sub(r"[^a-z0-9]+", "-", str(row["title"]).lower()).strip("-")[:48]
    sdir = Path(SETTINGS.data_dir) / "skills_gen"
    sdir.mkdir(parents=True, exist_ok=True)
    text = "# " + str(row["title"]) + "\n\nLabel: PROVEN\nEvidence: " \
           + str(row.get("evidence_ref")) + "\n\n" + str(row["body"]) + "\n"
    (sdir / (slug + ".md")).write_text(text, encoding="utf-8")
    row["promoted_to"] = "skills_gen/" + slug + ".md"
    _board_path().write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return {"promoted": True, "skill": row["promoted_to"]}


def board_demote(entry_id: str) -> dict:
    rows = board_all()
    row = next((r for r in rows if r["id"] == entry_id), None)
    if not row or not row.get("promoted_to"):
        return {"demoted": False, "reason": "nothing to demote"}
    f = Path(SETTINGS.data_dir) / row["promoted_to"]
    if f.exists():
        f.unlink()
    row["promoted_to"] = None
    row["label"] = "UNVERIFIED"
    _board_path().write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return {"demoted": True}


def board_count() -> int:
    return len(board_all())


# ------------------------------ session resume ------------------------------ #


def _sess_path(target_id: str) -> Path:
    d = Path(SETTINGS.data_dir) / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d / (target_id + ".state.json")


def session_write(target_id: str, cycle: int, next_action: str,
                  context: dict | None = None) -> dict:
    import time as _time
    state = {"target_id": target_id, "cycle": cycle,
             "next_action": next_action, "context": context or {},
             "ts": int(_time.time())}
    _sess_path(target_id).write_text(json.dumps(state, indent=1), encoding="utf-8")
    return state


def mission_resume(target_id: str) -> dict:
    """Rebuild the exact next action from target + memory + last state."""
    rows, problems = scan()
    target = rows.get(target_id)
    # sessions are keyed by the truncated target the writer used
    for key in (target_id, target_id[:40]):
        p = _sess_path(key)
        if p.exists():
            state = json.loads(p.read_text(encoding="utf-8"))
            memory = mem_recent(key, 12)
            return {"resumed": True, "target": target, "state": state,
                    "memory_tail": memory,
                    "next_action": state["next_action"],
                    "deterministic": True, "problems": problems}
    return {"resumed": False,
            "reason": "no session state; run a cycle first",
            "problems": problems}


def session_count() -> int:
    d = Path(SETTINGS.data_dir) / "sessions"
    return sum(1 for _ in d.glob("*.state.json")) if d.exists() else 0

