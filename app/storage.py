"""Durable storage (SQLite) for runs, events, discoveries, skills and graphs.

The database lives under DATA_DIR - a Render disk in production - so the
Discovery Board, installed skills and their links survive a restart.
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import SETTINGS

_LOCK = threading.RLock()
_CONN: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    run_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    seed INTEGER,
    parent_run_id TEXT,
    params TEXT NOT NULL DEFAULT '{}',
    result TEXT,
    error TEXT NOT NULL DEFAULT '',
    pins TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    run_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, seq)
);
CREATE TABLE IF NOT EXISTS discoveries (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    hypothesis TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'general',
    status TEXT NOT NULL DEFAULT 'proposed',
    graph_version TEXT NOT NULL DEFAULT '',
    operator_versions TEXT NOT NULL DEFAULT '{}',
    model_ids TEXT NOT NULL DEFAULT '{}',
    seeds TEXT NOT NULL DEFAULT '[]',
    measurements TEXT NOT NULL DEFAULT '{}',
    failed_runs TEXT NOT NULL DEFAULT '[]',
    reproduction TEXT NOT NULL DEFAULT '[]',
    run_ids TEXT NOT NULL DEFAULT '[]',
    skill TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS skills (
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    status TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    manifest TEXT NOT NULL DEFAULT '{}',
    test_report TEXT NOT NULL DEFAULT '{}',
    discovery_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (name, version)
);
CREATE TABLE IF NOT EXISTS graph_versions (
    version TEXT PRIMARY KEY,
    parent TEXT NOT NULL DEFAULT '',
    spec TEXT NOT NULL DEFAULT '{}',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_ev_run ON events(run_id, seq);
CREATE INDEX IF NOT EXISTS idx_disc_cat ON discoveries(category, created_at);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _db_file() -> Path:
    """Return a writable database path.

    A disk restored read-only (or a DB file that arrived with odd ownership)
    used to make every write fail with 'attempt to write a readonly database'.
    A read-only file is copied into the work dir once and the copy is used, so
    board/Hermes writes keep working instead of hard-failing.
    """
    p = SETTINGS.db_path
    if not p.exists() or os.access(p, os.W_OK):
        return p
    for alt in (SETTINGS.work_dir / "qaccs.sqlite3", Path(tempfile.gettempdir()) / "qaccs.sqlite3"):
        try:
            alt.parent.mkdir(parents=True, exist_ok=True)
            if not alt.exists():
                shutil.copy2(p, alt)
            os.chmod(alt, 0o644)
            if os.access(alt, os.W_OK):
                return alt
        except OSError:
            continue
    return p


def connect() -> sqlite3.Connection:
    global _CONN
    with _LOCK:
        if _CONN is None:
            SETTINGS.ensure_dirs()
            _CONN = sqlite3.connect(str(_db_file()), check_same_thread=False, timeout=30)
            _CONN.row_factory = sqlite3.Row
            try:
                _CONN.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError:
                _CONN.execute("PRAGMA journal_mode=DELETE")
            _CONN.execute("PRAGMA synchronous=NORMAL")
            _CONN.executescript(SCHEMA)
            _CONN.commit()
        return _CONN


def close() -> None:
    global _CONN
    with _LOCK:
        if _CONN is not None:
            _CONN.close()
            _CONN = None


def _exec(sql: str, args: tuple = ()) -> sqlite3.Cursor:
    conn = connect()
    with _LOCK:
        cur = conn.execute(sql, args)
        conn.commit()
        return cur


def _rows(sql: str, args: tuple = ()) -> list[dict[str, Any]]:
    conn = connect()
    with _LOCK:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]


def _loads(value: Any, default: Any) -> Any:
    try:
        return json.loads(value) if value else default
    except (TypeError, ValueError):
        return default


# ------------------------------------------------------------------ runs
def upsert_run(rec: dict[str, Any]) -> None:
    _exec(
        """INSERT INTO runs (run_id,name,status,seed,parent_run_id,params,result,error,pins,created_at,updated_at)
           VALUES (?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(run_id) DO UPDATE SET status=excluded.status, result=excluded.result,
             error=excluded.error, pins=excluded.pins, updated_at=excluded.updated_at""",
        (rec["run_id"], rec.get("name", ""), rec.get("status", "running"), rec.get("seed"),
         rec.get("parent_run_id"), json.dumps(rec.get("params", {})),
         json.dumps(rec["result"]) if rec.get("result") is not None else None,
         rec.get("error", ""), json.dumps(rec.get("pins", {})),
         rec.get("created_at") or now_iso(), now_iso()),
    )


def get_run(run_id: str) -> dict[str, Any] | None:
    rows = _rows("SELECT * FROM runs WHERE run_id=?", (run_id,))
    if not rows:
        return None
    r = rows[0]
    r["params"] = _loads(r["params"], {})
    r["pins"] = _loads(r["pins"], {})
    r["result"] = _loads(r["result"], None)
    return r


def list_runs(limit: int = 20, name_like: str = "") -> list[dict[str, Any]]:
    if name_like:
        return _rows("SELECT run_id,name,status,seed,created_at FROM runs WHERE name LIKE ? "
                     "ORDER BY created_at DESC LIMIT ?", (f"%{name_like}%", limit))
    return _rows("SELECT run_id,name,status,seed,created_at FROM runs "
                 "ORDER BY created_at DESC LIMIT ?", (limit,))


# ------------------------------------------------------------------ events
def next_seq(run_id: str) -> int:
    rows = _rows("SELECT COALESCE(MAX(seq),0) AS m FROM events WHERE run_id=?", (run_id,))
    return int(rows[0]["m"]) + 1 if rows else 1


def append_event(run_id: str, kind: str, source: str, payload: dict[str, Any],
                 seq: int | None = None) -> int:
    """Append one typed event. Sequence numbers give a deterministic replay order."""
    seq = seq if seq is not None else next_seq(run_id)
    _exec("INSERT INTO events (run_id,seq,kind,source,payload,created_at) VALUES (?,?,?,?,?,?)",
          (run_id, seq, kind, source, json.dumps(payload, sort_keys=True, default=str), now_iso()))
    return seq


def events_for_run(run_id: str) -> list[dict[str, Any]]:
    rows = _rows("SELECT * FROM events WHERE run_id=? ORDER BY seq ASC", (run_id,))
    for r in rows:
        r["payload"] = _loads(r["payload"], {})
    return rows


# ------------------------------------------------------------------ discoveries
_DISC_COLS = ("id", "title", "hypothesis", "category", "status", "graph_version",
              "operator_versions", "model_ids", "seeds", "measurements", "failed_runs",
              "reproduction", "run_ids", "skill", "tags", "created_at")
_JSON_DISC = {"operator_versions", "model_ids", "seeds", "measurements", "failed_runs",
              "reproduction", "run_ids", "tags"}


def upsert_discovery(rec: dict[str, Any]) -> None:
    values: list[Any] = []
    for col in _DISC_COLS:
        if col == "created_at":
            values.append(rec.get("created_at") or now_iso())
        elif col in _JSON_DISC:
            values.append(json.dumps(rec.get(col) or ({} if col in {"operator_versions",
                                                                    "model_ids", "measurements"} else [])))
        else:
            values.append(rec.get(col) or "")
    _exec(f"INSERT OR REPLACE INTO discoveries ({','.join(_DISC_COLS)}) VALUES "
          f"({','.join('?' * len(_DISC_COLS))})", tuple(values))


def _decode_discovery(r: dict[str, Any]) -> dict[str, Any]:
    for col in _JSON_DISC:
        default = {} if col in {"operator_versions", "model_ids", "measurements"} else []
        r[col] = _loads(r[col], default)
    return r
# ------------------------------------------------------------------ skills
def upsert_skill(rec: dict[str, Any]) -> None:
    _exec("""INSERT INTO skills (name,version,status,path,manifest,test_report,discovery_id,created_at,notes)
             VALUES (?,?,?,?,?,?,?,?,?)
             ON CONFLICT(name,version) DO UPDATE SET status=excluded.status, path=excluded.path,
               manifest=excluded.manifest, test_report=excluded.test_report,
               discovery_id=excluded.discovery_id, notes=excluded.notes""",
          (rec["name"], rec.get("version", "0.1.0"), rec.get("status", "draft"), rec.get("path", ""),
           json.dumps(rec.get("manifest", {})), json.dumps(rec.get("test_report", {})),
           rec.get("discovery_id", ""), rec.get("created_at") or now_iso(), rec.get("notes", "")))


def get_skill(name: str, version: str = "") -> dict[str, Any] | None:
    if version:
        rows = _rows("SELECT * FROM skills WHERE name=? AND version=?", (name, version))
    else:
        rows = _rows("SELECT * FROM skills WHERE name=? ORDER BY "
                     "CASE status WHEN 'installed' THEN 0 WHEN 'validated' THEN 1 ELSE 2 END, "
                     "created_at DESC LIMIT 1", (name,))
    if not rows:
        return None
    r = rows[0]
    r["manifest"] = _loads(r["manifest"], {})
    r["test_report"] = _loads(r["test_report"], {})
    return r


def list_skills(status: str = "") -> list[dict[str, Any]]:
    if status:
        return _rows("SELECT name,version,status,discovery_id,created_at,notes FROM skills "
                     "WHERE status=? ORDER BY created_at DESC", (status,))
    return _rows("SELECT name,version,status,discovery_id,created_at,notes FROM skills "
                 "ORDER BY created_at DESC")


# ------------------------------------------------------------------ graphs / kv
def save_graph(version: str, spec: dict[str, Any], parent: str = "", note: str = "") -> None:
    _exec("INSERT OR REPLACE INTO graph_versions (version,parent,spec,note,created_at) VALUES (?,?,?,?,?)",
          (version, parent, json.dumps(spec, sort_keys=True, default=str), note, now_iso()))


def get_graph_version(version: str) -> dict[str, Any] | None:
    rows = _rows("SELECT * FROM graph_versions WHERE version=?", (version,))
    if not rows:
        return None
    r = rows[0]
    r["spec"] = _loads(r["spec"], {})
    return r


def list_graph_versions(limit: int = 30) -> list[dict[str, Any]]:
    return _rows("SELECT version,parent,note,created_at FROM graph_versions "
                 "ORDER BY created_at DESC LIMIT ?", (limit,))


def kv_get(key: str, default: str = "") -> str:
    rows = _rows("SELECT v FROM kv WHERE k=?", (key,))
    return rows[0]["v"] if rows else default


def kv_set(key: str, value: str) -> None:
    _exec("INSERT OR REPLACE INTO kv (k,v) VALUES (?,?)", (key, value))


def storage_stats() -> dict[str, Any]:
    conn = connect()
    out: dict[str, Any] = {
        "db_path": str(SETTINGS.db_path),
        "db_bytes": SETTINGS.db_path.stat().st_size if SETTINGS.db_path.exists() else 0,
    }
    for table in ("runs", "events", "discoveries", "skills", "graph_versions"):
        out[table] = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    return out



def get_discovery(discovery_id: str) -> dict[str, Any] | None:
    rows = _rows("SELECT * FROM discoveries WHERE id=?", (discovery_id,))
    return _decode_discovery(rows[0]) if rows else None


def search_discoveries(query: str = "", category: str = "", status: str = "",
                       limit: int = 50) -> list[dict[str, Any]]:
    sql = "SELECT * FROM discoveries WHERE 1=1"
    args: list[Any] = []
    if query:
        sql += " AND (title LIKE ? OR hypothesis LIKE ? OR tags LIKE ? OR measurements LIKE ?)"
        args += [f"%{query}%"] * 4
    if category:
        sql += " AND category=?"
        args.append(category)
    if status:
        sql += " AND status=?"
        args.append(status)
    sql += " ORDER BY created_at DESC LIMIT ?"
    args.append(limit)
    return [_decode_discovery(r) for r in _rows(sql, tuple(args))]
