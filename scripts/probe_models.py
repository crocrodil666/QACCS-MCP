"""Verify the Venice endpoint and that both configured model IDs are served.

Writes evidence/model_check.json. This is a diagnostic: it never substitutes a
model ID. If an ID is not served, the report says so.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import venice  # noqa: E402
from app.config import SETTINGS  # noqa: E402


def main() -> int:
    report: dict[str, object] = {
        "endpoint": SETTINGS.venice_base_url,
        "roles": venice.roles(),
        "models_list": venice.list_models(),
        "probes": {},
    }
    for role in ("proposer", "critic", "captain"):
        res = venice.chat(role, "Reply with exactly one word: READY", max_tokens=24,
                          temperature=0.0)
        report["probes"][role] = {k: res.get(k) for k in
                                  ("ok", "outcome", "model", "http_status", "elapsed_s", "error")}
        report["probes"][role]["text_head"] = (res.get("text") or "")[:120]
    Path("evidence").mkdir(exist_ok=True)
    Path("evidence/model_check.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0 if report["models_list"].get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
