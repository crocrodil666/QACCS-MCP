"""MCP tool surface for QAC Cybersecurity, grouped by capability."""
from __future__ import annotations

from typing import Any

from ..models import ToolEnvelope


def env(summary: str, data: dict[str, Any] | None = None, chart: Any = None,
        warnings: list[str] | None = None, next_steps: list[str] | None = None,
        ok: bool = True) -> dict[str, Any]:
    """Shortcut for a ToolEnvelope-shaped dict."""
    return ToolEnvelope(ok=ok, summary=summary, data=data or {}, chart=chart,
                        warnings=warnings or [], next_steps=next_steps or []).model_dump()


from . import cyber_tools, doctrine_tools, graph_tools, lab, models_tools  # noqa: E402,F401
from . import (quantum_tools, skill_tools, abilities_tools, cybernetics_tools,
               mission_tools, flash_tools, hive_tools, drop_tools, ngen_tools, phalanx_tools)  # noqa: E402,F401
