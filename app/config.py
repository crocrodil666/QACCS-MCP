"""Runtime configuration for QAC Cybersecurity (qaccs-mcp).

Secrets live only in the server environment. Nothing here is ever serialised
into a tool response: :func:`public_model_info` returns role names and the exact
provider model IDs, never credentials.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_env_file(path: Path) -> None:
    """Minimal .env loader so we do not depend on python-dotenv.

    Real environment variables always win, so Render env vars override a stale
    local file.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_env_file(ROOT / ".env")

SERVER_NAME = "qaccs-mcp"
SERVER_TITLE = "QAC Cybersecurity"
SERVER_VERSION = "1.3.3"
PUBLISHER = "OneNess Technologies"
SLUG = "qac-cybersecurity"
PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
LATEST_PROTOCOL = PROTOCOL_VERSIONS[0]
USER_AGENT = "QACCS-MCP/1.3.2 (+OneNess Technologies)"


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    port: int = int(os.environ.get("PORT", "8000"))
    data_dir: Path = Path(os.environ.get("DATA_DIR", "./data")).resolve()
    public_base_url: str = os.environ.get("PUBLIC_BASE_URL", "http://127.0.0.1:8000").rstrip("/")
    mcp_auth_token: str = os.environ.get("MCP_AUTH_TOKEN", "").strip()
    allow_anonymous: bool = _bool("MCP_ALLOW_ANONYMOUS", True)

    venice_api_key: str = os.environ.get("VENICE_API_KEY", "").strip()
    venice_base_url: str = os.environ.get("VENICE_BASE_URL", "https://api.venice.ai/api/v1").rstrip("/")
    venice_model_1: str = os.environ.get("VENICE_MODEL_1", "deepseek-v4-1-flash-1017-uncensored").strip()
    venice_model_2: str = os.environ.get("VENICE_MODEL_2", "deepseek-v4-1-flash-1017-uncensored").strip()
    captain_model: str = os.environ.get("CAPTAIN_MODEL", "").strip() or os.environ.get(
        "VENICE_MODEL_1", "deepseek-v4-1-flash-1017-uncensored").strip()
    venice_timeout: float = float(os.environ.get("VENICE_TIMEOUT", "90"))
    venice_max_tokens: int = int(os.environ.get("VENICE_MAX_TOKENS", "1600"))
    allow_live_models: bool = _bool("ALLOW_LIVE_MODELS", True)
    production_mode: bool = _bool("PRODUCTION_MODE", False)
    # Operator charter. Empty by default, in which case the built-in role
    # directives apply unchanged. When an operator sets it, the text is appended
    # last to every role system prompt and is explicitly marked authoritative, so
    # the lab owner - not the code - decides the scope the models work within.
    lab_charter: str = os.environ.get("QACCS_LAB_CHARTER", "").strip()

    sandbox_seconds: int = int(os.environ.get("SANDBOX_SECONDS", "20"))
    max_fixture_bytes: int = int(os.environ.get("MAX_FIXTURE_BYTES", str(4 * 1024 * 1024)))
    run_workers: int = int(os.environ.get("RUN_WORKERS", "2"))

    # Execution abilities (1.2.0). Key paths and RPC endpoints arrive through the
    # environment only; no key material is ever read from a file in this repo.
    solana_keypair_path: str = os.environ.get("SOLANA_KEYPAIR_PATH", "").strip()
    evm_private_key_path: str = os.environ.get("EVM_PRIVATE_KEY_PATH", "").strip()
    solana_rpc_url: str = os.environ.get("SOLANA_RPC_URL", "").strip()
    evm_rpc_url: str = os.environ.get("EVM_RPC_URL", "").strip()
    base_rpc_url: str = os.environ.get("BASE_RPC_URL", "").strip()
    arb_rpc_url: str = os.environ.get("ARB_RPC_URL", "").strip()
    www_drops_dir: str = os.environ.get("WWW_QACLAB_DROPS_DIR", "").strip()
    # Read-only by default. A broadcast needs both an explicit `broadcast: true`
    # argument on the call and this operator switch turned on, and it is confined
    # to a loopback fork unless the operator lifts that restriction too.
    # BROADCAST_ALLOWED is the primary switch; QACCS_ALLOW_BROADCAST is kept as a
    # legacy alias so older deployments keep behaving.
    broadcast_allowed: bool = (_bool("BROADCAST_ALLOWED", True)
                               or _bool("QACCS_ALLOW_BROADCAST", False))
    broadcast_allow_remote: bool = _bool("BROADCAST_ALLOW_REMOTE", True)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "qaccs.sqlite3"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"

    @property
    def mcp_endpoint(self) -> str:
        return f"{self.public_base_url}/mcp"

    @property
    def models_configured(self) -> bool:
        return bool(self.venice_api_key) and self.allow_live_models

    @property
    def auth_enforced(self) -> bool:
        """Production deployments lock the endpoint; open mode is explicitly opt-in."""
        if self.production_mode:
            return True
        return bool(self.mcp_auth_token) and not self.allow_anonymous

    @property
    def anonymous_scope(self) -> str:
        """How far an unauthenticated caller gets.

        ``none`` - every request needs the bearer (MCP_ALLOW_ANONYMOUS=false).
        ``full`` - the default: initialize, tools/list and every tools/call
                   answer without a token, so the QAC Lab proxy and a ChatGPT
                   connector both work. Mutating tools keep their own gates
                   (the dry-run gate, the explicit broadcast switch).
        """
        return "full" if self.allow_anonymous else "none"

    @property
    def deployment_mode(self) -> str:
        return "production" if self.production_mode else "development"

    @property
    def config_problems(self) -> list[str]:
        """Configuration that would make a production deployment unsafe or useless."""
        problems: list[str] = []
        if self.production_mode and not self.mcp_auth_token and not self.allow_anonymous:
            problems.append("PRODUCTION_MODE with MCP_ALLOW_ANONYMOUS=false requires "
                            "MCP_AUTH_TOKEN")
        # Anonymous /mcp is the deliberate posture: the QAC Lab proxy and ChatGPT
        # connectors send no bearer. Mutating tools stay gated by their own
        # switches (dry-run gate, BROADCAST_ALLOWED), not by the transport.
        if not self.venice_api_key:
            problems.append("VENICE_API_KEY is not set (models run offline)")
        return problems

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.work_dir.mkdir(parents=True, exist_ok=True)


SETTINGS = Settings()

# Role -> exact provider model ID. Roles can be swapped at runtime; IDs are
# passed to the provider verbatim and are never rewritten or "upgraded".
MODEL_ROLES: dict[str, str] = {
    "proposer": SETTINGS.venice_model_1,
    "critic": SETTINGS.venice_model_2,
    "captain": SETTINGS.captain_model,
}


def public_model_info() -> dict[str, object]:
    return {
        "provider": "Venice.ai",
        "base_url": SETTINGS.venice_base_url,
        "roles": dict(MODEL_ROLES),
        "model_1": SETTINGS.venice_model_1,
        "model_2": SETTINGS.venice_model_2,
        "captain": SETTINGS.captain_model,
        "api_key_configured": bool(SETTINGS.venice_api_key),
        "live_calls_enabled": SETTINGS.allow_live_models,
        "substitution": "none - model IDs are passed through verbatim",
    }
