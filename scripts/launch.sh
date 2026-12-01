#!/usr/bin/env bash
# QAC Cybersecurity - Linux/macOS launcher
#   ./scripts/launch.sh           HTTP on ${PORT:-8000}
#   ./scripts/launch.sh --stdio   stdio transport for MCP clients
#   ./scripts/launch.sh --test    run the test suite, then serve
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PYTHONIOENCODING=utf-8

if [[ -z "${VENICE_API_KEY:-}" && -f .env ]]; then
  echo "Loading .env for local development (never commit it)."
  set -a
  # shellcheck disable=SC1091
  source .env
  set +a
fi

MODE="serve"
for arg in "$@"; do
  case "$arg" in
    --stdio) MODE="stdio" ;;
    --test)  MODE="test" ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

python -m pip install -q -r requirements.lock

if [[ "$MODE" == "test" ]]; then
  python -m pytest tests -q
fi

if [[ "$MODE" == "stdio" ]]; then
  exec python server.py --stdio
fi

PORT="${PORT:-8000}"
echo "Starting QAC Cybersecurity on http://127.0.0.1:${PORT}/mcp (health: /healthz)"
exec python server.py --port "$PORT"
