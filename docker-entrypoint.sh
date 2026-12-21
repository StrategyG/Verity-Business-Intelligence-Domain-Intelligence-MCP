#!/bin/sh
# Entrypoint artefak deploy Verity MCP.
# Pilar dipilih via VERITY_PILLAR: marketplace (default) | finance | inventory | gateway |
# compliance | lead_risk | marketing | swarm | dot_os | rest
# Port: VERITY_MCP_PORT bila diset, selain itu default pilar (8000/8010/8020/8030/8040/8050/8060/8070/8080).
# Gateway membaca audit persisten ketiga pilar read-only dari VERITY_DATA_DIR
# (override root per pilar VERITY_*_DATA_DIR untuk volume terpisah).
# Tanpa kredensial tenant (VERITY_API_KEYS_JSON atau pasangan VERITY_TENANT_ID/
# VERITY_API_KEY) server MCP menolak start — itu perilaku yang disengaja.
set -eu

PILLAR="${VERITY_PILLAR:-marketplace}"

case "$PILLAR" in
  marketplace)
    MODULE="verity.mcp_server.server"
    DEFAULT_PORT=8000
    ;;
  finance)
    MODULE="verity_finance.mcp_server.server"
    DEFAULT_PORT=8010
    ;;
  inventory)
    MODULE="verity_inventory.mcp_server.server"
    DEFAULT_PORT=8020
    ;;
  gateway)
    MODULE="verity_gateway.mcp_server.server"
    DEFAULT_PORT=8030
    ;;
  compliance)
    MODULE="verity_compliance.mcp_server.server"
    DEFAULT_PORT=8040
    ;;
  lead_risk)
    MODULE="verity_lead_risk.mcp_server.server"
    DEFAULT_PORT=8050
    ;;
  marketing)
    MODULE="verity_marketing.mcp_server.server"
    DEFAULT_PORT=8060
    ;;
  swarm)
    MODULE="verity_swarm.mcp_server.server"
    DEFAULT_PORT=8070
    ;;
  dot_os)
    MODULE="verity_dot_os.mcp_server.server"
    DEFAULT_PORT=8080
    ;;
  rest)
    # REST API lama (bukan MCP) — tetap didukung eksplisit, bukan default.
    exec uvicorn verity.api.main:app --host 0.0.0.0 --port "${VERITY_MCP_PORT:-8000}"
    ;;
  *)
    echo "ERR_CONFIG: VERITY_PILLAR harus marketplace|finance|inventory|gateway|compliance|lead_risk|marketing|swarm|dot_os|rest, bukan '$PILLAR'." >&2
    exit 64
    ;;
esac

PORT="${VERITY_MCP_PORT:-$DEFAULT_PORT}"
export VERITY_MCP_PORT="$PORT"
export VERITY_DATA_DIR="${VERITY_DATA_DIR:-/data}"

exec python -m "$MODULE" --transport streamable-http --host 0.0.0.0 --port "$PORT"
