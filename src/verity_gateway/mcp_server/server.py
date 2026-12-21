"""Verity Executive Gateway MCP Server — kontrak modern setara tiga pilar.

Kontrak yang sama dengan Marketplace/Finance/Inventory:

- Transport streamable-http resmi FastMCP + stdio (sse dipertahankan),
  default bind 127.0.0.1, host/port via argumen/env
  (``VERITY_GATEWAY_MCP_HOST``/``VERITY_GATEWAY_MCP_PORT``, fallback
  ``VERITY_MCP_HOST``/``VERITY_MCP_PORT``, port default 8030).
  Entrypoint ``python -m verity_gateway.mcp_server.server`` dan console
  script ``verity-gateway-mcp`` sama-sama menjalankan server.
- Tenant dari header ``Authorization: Bearer`` / ``X-API-Key`` (HTTP) atau
  env ``VERITY_STDIO_API_KEY`` (stdio), authenticator yang sama dengan
  pilar lain (``VERITY_API_KEYS_JSON``). Tidak ada ``api_key``/``file_uri``/
  PII mentah di schema tool; tidak ada fallback demo/dev; tanpa
  kredensial server menolak start; 401 sebelum initialize/tools/list.
- Read-only terhadap data pilar: briefing dibaca dari audit run persisten
  terbaru tenant di store tenant-scoped yang sama (``VERITY_DATA_DIR``;
  override root per pilar ``VERITY_MARKETPLACE_DATA_DIR`` /
  ``VERITY_FINANCE_DATA_DIR`` / ``VERITY_INVENTORY_DATA_DIR`` untuk deploy
  volume terpisah). Pilar tanpa audit dinyatakan PARTIAL/kosong jujur
  dengan provenance; angka tidak dikarang (EvidenceGuard).
- Rate limit/konkurensi/log JSON/healthz/metrics dari ProductionGuard
  bersama; kerja sinkron di threadpool; ``serverInfo.version`` dari
  sumber versi tunggal.
- Jalur JSON-RPC manual lama dipertahankan sebagai legacy terdokumentasi
  (``verity_gateway.transport``), bukan jalur utama.
"""
import os

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.p0_common import (
    HardeningConfig,
    ProductionGuard,
    VERITY_VERSION,
    resolve_tenant,
    run_pillar_server,
)
from verity_gateway.transport.mcp_gateway import ExecutiveGatewayService


def build_default_service(environ=None) -> ExecutiveGatewayService:
    env = os.environ if environ is None else environ
    authenticator = ApiKeyAuthenticator.from_env(environ=env)
    return ExecutiveGatewayService(authenticator=authenticator, environ=env)


def create_server(service: ExecutiveGatewayService, host: str = "127.0.0.1",
                  port: int = 8030, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc

    guard = guard or ProductionGuard("gateway", HardeningConfig.from_env())
    mcp = FastMCP("verity-executive-gateway", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def get_executive_business_pulse(ctx: Context,
                                           period_month: str | None = None) -> dict:
        """Ringkasan eksekutif lintas pilar dari audit persisten terbaru tenant; pilar hilang dinyatakan PARTIAL/kosong jujur."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "get_executive_business_pulse",
            lambda: service.get_executive_business_pulse_async(tenant_id, period_month))

    @mcp.tool()
    async def get_urgent_action_queue(ctx: Context, limit: int = 5) -> dict:
        """Antrean tindakan mendesak dari temuan audit persisten ketiga pilar, terurut SLA lalu dampak Rupiah."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "get_urgent_action_queue",
            lambda: service.get_urgent_action_queue_async(tenant_id, limit))

    @mcp.tool()
    async def verify_and_format_voice_briefing(draft_text: str, pulse_id: str,
                                               ctx: Context) -> dict:
        """Verifikasi naskah briefing terhadap metrik terkunci pulse (EvidenceGuard); halusinasi angka ditolak dengan fallback aman."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "verify_and_format_voice_briefing",
            lambda: service.verify_and_format_voice_briefing_async(
                tenant_id, draft_text, pulse_id))

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Executive Gateway MCP Server",
        env_prefix="VERITY_GATEWAY_MCP",
        default_port=8030,
        build_service=build_default_service,
        create_server=create_server,
        argv=argv,
        pillar="gateway",
    )


if __name__ == "__main__":
    main()
