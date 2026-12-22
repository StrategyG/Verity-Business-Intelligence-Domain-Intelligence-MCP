"""Verity Marketing Profit & Ad-Spend Auditor MCP Server.

Kontrak sama pilar lain: streamable-http + stdio (+sse), bind 127.0.0.1,
port default 8060 (``VERITY_MARKETING_MCP_PORT``), auth header/stdio
authenticator bersama, 401 sebelum initialize, tanpa fallback, tanpa
kredensial menolak start, ProductionGuard, threadpool, versi tunggal.

Domain kalkulasi dari parameter kampanye (bukan ingest berkas): laporan
disimpan tenant-scoped agar bisa dibaca ulang dan briefing diverifikasi.
"""
import asyncio
import os
from decimal import Decimal

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.overlay_common import (
    OverlayReportService, dec, item_list, opt_str, parse_date, req_str,
    serialize,
)
from verity.mcp_server.p0_common import (
    HardeningConfig, ProductionGuard, VERITY_VERSION, resolve_tenant,
    run_pillar_server,
)
from verity_marketing.domain.auditor import (
    AdCampaignRecord, MarketingAuditReport, MarketingFinding,
    MarketingProfitAuditor,
)


class MarketingService(OverlayReportService):
    namespace = "marketing"

    def __init__(self, authenticator, store=None, environ=None):
        super().__init__(authenticator, store=store, environ=environ)
        self.auditor = MarketingProfitAuditor()

    def audit_marketing_profit(self, tenant_id: str, total_store_gmv: str,
                               campaigns=None, audit_period_start=None,
                               audit_period_end=None) -> dict:
        records = [AdCampaignRecord(
            campaign_id=req_str(c.get("campaign_id"), "campaign_id", 64),
            channel=req_str(c.get("channel"), "channel", 32),
            sku_code=req_str(c.get("sku_code"), "sku_code", 64),
            ad_spend=dec(c.get("ad_spend"), "ad_spend"),
            attributed_gmv=dec(c.get("attributed_gmv"), "attributed_gmv"),
            cogs_and_packaging=dec(c.get("cogs_and_packaging"), "cogs_and_packaging"),
            platform_fee=dec(c.get("platform_fee"), "platform_fee"),
            voucher_subsidy=dec(c.get("voucher_subsidy", "0"), "voucher_subsidy"),
            affiliate_commission=dec(c.get("affiliate_commission", "0"),
                                     "affiliate_commission"),
            days_of_stock_cover=dec(c.get("days_of_stock_cover", "30.00"),
                                    "days_of_stock_cover"),
        ) for c in item_list(campaigns, "campaigns")]
        report = self.auditor.audit(tenant_id, dec(total_store_gmv, "total_store_gmv"),
                                    records)
        payload = serialize(report)
        payload["stateless_calculation"] = True
        payload["input_counts"] = {"campaigns": len(records)}
        period_start = period_end = None
        if audit_period_start or audit_period_end:
            if not (audit_period_start and audit_period_end):
                raise ValueError(
                    "ERR_VALIDATION_FAILED: audit_period_start dan "
                    "audit_period_end harus diisi berpasangan.")
            period_start = parse_date(audit_period_start,
                                      "audit_period_start")
            period_end = parse_date(audit_period_end, "audit_period_end")
            if period_end < period_start:
                raise ValueError(
                    "ERR_VALIDATION_FAILED: audit_period_end sebelum "
                    "audit_period_start.")
            payload["audit_period_start"] = period_start.isoformat()
            payload["audit_period_end"] = period_end.isoformat()
        normalized = {
            "period_start": period_start.isoformat() if period_start else None,
            "period_end": period_end.isoformat() if period_end else None,
            "campaigns": [{
                "campaign_id": r.campaign_id, "channel": r.channel,
                "sku_code": r.sku_code, "ad_spend": str(r.ad_spend),
                "attributed_gmv": str(r.attributed_gmv),
                "affiliate_commission": str(r.affiliate_commission),
                "voucher_subsidy": str(r.voucher_subsidy),
                "cogs_and_packaging": str(r.cogs_and_packaging),
                "platform_fee": str(r.platform_fee),
                "days_of_stock_cover": str(r.days_of_stock_cover),
            } for r in records],
        }
        return self.save_report(tenant_id, payload, normalized=normalized)

    def render_briefing(self, tenant_id: str, audit_run_id: str,
                        candidate_narrative: str) -> dict:
        e = self.get_report(tenant_id, audit_run_id)
        report = MarketingAuditReport(
            audit_run_id=e["audit_run_id"], tenant_id=tenant_id,
            total_gmv=Decimal(e["total_gmv"]),
            total_ad_spend=Decimal(e["total_ad_spend"]),
            stockout_burn_amount=Decimal(e["stockout_burn_amount"]),
            negative_margin_burn_amount=Decimal(e["negative_margin_burn_amount"]),
            affiliate_leak_amount=Decimal(e["affiliate_leak_amount"]),
            total_ad_waste=Decimal(e["total_ad_waste"]),
            effective_ad_spend=Decimal(e["effective_ad_spend"]),
            waste_pct_of_ad_spend=Decimal(e["waste_pct_of_ad_spend"]),
            waste_pct_of_gmv=Decimal(e["waste_pct_of_gmv"]),
            blended_mer=Decimal(e["blended_mer"]),
            findings=[MarketingFinding(
                f["category"], f["campaign_id"], f["sku_code"], f["channel"],
                Decimal(f["waste_amount"]), Decimal(f["reported_roas"]),
                Decimal(f["true_contribution_margin"]), f["recommended_action"])
                for f in e.get("findings", [])],
            stop_loss_action_pack=e.get("stop_loss_action_pack", []),
            executive_metrics_locked={k: Decimal(v) for k, v in
                                      e["executive_metrics_locked"].items()},
            evidence_bundle_hash=e.get("evidence_bundle_hash", ""),
        )
        return {"audit_run_id": audit_run_id,
                "briefing": self.auditor.render_verified_briefing(
                    report, opt_str(candidate_narrative, "candidate_narrative", 8000))}

    async def audit_marketing_profit_async(self, *a, **kw):
        return await asyncio.to_thread(self.audit_marketing_profit, *a, **kw)

    async def get_report_async(self, tenant_id, audit_run_id):
        return await asyncio.to_thread(self.get_report, tenant_id, audit_run_id)

    async def list_reports_async(self, tenant_id, limit=20, offset=0):
        return await asyncio.to_thread(self.list_reports, tenant_id, limit, offset)

    async def render_briefing_async(self, *a, **kw):
        return await asyncio.to_thread(self.render_briefing, *a, **kw)


def build_default_service(environ=None) -> MarketingService:
    env = os.environ if environ is None else environ
    return MarketingService(ApiKeyAuthenticator.from_env(environ=env), environ=env)


def create_server(service: MarketingService, host: str = "127.0.0.1",
                  port: int = 8060, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc
    guard = guard or ProductionGuard("marketing", HardeningConfig.from_env())
    mcp = FastMCP("verity-marketing-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def audit_marketing_profit(ctx: Context, total_store_gmv: str,
                                     campaigns: list[dict] | None = None,
                                     audit_period_start: str | None = None,
                                     audit_period_end: str | None = None) -> dict:
        """Audit kebocoran belanja iklan dari parameter kampanye (stockout burn, ROAS ilusi, double-dip afiliasi); laporan tersimpan tenant-scoped; periode audit opsional untuk baris ternormalisasi PostgreSQL."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "audit_marketing_profit", lambda:
            service.audit_marketing_profit_async(
                tenant_id, total_store_gmv, campaigns,
                audit_period_start, audit_period_end))

    @mcp.tool()
    async def get_marketing_report(ctx: Context, audit_run_id: str) -> dict:
        """Baca ulang laporan audit marketing tenant ini dari store persisten."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "get_marketing_report", lambda:
            service.get_report_async(tenant_id, audit_run_id))

    @mcp.tool()
    async def render_marketing_briefing(ctx: Context, audit_run_id: str,
                                        candidate_narrative: str) -> dict:
        """Verifikasi naskah briefing terhadap metrik terkunci (EvidenceGuard)."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "render_marketing_briefing", lambda:
            service.render_briefing_async(tenant_id, audit_run_id, candidate_narrative))

    @mcp.tool()
    async def list_marketing_reports(ctx: Context, limit: int = 20, offset: int = 0) -> dict:
        """Daftar metadata laporan audit marketing tenant ini (ID/waktu/hash, tanpa PII) untuk menemukan ID laporan; pagination limit 1..100."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "list_marketing_reports", lambda:
            service.list_reports_async(tenant_id, limit, offset))

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Marketing MCP Server",
        env_prefix="VERITY_MARKETING_MCP", default_port=8060,
        build_service=build_default_service, create_server=create_server,
        argv=argv, pillar="marketing")


if __name__ == "__main__":
    main()
