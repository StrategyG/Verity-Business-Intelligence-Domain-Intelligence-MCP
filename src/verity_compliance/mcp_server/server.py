"""Verity Compliance & Penalty Guard MCP Server (advisory-only).

Kontrak sama pilar lain: streamable-http + stdio (+sse), bind 127.0.0.1,
port default 8040 (``VERITY_COMPLIANCE_MCP_PORT``), auth header/stdio
authenticator bersama, 401 sebelum initialize, tanpa fallback, tanpa
kredensial menolak start, ProductionGuard, threadpool, versi tunggal.

Domain adalah kalkulasi deterministik dari parameter (bukan ingest berkas):
tool menerima snapshot/listing/item pajak tervalidasi; NPWP dan nomor izin
penuh tidak diterima — hanya last4. Laporan disimpan tenant-scoped agar
bisa dibaca ulang dan briefing diverifikasi EvidenceGuard. Advisory-only:
bukan nasihat hukum/pajak resmi.
"""
import asyncio
import os
from decimal import Decimal

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.overlay_common import (
    OverlayReportService, dec, item_list, last4, opt_str, parse_date,
    req_bool, req_int, req_str, serialize, synthetic_id,
)
from verity.mcp_server.p0_common import (
    HardeningConfig, ProductionGuard, VERITY_VERSION, resolve_tenant,
    run_pillar_server,
)
from verity_compliance.core.decimal_math import mask_last_4, salted_hash
from verity_compliance.domain.auditor import (
    ComplianceAuditor, ComplianceAuditReport, ComplianceFinding,
    ProductListingCheck, StoreSlaSnapshot, TaxWithholdingItem,
)


class ComplianceService(OverlayReportService):
    namespace = "compliance"

    def __init__(self, authenticator, store=None, environ=None):
        super().__init__(authenticator, store=store, environ=environ)
        self.auditor = ComplianceAuditor()

    def audit_compliance(self, tenant_id: str, as_of_date: str,
                         sla_snapshots=None, listings=None, tax_items=None) -> dict:
        snapshots = [StoreSlaSnapshot(
            store_code=req_str(s.get("store_code"), "store_code", 64),
            seller_tier=req_str(s.get("seller_tier"), "seller_tier", 32),
            lsr_pct=dec(s.get("lsr_pct"), "lsr_pct"),
            nfr_pct=dec(s.get("nfr_pct"), "nfr_pct"),
            quarterly_penalty_points=req_int(
                s.get("quarterly_penalty_points"), "quarterly_penalty_points", 0, 1000),
            estimated_penalty_exposure=dec(
                s.get("estimated_penalty_exposure", "0"), "estimated_penalty_exposure"),
        ) for s in item_list(sla_snapshots, "sla_snapshots")]
        raw_listings = item_list(listings, "listings")
        checks = [ProductListingCheck(
            sku_code=req_str(i.get("sku_code"), "sku_code", 64),
            title=opt_str(i.get("title"), "title", 500),
            description=opt_str(i.get("description"), "description", 4000),
            is_active_listing=req_bool(i.get("is_active_listing", True), "is_active_listing"),
            permit_type=(req_str(i["permit_type"], "permit_type", 32)
                         if i.get("permit_type") else None),
            permit_number=synthetic_id(last4(i.get("permit_number_last4"),
                                             "permit_number_last4"), 12),
            permit_expiry_date=(parse_date(i["permit_expiry_date"], "permit_expiry_date")
                                if i.get("permit_expiry_date") else None),
            renewal_in_progress=req_bool(i.get("renewal_in_progress", False),
                                         "renewal_in_progress"),
            estimated_takedown_exposure=dec(
                i.get("estimated_takedown_exposure", "0"), "estimated_takedown_exposure"),
        ) for i in raw_listings]
        taxes = [TaxWithholdingItem(
            invoice_ref=req_str(t.get("invoice_ref"), "invoice_ref", 64),
            counterparty_npwp=synthetic_id(last4(t.get("counterparty_npwp_last4"),
                                                 "counterparty_npwp_last4"), 15)
            if t.get("counterparty_npwp_present", bool(t.get("counterparty_npwp_last4")))
            else None,
            gross_amount=dec(t.get("gross_amount"), "gross_amount"),
            withheld_tax=dec(t.get("withheld_tax"), "withheld_tax"),
            tax_scheme=req_str(t.get("tax_scheme"), "tax_scheme", 32),
            has_suket_umkm=req_bool(t.get("has_suket_umkm", False), "has_suket_umkm"),
            has_bupot_evidence=req_bool(t.get("has_bupot_evidence", True),
                                        "has_bupot_evidence"),
        ) for t in item_list(tax_items, "tax_items")]
        report = self.auditor.audit(tenant_id, parse_date(as_of_date, "as_of_date"),
                                    snapshots, checks, taxes)
        payload = serialize(report)
        payload["stateless_calculation"] = True
        payload["input_counts"] = {"sla_snapshots": len(snapshots),
                                   "listings": len(checks), "tax_items": len(taxes)}
        normalized = {
            "as_of_date": parse_date(as_of_date, "as_of_date").isoformat(),
            "sla_snapshots": [{
                "store_code": x.store_code, "seller_tier": x.seller_tier,
                "lsr_pct": str(x.lsr_pct), "nfr_pct": str(x.nfr_pct),
                "quarterly_penalty_points": x.quarterly_penalty_points,
                "estimated_penalty_exposure": str(x.estimated_penalty_exposure),
            } for x in snapshots],
            "listings": [{
                "sku_code": x.sku_code,
                "channel": (req_str(raw.get("channel"), "channel", 32)
                            if raw.get("channel") else None),
                "permit_type": x.permit_type,
                "permit_number_masked": (
                    mask_last_4(x.permit_number or "",
                                prefix=x.permit_type or "PERMIT")
                    if x.permit_number else None),
                "permit_expiry_date": (x.permit_expiry_date.isoformat()
                                       if x.permit_expiry_date else None),
                "is_active_listing": x.is_active_listing,
            } for x, raw in zip(checks, raw_listings)],
            "tax_items": [{
                "invoice_ref": x.invoice_ref,
                "counterparty_npwp_masked": (
                    mask_last_4(x.counterparty_npwp or "", prefix="NPWP")
                    if x.counterparty_npwp else None),
                # NPWP penuh tidak pernah diterima; hash dari identifier
                # termasking agar baris tetap dapat dicocokkan tanpa PII.
                "counterparty_hash": salted_hash(
                    mask_last_4(x.counterparty_npwp or "", prefix="NPWP")),
                "gross_amount": str(x.gross_amount),
                "expected_tax": str(ComplianceAuditor.expected_tax(x)),
                "withheld_tax": str(x.withheld_tax),
                "has_bupot_evidence": x.has_bupot_evidence,
                "tax_scheme": x.tax_scheme,
                "has_suket_umkm": x.has_suket_umkm,
            } for x in taxes],
        }
        return self.save_report(tenant_id, payload, normalized=normalized)

    def render_briefing(self, tenant_id: str, audit_run_id: str,
                        candidate_narrative: str) -> dict:
        entry = self.get_report(tenant_id, audit_run_id)
        report = ComplianceAuditReport(
            audit_run_id=entry["audit_run_id"], tenant_id=tenant_id,
            findings=[ComplianceFinding(
                canonical_incident_key=f["canonical_incident_key"],
                category=f["category"], severity=f["severity"],
                exposure_amount=Decimal(f["exposure_amount"]),
                rule_version=f["rule_version"], source_url=f["source_url"],
                detail=f["detail"], masked_identifier=f.get("masked_identifier"),
            ) for f in entry.get("findings", [])],
            total_direct_tax_gap=Decimal(entry["total_direct_tax_gap"]),
            total_penalty_takedown_exposure=Decimal(
                entry["total_penalty_takedown_exposure"]),
            total_compliance_exposure=Decimal(entry["total_compliance_exposure"]),
            executive_metrics_locked={k: Decimal(v) for k, v in
                                      entry["executive_metrics_locked"].items()},
            evidence_bundle_hash=entry.get("evidence_bundle_hash", ""),
        )
        return {"audit_run_id": audit_run_id, "advisory_only": True,
                "briefing": self.auditor.render_verified_briefing(
                    report, opt_str(candidate_narrative, "candidate_narrative", 8000))}

    async def audit_compliance_async(self, *a, **kw):
        return await asyncio.to_thread(self.audit_compliance, *a, **kw)

    async def get_report_async(self, tenant_id, audit_run_id):
        return await asyncio.to_thread(self.get_report, tenant_id, audit_run_id)

    async def list_reports_async(self, tenant_id, limit=20, offset=0):
        return await asyncio.to_thread(self.list_reports, tenant_id, limit, offset)

    async def render_briefing_async(self, *a, **kw):
        return await asyncio.to_thread(self.render_briefing, *a, **kw)


def build_default_service(environ=None) -> ComplianceService:
    env = os.environ if environ is None else environ
    return ComplianceService(ApiKeyAuthenticator.from_env(environ=env), environ=env)


def create_server(service: ComplianceService, host: str = "127.0.0.1",
                  port: int = 8040, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc
    guard = guard or ProductionGuard("compliance", HardeningConfig.from_env())
    mcp = FastMCP("verity-compliance-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def audit_compliance(ctx: Context, as_of_date: str,
                               sla_snapshots: list[dict] | None = None,
                               listings: list[dict] | None = None,
                               tax_items: list[dict] | None = None) -> dict:
        """Audit kepatuhan advisory-only dari parameter (SLA/listing/pajak); NPWP & nomor izin hanya last4; laporan tersimpan tenant-scoped."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "audit_compliance", lambda:
            service.audit_compliance_async(tenant_id, as_of_date, sla_snapshots,
                                           listings, tax_items))

    @mcp.tool()
    async def get_compliance_report(ctx: Context, audit_run_id: str) -> dict:
        """Baca ulang laporan audit kepatuhan tenant ini dari store persisten."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "get_compliance_report", lambda:
            service.get_report_async(tenant_id, audit_run_id))

    @mcp.tool()
    async def render_compliance_briefing(ctx: Context, audit_run_id: str,
                                         candidate_narrative: str) -> dict:
        """Verifikasi naskah briefing terhadap metrik terkunci (EvidenceGuard) + disclaimer advisory-only."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "render_compliance_briefing", lambda:
            service.render_briefing_async(tenant_id, audit_run_id, candidate_narrative))

    @mcp.tool()
    async def list_compliance_reports(ctx: Context, limit: int = 20, offset: int = 0) -> dict:
        """Daftar metadata laporan audit kepatuhan tenant ini (ID/waktu/hash, tanpa PII) untuk menemukan ID laporan; pagination limit 1..100."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "list_compliance_reports", lambda:
            service.list_reports_async(tenant_id, limit, offset))

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Compliance MCP Server (advisory-only)",
        env_prefix="VERITY_COMPLIANCE_MCP", default_port=8040,
        build_service=build_default_service, create_server=create_server,
        argv=argv, pillar="compliance")


if __name__ == "__main__":
    main()
