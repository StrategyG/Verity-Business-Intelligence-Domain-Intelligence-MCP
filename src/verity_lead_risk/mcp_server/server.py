"""Verity Lead & B2B Counterparty Risk MCP Server (advisory-only).

Kontrak sama pilar lain: streamable-http + stdio (+sse), bind 127.0.0.1,
port default 8050 (``VERITY_LEAD_RISK_MCP_PORT``), auth header/stdio
authenticator bersama, 401 sebelum initialize, tanpa fallback, tanpa
kredensial menolak start, ProductionGuard, threadpool, versi tunggal.

Domain kalkulasi dari parameter aplikasi: nomor rekening/NPWP penuh tidak
diterima (hanya last4); nama entitas/pemilik dipakai sesaat untuk
pencocokan dan hash, tidak disimpan mentah — laporan persisten hanya
memuat hash + masking. Advisory-only, bukan persetujuan kredit otonom.
"""
import asyncio
import os
from decimal import Decimal

from verity.api.auth import ApiKeyAuthenticator
from verity.mcp_server.overlay_common import (
    OverlayReportService, dec, item_list, last4, opt_str, parse_datetime,
    req_bool, req_str, serialize, synthetic_id,
)
from verity.mcp_server.p0_common import (
    HardeningConfig, ProductionGuard, VERITY_VERSION, resolve_tenant,
    run_pillar_server,
)
from verity_compliance.core.decimal_math import salted_hash
from verity_lead_risk.domain.underwriter import (
    B2BProspectApplication, BankMutationEntry, LeadRiskFinding,
    LeadRiskUnderwriter, LeadUnderwritingReport,
)


class LeadRiskService(OverlayReportService):
    namespace = "lead_risk"
    report_id_field = "scorecard_id"

    def __init__(self, authenticator, store=None, environ=None):
        super().__init__(authenticator, store=store, environ=environ)
        self.underwriter = LeadRiskUnderwriter()

    def evaluate_lead_risk(self, tenant_id: str, application: dict,
                           defaulted_counterparty_hashes=None) -> dict:
        if not isinstance(application, dict):
            raise ValueError("ERR_VALIDATION_FAILED: application harus object.")
        cashflows = application.get("monthly_net_cashflows")
        if not isinstance(cashflows, list) or not (1 <= len(cashflows) <= 24):
            raise ValueError("ERR_VALIDATION_FAILED: monthly_net_cashflows harus list 1..24 string desimal.")
        mutations = [BankMutationEntry(
            txn_id=req_str(m.get("txn_id"), "txn_id", 64),
            timestamp=parse_datetime(m.get("timestamp"), "timestamp"),
            direction=req_str(m.get("direction"), "direction", 16).upper(),
            amount=dec(m.get("amount"), "amount"),
            counterparty_name=opt_str(m.get("counterparty_name"), "counterparty_name", 200),
            is_own_account_sweep=req_bool(m.get("is_own_account_sweep", False),
                                          "is_own_account_sweep"),
        ) for m in item_list(application.get("mutations"), "mutations")]
        for m in mutations:
            if m.direction not in {"CREDIT", "DEBIT"}:
                raise ValueError("ERR_VALIDATION_FAILED: direction harus CREDIT atau DEBIT.")
        hashes = defaulted_counterparty_hashes or []
        if not isinstance(hashes, list) or len(hashes) > 10000 or \
                not all(isinstance(h, str) for h in hashes):
            raise ValueError("ERR_VALIDATION_FAILED: defaulted_counterparty_hashes harus list string.")
        app = B2BProspectApplication(
            prospect_code=req_str(application.get("prospect_code"), "prospect_code", 64),
            entity_type=req_str(application.get("entity_type"), "entity_type", 16),
            entity_legal_name=req_str(application.get("entity_legal_name"),
                                      "entity_legal_name", 200),
            bank_account_holder_name=req_str(
                application.get("bank_account_holder_name"), "bank_account_holder_name", 200),
            bank_account_number=synthetic_id(
                last4(application.get("bank_account_last4"), "bank_account_last4"), 10) or "",
            npwp_number=synthetic_id(last4(application.get("npwp_last4"), "npwp_last4"), 15)
            if application.get("npwp_present", bool(application.get("npwp_last4"))) else None,
            has_nib=req_bool(application.get("has_nib", False), "has_nib"),
            has_uu_pdp_consent=req_bool(application.get("has_uu_pdp_consent", False),
                                        "has_uu_pdp_consent"),
            requested_credit_limit=dec(application.get("requested_credit_limit"),
                                       "requested_credit_limit"),
            monthly_net_cashflows=[dec(c, "monthly_net_cashflows") for c in cashflows],
            monthly_debt_service=dec(application.get("monthly_debt_service"),
                                     "monthly_debt_service"),
            mutations=mutations,
        )
        report = self.underwriter.evaluate(tenant_id, app, set(hashes))
        payload = serialize(report)
        payload["stateless_calculation"] = True
        normalized = {
            "application": {
                "prospect_code": app.prospect_code,
                "entity_type": app.entity_type,
                "has_nib": app.has_nib,
                "has_uu_pdp_consent": app.has_uu_pdp_consent,
                "requested_credit_limit": str(app.requested_credit_limit),
            },
            "mutations": [{
                "txn_id": m.txn_id, "timestamp": m.timestamp.isoformat(),
                "direction": m.direction, "amount": str(m.amount),
                # Nama counterparty tidak disimpan mentah; hanya hash.
                "counterparty_hash": salted_hash(m.counterparty_name),
                "is_own_account_sweep": m.is_own_account_sweep,
            } for m in mutations],
        }
        return self.save_report(tenant_id, payload, normalized=normalized)

    def render_briefing(self, tenant_id: str, scorecard_id: str,
                        candidate_narrative: str) -> dict:
        e = self.get_report(tenant_id, scorecard_id)
        report = LeadUnderwritingReport(
            scorecard_id=e["scorecard_id"], tenant_id=tenant_id,
            prospect_code=e["prospect_code"], counterparty_hash=e["counterparty_hash"],
            npwp_masked=e["npwp_masked"], bank_account_masked=e["bank_account_masked"],
            dscr_ratio=Decimal(e["dscr_ratio"]),
            composite_score=Decimal(e["composite_score"]),
            safe_credit_limit=Decimal(e["safe_credit_limit"]),
            recommended_top_days=e["recommended_top_days"],
            advisory_decision=e["advisory_decision"],
            findings=[LeadRiskFinding(f["category"], f["severity"],
                                      Decimal(f["exposure_amount"]), f["detail"])
                      for f in e.get("findings", [])],
            executive_metrics_locked={k: Decimal(v) for k, v in
                                      e["executive_metrics_locked"].items()},
            evidence_bundle_hash=e.get("evidence_bundle_hash", ""),
        )
        return {"scorecard_id": scorecard_id, "advisory_only": True,
                "briefing": self.underwriter.render_verified_briefing(
                    report, opt_str(candidate_narrative, "candidate_narrative", 8000))}

    async def evaluate_lead_risk_async(self, *a, **kw):
        return await asyncio.to_thread(self.evaluate_lead_risk, *a, **kw)

    async def get_report_async(self, tenant_id, scorecard_id):
        return await asyncio.to_thread(self.get_report, tenant_id, scorecard_id)

    async def list_reports_async(self, tenant_id, limit=20, offset=0):
        return await asyncio.to_thread(self.list_reports, tenant_id, limit, offset)

    async def render_briefing_async(self, *a, **kw):
        return await asyncio.to_thread(self.render_briefing, *a, **kw)


def build_default_service(environ=None) -> LeadRiskService:
    env = os.environ if environ is None else environ
    return LeadRiskService(ApiKeyAuthenticator.from_env(environ=env), environ=env)


def create_server(service: LeadRiskService, host: str = "127.0.0.1",
                  port: int = 8050, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc
    guard = guard or ProductionGuard("lead_risk", HardeningConfig.from_env())
    mcp = FastMCP("verity-lead-risk-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def evaluate_lead_risk(ctx: Context, application: dict,
                                 defaulted_counterparty_hashes: list[str] | None = None) -> dict:
        """Underwriting advisory-only prospek B2B dari parameter; rekening/NPWP hanya last4; scorecard tersimpan tenant-scoped."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "evaluate_lead_risk", lambda:
            service.evaluate_lead_risk_async(tenant_id, application,
                                             defaulted_counterparty_hashes))

    @mcp.tool()
    async def get_lead_risk_report(ctx: Context, scorecard_id: str) -> dict:
        """Baca ulang scorecard tenant ini dari store persisten."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "get_lead_risk_report", lambda:
            service.get_report_async(tenant_id, scorecard_id))

    @mcp.tool()
    async def render_lead_risk_briefing(ctx: Context, scorecard_id: str,
                                        candidate_narrative: str) -> dict:
        """Verifikasi naskah briefing terhadap metrik terkunci (EvidenceGuard) + disclaimer advisory-only."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "render_lead_risk_briefing", lambda:
            service.render_briefing_async(tenant_id, scorecard_id, candidate_narrative))

    @mcp.tool()
    async def list_lead_risk_reports(ctx: Context, limit: int = 20, offset: int = 0) -> dict:
        """Daftar metadata scorecard lead risk (scorecard_id) tenant ini (ID/waktu/hash, tanpa PII) untuk menemukan ID laporan; pagination limit 1..100."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(tenant_id, "list_lead_risk_reports", lambda:
            service.list_reports_async(tenant_id, limit, offset))

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Lead Risk MCP Server (advisory-only)",
        env_prefix="VERITY_LEAD_RISK_MCP", default_port=8050,
        build_service=build_default_service, create_server=create_server,
        argv=argv, pillar="lead_risk")


if __name__ == "__main__":
    main()
