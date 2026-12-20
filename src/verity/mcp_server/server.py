"""FastMCP server wired to ApiKeyAuthenticator + PostgresAuditRepository / InMemoryAuditStore (v0.6)."""
import argparse
import asyncio
import os
import uuid
from datetime import date
from decimal import Decimal
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.db.repositories import InMemoryAuditStore, PostgresAuditRepository
from verity.db.rls_session import build_async_session_factory
from verity.domain.decimal_math import parse_indonesian_number
from verity.domain.report_generator import build_pnl_and_sku_report
from verity.ingest.csv_parser import parse_report_in_memory
from verity.ingest.pipeline_service import DEFAULT_FEE_RULES_PATH, DEFAULT_SCHEMA_PATH, run_end_to_end_report_audit

try:
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("verity-bi-mcp")
except ImportError:
    mcp = None


class VerityMcpService:
    """Authenticated MCP tool handler sharing persistence & tenant isolation with FastAPI."""

    def __init__(
        self,
        authenticator: ApiKeyAuthenticator,
        store: InMemoryAuditStore | None = None,
        pg_repo: PostgresAuditRepository | None = None,
    ):
        self.auth = authenticator
        self.store = store if store is not None else InMemoryAuditStore()
        self.pg_repo = pg_repo
        self._run_contexts: dict[str, dict] = {}

    def ingest_marketplace_report(
        self,
        api_key: str,
        marketplace: str,
        report_type: str,
        file_bytes: bytes,
        schema_path: str | Path = DEFAULT_SCHEMA_PATH,
        filename: str = "",
    ) -> dict:
        tenant_id = self.auth.authenticate_sync(api_key)
        if marketplace != "shopee_id":
            raise ValueError("ERR_VALIDATION_FAILED: Hanya marketplace 'shopee_id' yang didukung pada v0.6.")
        parsed = parse_report_in_memory(
            file_bytes, tenant_id, report_type, schema_path, self.store.seen_hashes, filename=filename
        )
        self.store.save_upload(tenant_id, report_type, file_bytes, filename or f"{report_type}.csv")
        return {
            "upload_id": str(uuid.uuid4()),
            "tenant_id": tenant_id,
            "status": parsed["status"],
            "rows_parsed": parsed["rows_parsed"],
            "detected_sheet": parsed["detected_sheet"],
            "detected_header_row": parsed["detected_header_row"],
            "rows_quarantined": 0,
            "schema_warnings": [],
            "idempotency_hash": parsed["idempotency_hash"],
        }

    def _execute_reconcile_core(
        self,
        tenant_id: str,
        audit_period_end: str,
        store_ad_spend_idr: str = "0.00",
        schema_path: str | Path = DEFAULT_SCHEMA_PATH,
        fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
        rounding_tolerance_idr: int | str | Decimal = Decimal("100.00"),
    ) -> dict:
        files = self.store.get_uploads(tenant_id)
        for req in ("orders", "settlements", "sku_cogs"):
            if req not in files:
                raise ValueError(f"ERR_MISSING_REQUIRED_DATASET: Dataset '{req}' belum diunggah untuk tenant ini.")
        tol = (
            rounding_tolerance_idr
            if isinstance(rounding_tolerance_idr, Decimal)
            else parse_indonesian_number(str(rounding_tolerance_idr))
        )
        return run_end_to_end_report_audit(
            tenant_id=tenant_id,
            orders_bytes=files["orders"][0],
            settlements_bytes=files["settlements"][0],
            sku_cogs_bytes=files["sku_cogs"][0],
            orders_filename=files["orders"][1],
            settlements_filename=files["settlements"][1],
            cogs_filename=files["sku_cogs"][1],
            audit_period_end=date.fromisoformat(audit_period_end),
            store_ad_spend_idr=parse_indonesian_number(store_ad_spend_idr),
            rounding_tolerance_idr=tol,
            schema_path=schema_path,
            fee_rules_path=fee_rules_path,
            include_domain_objects=True,
        )

    def _stash_and_strip_context(self, run_id: str, tenant_id: str, result: dict) -> None:
        dom = result.pop("_domain_objects", None)
        if dom is not None:
            self._run_contexts[run_id] = {
                "tenant_id": tenant_id,
                "orders": dom["orders"],
                "reconcile_raw": dom["reconcile_raw"],
            }

    async def reconcile_settlement_and_fees_async(
        self,
        api_key: str,
        audit_period_start: str,
        audit_period_end: str,
        store_ad_spend_idr: str = "0.00",
        schema_path: str | Path = DEFAULT_SCHEMA_PATH,
        fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
        rounding_tolerance_idr: int | str | Decimal = Decimal("100.00"),
    ) -> dict:
        tenant_id = await self.auth.authenticate_async(api_key)
        result = self._execute_reconcile_core(
            tenant_id=tenant_id,
            audit_period_end=audit_period_end,
            store_ad_spend_idr=store_ad_spend_idr,
            schema_path=schema_path,
            fee_rules_path=fee_rules_path,
            rounding_tolerance_idr=rounding_tolerance_idr,
        )
        if self.pg_repo is not None:
            run_id = await self.pg_repo.persist_full_audit_transaction(
                tenant_id=tenant_id,
                actor_id=f"mcp:{tenant_id[:8]}",
                period_start=date.fromisoformat(audit_period_start),
                period_end=date.fromisoformat(audit_period_end),
                audit_payload=result,
                worker_id="verity-mcp-worker",
            )
            self._stash_and_strip_context(run_id, tenant_id, result)
            self.store.runs[run_id] = {"tenant_id": tenant_id, "result": result}
        else:
            run_id = self.store.save_run(tenant_id, result)
            self._stash_and_strip_context(run_id, tenant_id, result)
        return {"audit_run_id": run_id, **result["reconcile"]}

    def reconcile_settlement_and_fees(
        self,
        api_key: str,
        audit_period_start: str,
        audit_period_end: str,
        store_ad_spend_idr: str = "0.00",
        schema_path: str | Path = DEFAULT_SCHEMA_PATH,
        fee_rules_path: str | Path = DEFAULT_FEE_RULES_PATH,
        rounding_tolerance_idr: int | str | Decimal = Decimal("100.00"),
    ) -> dict:
        tenant_id = self.auth.authenticate_sync(api_key)
        result = self._execute_reconcile_core(
            tenant_id=tenant_id,
            audit_period_end=audit_period_end,
            store_ad_spend_idr=store_ad_spend_idr,
            schema_path=schema_path,
            fee_rules_path=fee_rules_path,
            rounding_tolerance_idr=rounding_tolerance_idr,
        )
        if self.pg_repo is not None:
            run_id = asyncio.run(
                self.pg_repo.persist_full_audit_transaction(
                    tenant_id=tenant_id,
                    actor_id=f"mcp:{tenant_id[:8]}",
                    period_start=date.fromisoformat(audit_period_start),
                    period_end=date.fromisoformat(audit_period_end),
                    audit_payload=result,
                    worker_id="verity-mcp-worker",
                )
            )
            self._stash_and_strip_context(run_id, tenant_id, result)
            self.store.runs[run_id] = {"tenant_id": tenant_id, "result": result}
        else:
            run_id = self.store.save_run(tenant_id, result)
            self._stash_and_strip_context(run_id, tenant_id, result)
        return {"audit_run_id": run_id, **result["reconcile"]}

    def calculate_sku_profit_and_margin(
        self,
        api_key: str,
        audit_run_id: str,
        store_ad_spend_idr: str | None = None,
        include_quarantined: bool = False,
    ) -> dict:
        tenant_id = self.auth.authenticate_sync(api_key)
        run = self.store.get_run(tenant_id, audit_run_id)
        if run is None:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: audit_run_id tidak ditemukan untuk tenant ini.")
        ctx = self._run_contexts.get(audit_run_id)
        if ctx is not None and ctx["tenant_id"] == tenant_id and (store_ad_spend_idr is not None or include_quarantined):
            ad_spend = parse_indonesian_number(store_ad_spend_idr or "0.00")
            return build_pnl_and_sku_report(
                ctx["reconcile_raw"],
                ctx["orders"],
                store_ad_spend_idr=ad_spend,
                include_quarantined=include_quarantined,
            )
        return run["pnl"]

    def generate_audit_leakage_report(self, api_key: str, audit_run_id: str, output_format: str = "csv_dispute") -> dict:
        tenant_id = self.auth.authenticate_sync(api_key)
        run = self.store.get_run(tenant_id, audit_run_id)
        if run is None:
            raise UnauthorizedTenantError("ERR_TENANT_UNAUTHORIZED: audit_run_id tidak ditemukan untuk tenant ini.")
        rep = run["report"]
        return {
            "audit_run_id": audit_run_id,
            "output_format": output_format,
            "evidence_bundle_hash": rep["evidence_bundle_hash"],
            "executive_metrics_locked": rep["executive_metrics_locked"],
            "verified_narrative": rep["verified_narrative"],
            "dispute_claim_csv": rep["dispute_claim_csv"],
        }


_DATABASE_URL = os.getenv("DATABASE_URL")
_DEFAULT_PG = PostgresAuditRepository(build_async_session_factory(_DATABASE_URL)) if _DATABASE_URL else None
DEFAULT_MCP_SERVICE = VerityMcpService(
    authenticator=ApiKeyAuthenticator.from_env(pg_repo=_DEFAULT_PG),
    pg_repo=_DEFAULT_PG,
)

if mcp is not None:
    @mcp.tool()
    def ingest_marketplace_report(
        api_key: str, marketplace: str, report_type: str, file_uri: str, period_start: str, period_end: str
    ) -> dict:
        p = Path(file_uri)
        return DEFAULT_MCP_SERVICE.ingest_marketplace_report(
            api_key, marketplace, report_type, p.read_bytes(), filename=p.name
        )

    @mcp.tool()
    async def reconcile_settlement_and_fees(
        api_key: str, audit_period_start: str, audit_period_end: str, rounding_tolerance_idr: int = 100
    ) -> dict:
        return await DEFAULT_MCP_SERVICE.reconcile_settlement_and_fees_async(
            api_key=api_key,
            audit_period_start=audit_period_start,
            audit_period_end=audit_period_end,
            rounding_tolerance_idr=rounding_tolerance_idr,
        )

    @mcp.tool()
    def calculate_sku_profit_and_margin(
        api_key: str, audit_run_id: str, store_ad_spend_idr: str = "0.00", include_quarantined: bool = False
    ) -> dict:
        return DEFAULT_MCP_SERVICE.calculate_sku_profit_and_margin(
            api_key=api_key,
            audit_run_id=audit_run_id,
            store_ad_spend_idr=store_ad_spend_idr,
            include_quarantined=include_quarantined,
        )

    @mcp.tool()
    def generate_audit_leakage_report(api_key: str, audit_run_id: str, output_format: str = "csv_dispute") -> dict:
        return DEFAULT_MCP_SERVICE.generate_audit_leakage_report(api_key, audit_run_id, output_format)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verity Business Intelligence — Domain Intelligence MCP Server")
    parser.add_argument("--transport", choices=["stdio", "sse"], default="stdio", help="MCP transport protocol")
    args = parser.parse_args()
    if mcp is None:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.")
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
