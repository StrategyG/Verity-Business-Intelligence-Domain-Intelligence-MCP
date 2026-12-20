"""Verity Finance MCP Server (MCP #2 — v0.2.0).

Implements the 4 TDD-contracted FastMCP tools:
1. ingest_finance_statement
2. reconcile_cash_and_invoices
3. analyze_cashflow_and_anomalies
4. generate_finance_audit_pack

Enforces:
- Mandatory API Key authentication (tenant_id derived strictly from API key, never user/LLM input)
- Zero-Float Decimal arithmetic & UU PDP in-memory masking (account_last4, zero raw disk persistence)
- EvidenceGuardV2 fail-closed narrative validation
- Shared Core Engine #5 Pay-Per-Call usage metering & hard-cap protection
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import date
from decimal import Decimal
import hashlib
import os
from pathlib import Path
import uuid

from verity_finance.core.decimal_math import ZERO, parse_indonesian_number, round_2dp
from verity_finance.core.evidence_guard import EvidenceGuardV2
from verity_finance.core.usage_metering import TierPlan, UsageMeter, WhiteLabelConfig
from verity_finance.domain.models import (
    BankMutation,
    FinanceFindingCategory,
    LedgerInvoice,
    MdrRule,
    PaymentSettlement,
    VendorWhitelist,
)
from verity_finance.domain.reconciler import reconcile_finance_period
from verity_finance.ingest.bank_parser import (
    parse_bank_csv_in_memory,
    parse_bank_xlsx_in_memory,
    parse_invoice_ledger_csv_in_memory,
    parse_settlement_csv_in_memory,
)

try:
    from mcp.server.fastmcp import FastMCP
    mcp = FastMCP("verity-finance-mcp")
except ImportError:
    mcp = None


class UnauthorizedFinanceTenantError(PermissionError):
    code = "ERR_UNAUTHORIZED_TENANT"


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


class FinanceApiKeyAuthenticator:
    """Resolves tenant_id strictly from verified API key hashes."""

    def __init__(self, static_key_map: dict[str, str] | None = None):
        self._hash_to_tenant: dict[str, str] = {}
        if static_key_map:
            for raw_or_hash, tenant_id in static_key_map.items():
                if len(raw_or_hash) == 64 and all(c in "0123456789abcdef" for c in raw_or_hash.lower()):
                    self._hash_to_tenant[raw_or_hash.lower()] = tenant_id
                else:
                    self._hash_to_tenant[hash_api_key(raw_or_hash)] = tenant_id

    def register_key(self, raw_api_key: str, tenant_id: str) -> None:
        self._hash_to_tenant[hash_api_key(raw_api_key)] = tenant_id

    def authenticate(self, api_key: str) -> str:
        if not api_key or not isinstance(api_key, str):
            raise UnauthorizedFinanceTenantError("ERR_UNAUTHORIZED_TENANT: API key wajib diisi.")
        tenant_id = self._hash_to_tenant.get(hash_api_key(api_key))
        if not tenant_id:
            raise UnauthorizedFinanceTenantError("ERR_UNAUTHORIZED_TENANT: API key tidak valid atau tidak aktif.")
        return tenant_id


class InMemoryFinanceStore:
    """Tenant-isolated in-memory store for Finance MCP v0.2 staging, audit runs, and metering."""

    def __init__(self) -> None:
        self.seen_hashes: set[str] = set()
        self.mutations: dict[str, list[BankMutation]] = defaultdict(list)
        self.settlements: dict[str, list[PaymentSettlement]] = defaultdict(list)
        self.invoices: dict[str, list[LedgerInvoice]] = defaultdict(list)
        self.mdr_rules: dict[str, list[MdrRule]] = defaultdict(list)
        self.whitelist: dict[str, list[VendorWhitelist]] = defaultdict(list)
        self.audit_runs: dict[str, dict] = {}
        self.usage_meters: dict[tuple[str, str], UsageMeter] = {}
        self.whitelabel_configs: dict[str, WhiteLabelConfig] = {}

    def get_or_create_meter(
        self,
        tenant_id: str,
        billing_month: str,
        tier_plan: TierPlan = TierPlan.PROFESSIONAL,
    ) -> UsageMeter:
        key = (tenant_id, billing_month)
        if key not in self.usage_meters:
            self.usage_meters[key] = UsageMeter(
                tenant_id=tenant_id,
                billing_month=billing_month,
                tier_plan=tier_plan,
            )
        return self.usage_meters[key]


class VerityFinanceMcpService:
    """Authenticated Finance MCP v0.2 service exposing all 4 TDD-contracted tools."""

    def __init__(
        self,
        authenticator: FinanceApiKeyAuthenticator,
        store: InMemoryFinanceStore | None = None,
    ) -> None:
        self.auth = authenticator
        self.store = store if store is not None else InMemoryFinanceStore()

    def _charge_usage(self, tenant_id: str, period_ref: str) -> None:
        billing_month = period_ref[:7] if len(period_ref) >= 7 else date.today().strftime("%Y-%m")
        meter = self.store.get_or_create_meter(tenant_id, billing_month)
        meter.consume_call(1)

    def ingest_finance_statement(
        self,
        api_key: str,
        source_type: str,
        file_uri: str,
        period_start: str,
        period_end: str,
        bank_code: str = "BCA",
        raw_account_no: str = "0000",
        file_bytes: bytes | None = None,
    ) -> dict:
        tenant_id = self.auth.authenticate(api_key)
        self._charge_usage(tenant_id, period_end)

        if source_type not in ("bank_mutation", "qris_pos_settlement", "ap_ar_ledger"):
            raise ValueError(f"ERR_VALIDATION_FAILED: source_type '{source_type}' tidak valid.")

        raw_bytes = file_bytes if file_bytes is not None else Path(file_uri).read_bytes()
        lower_uri = str(file_uri).lower()

        if source_type == "bank_mutation":
            if bank_code not in ("BCA", "MANDIRI", "BRI", "OTHER"):
                raise ValueError(f"ERR_VALIDATION_FAILED: bank_code '{bank_code}' tidak valid.")
            if lower_uri.endswith(".xlsx") or raw_bytes[:2] == b"PK":
                parsed = parse_bank_xlsx_in_memory(
                    raw_bytes, tenant_id, bank_code, raw_account_no, self.store.seen_hashes
                )
            else:
                parsed = parse_bank_csv_in_memory(
                    raw_bytes, tenant_id, bank_code, raw_account_no, self.store.seen_hashes
                )
            if parsed["status"] == "PARSED":
                for r in parsed["rows"]:
                    self.store.mutations[tenant_id].append(
                        BankMutation(
                            tenant_id=r["tenant_id"],
                            bank_code=r["bank_code"],
                            account_last4=r["account_last4"],
                            tx_date=r["tx_date"],
                            direction=r["direction"],
                            amount=r["amount"],
                            description_masked=r["description_masked"],
                            counterparty_norm=r.get("counterparty_norm", r["description_masked"][:40]),
                            line_seq=r["line_seq"],
                            invoice_ref=r.get("invoice_ref", ""),
                            is_recurring_tag=bool(r.get("is_recurring_tag", False)),
                        )
                    )
        elif source_type == "qris_pos_settlement":
            parsed = parse_settlement_csv_in_memory(raw_bytes, tenant_id, self.store.seen_hashes)
            if parsed["status"] == "PARSED":
                self.store.settlements[tenant_id].extend(parsed["rows"])
        else:
            parsed = parse_invoice_ledger_csv_in_memory(raw_bytes, tenant_id, self.store.seen_hashes)
            if parsed["status"] == "PARSED":
                self.store.invoices[tenant_id].extend(parsed["rows"])

        return {
            "upload_id": str(uuid.uuid4()),
            "status": parsed["status"],
            "rows_parsed": parsed["rows_parsed"],
            "detected_sheet": parsed.get("detected_sheet", "CSV"),
            "detected_header_row": parsed.get("detected_header_row", 1),
            "idempotency_hash": parsed["idempotency_hash"],
        }

    def reconcile_cash_and_invoices(
        self,
        api_key: str,
        audit_period_start: str,
        audit_period_end: str,
        settlement_grace_days: int = 3,
        mdr_tolerance_idr: str | int | Decimal = Decimal("500.00"),
    ) -> dict:
        tenant_id = self.auth.authenticate(api_key)
        self._charge_usage(tenant_id, audit_period_end)

        p_start = date.fromisoformat(audit_period_start)
        p_end = date.fromisoformat(audit_period_end)
        tol = (
            mdr_tolerance_idr
            if isinstance(mdr_tolerance_idr, Decimal)
            else parse_indonesian_number(str(mdr_tolerance_idr))
        )

        mutations = [
            m for m in self.store.mutations.get(tenant_id, [])
            if p_start <= m.tx_date <= p_end
        ]
        settlements = [
            s for s in self.store.settlements.get(tenant_id, [])
            if p_start <= s.settlement_date <= p_end
        ]
        invoices = list(self.store.invoices.get(tenant_id, []))
        mdr_rules = list(self.store.mdr_rules.get(tenant_id, []))
        whitelist = list(self.store.whitelist.get(tenant_id, []))

        raw = reconcile_finance_period(
            mutations=mutations,
            settlements=settlements,
            invoices=invoices,
            mdr_rules=mdr_rules,
            whitelist=whitelist,
            audit_period_end=p_end,
            settlement_grace_days=settlement_grace_days,
            mdr_tolerance_idr=tol,
        )

        audit_run_id = str(uuid.uuid4())
        total_outflow = round_2dp(sum((m.amount for m in mutations if m.direction == "DB"), ZERO))
        self.store.audit_runs[audit_run_id] = {
            "tenant_id": tenant_id,
            "period_start": audit_period_start,
            "period_end": audit_period_end,
            "total_outflow": total_outflow,
            "raw": raw,
        }

        serialized_findings = [
            {
                "category": f.category.value,
                "severity": f.severity,
                "detected_amount_idr": f"{f.detected_amount:.2f}",
                "description": f.description,
                "reference_data": f.reference_data,
            }
            for f in raw["findings"]
        ]

        return {
            "audit_run_id": audit_run_id,
            "matched_inflow_count": raw["matched_inflow_count"],
            "in_transit_count": raw["in_transit_count"],
            "leakage_count": raw["leakage_count"],
            "total_direct_leakage_idr": raw["total_direct_leakage_idr"],
            "total_cash_at_risk_idr": raw["total_cash_at_risk_idr"],
            "findings": serialized_findings,
        }

    def _get_run_for_tenant(self, tenant_id: str, audit_run_id: str) -> dict:
        rec = self.store.audit_runs.get(audit_run_id)
        if rec is None or rec["tenant_id"] != tenant_id:
            raise PermissionError("ERR_AUDIT_RUN_NOT_FOUND_OR_FORBIDDEN: Audit run tidak ditemukan untuk tenant ini.")
        return rec

    def analyze_cashflow_and_anomalies(
        self,
        api_key: str,
        audit_run_id: str,
    ) -> dict:
        tenant_id = self.auth.authenticate(api_key)
        rec = self._get_run_for_tenant(tenant_id, audit_run_id)
        self._charge_usage(tenant_id, rec["period_end"])

        raw = rec["raw"]
        locked = raw["executive_metrics_locked"]
        actual_inflow = Decimal(locked["actual_bank_inflow_idr"])
        total_outflow = rec["total_outflow"]
        net_cash_position = round_2dp(actual_inflow - total_outflow)

        vendor_totals: dict[str, Decimal] = defaultdict(lambda: ZERO)
        overdue_ar_list: list[dict] = []

        for f in raw["findings"]:
            if f.category == FinanceFindingCategory.OVERDUE_AR_TRAP:
                overdue_ar_list.append({
                    "invoice_no": f.reference_data.get("invoice_no", ""),
                    "days_overdue": f.reference_data.get("days_overdue", 0),
                    "amount_idr": f"{f.detected_amount:.2f}",
                    "description": f.description,
                })
            else:
                vendor_key = str(
                    f.reference_data.get("counterparty")
                    or f.reference_data.get("batch_ref")
                    or f.reference_data.get("invoice_no")
                    or "UNKNOWN"
                )
                vendor_totals[vendor_key] = round_2dp(vendor_totals[vendor_key] + f.detected_amount)

        vendor_risk_breakdown = [
            {"vendor_or_ref": k, "total_risk_idr": f"{v:.2f}"}
            for k, v in sorted(vendor_totals.items(), key=lambda kv: kv[1], reverse=True)
        ]

        return {
            "cashflow_summary": {
                "expected_inflow": locked["expected_inflow_idr"],
                "actual_bank_inflow": locked["actual_bank_inflow_idr"],
                "unreconciled_gap": locked["unreconciled_gap_idr"],
                "total_outflow": f"{total_outflow:.2f}",
                "direct_leakage": locked["total_direct_leakage_idr"],
                "overdue_ar": locked["overdue_ar_idr"],
                "net_cash_position": f"{net_cash_position:.2f}",
            },
            "vendor_risk_breakdown": vendor_risk_breakdown,
            "overdue_ar_list": overdue_ar_list,
        }

    def generate_finance_audit_pack(
        self,
        api_key: str,
        audit_run_id: str,
        output_format: str = "json",
    ) -> dict:
        tenant_id = self.auth.authenticate(api_key)
        rec = self._get_run_for_tenant(tenant_id, audit_run_id)
        self._charge_usage(tenant_id, rec["period_end"])

        if output_format not in ("json", "csv_findings", "markdown_exec"):
            raise ValueError(f"ERR_VALIDATION_FAILED: output_format '{output_format}' tidak valid.")

        raw = rec["raw"]
        locked = raw["executive_metrics_locked"]
        narrative = raw["verified_narrative"]
        EvidenceGuardV2.verify_payload(narrative, locked)

        wl = self.store.whitelabel_configs.get(tenant_id)
        brand_prefix = f"[{wl.brand_name}] " if wl is not None else ""

        result = {
            "evidence_bundle_hash": raw["evidence_bundle_hash"],
            "executive_metrics_locked": locked,
            "verified_narrative": f"{brand_prefix}{narrative}",
            "findings_csv": raw["findings_csv"],
            "output_format": output_format,
        }
        return result


_default_service: VerityFinanceMcpService | None = None


def get_default_service() -> VerityFinanceMcpService:
    global _default_service
    if _default_service is None:
        dev_key = os.getenv("VERITY_FINANCE_DEV_API_KEY", "verity-finance-dev-key")
        dev_tenant = os.getenv("VERITY_FINANCE_DEV_TENANT_ID", "11111111-1111-1111-1111-111111111111")
        auth = FinanceApiKeyAuthenticator({dev_key: dev_tenant})
        _default_service = VerityFinanceMcpService(auth)
    return _default_service


if mcp is not None:
    @mcp.tool()
    async def ingest_finance_statement(
        api_key: str,
        source_type: str,
        file_uri: str,
        period_start: str,
        period_end: str,
        bank_code: str = "BCA",
        raw_account_no: str = "0000",
    ) -> dict:
        """Ingest and parse bank mutation CSV/XLSX, QRIS settlement, or AP/AR invoice ledger."""
        return get_default_service().ingest_finance_statement(
            api_key=api_key,
            source_type=source_type,
            file_uri=file_uri,
            period_start=period_start,
            period_end=period_end,
            bank_code=bank_code,
            raw_account_no=raw_account_no,
        )

    @mcp.tool()
    async def reconcile_cash_and_invoices(
        api_key: str,
        audit_period_start: str,
        audit_period_end: str,
        settlement_grace_days: int = 3,
        mdr_tolerance_idr: str = "500.00",
    ) -> dict:
        """Execute deterministic matching across bank mutations, payment settlements, and AP/AR invoices."""
        return get_default_service().reconcile_cash_and_invoices(
            api_key=api_key,
            audit_period_start=audit_period_start,
            audit_period_end=audit_period_end,
            settlement_grace_days=settlement_grace_days,
            mdr_tolerance_idr=mdr_tolerance_idr,
        )

    @mcp.tool()
    async def analyze_cashflow_and_anomalies(
        api_key: str,
        audit_run_id: str,
    ) -> dict:
        """Analyze cash position, cashflow gap, vendor risk breakdown, and overdue receivables."""
        return get_default_service().analyze_cashflow_and_anomalies(
            api_key=api_key,
            audit_run_id=audit_run_id,
        )

    @mcp.tool()
    async def generate_finance_audit_pack(
        api_key: str,
        audit_run_id: str,
        output_format: str = "json",
    ) -> dict:
        """Generate immutable audit bundle, dispute CSV files, and EvidenceGuardV2 verified narrative."""
        return get_default_service().generate_finance_audit_pack(
            api_key=api_key,
            audit_run_id=audit_run_id,
            output_format=output_format,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Verity Finance MCP Server (MCP #2 v0.2.0)")
    parser.add_argument("--transport", choices=["stdio", "sse"], default="stdio")
    args = parser.parse_args()
    if mcp is None:
        raise RuntimeError("Package 'mcp' tidak terpasang. Install dengan: pip install mcp")
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
