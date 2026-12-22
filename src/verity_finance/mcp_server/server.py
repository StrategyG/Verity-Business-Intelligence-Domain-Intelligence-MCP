"""Verity Finance MCP Server (MCP #2) — kontrak P0 setara Marketplace.

Kontrak P0:
- Transport streamable-http resmi FastMCP + stdio (sse dipertahankan),
  default bind 127.0.0.1, host/port via argumen/env
  (``VERITY_FINANCE_MCP_HOST``/``VERITY_FINANCE_MCP_PORT``, fallback
  ``VERITY_MCP_HOST``/``VERITY_MCP_PORT``).
- Tenant dari header ``Authorization: Bearer`` / ``X-API-Key`` (HTTP) atau
  env ``VERITY_STDIO_API_KEY`` (stdio), authenticator yang sama dengan
  Marketplace (``VERITY_API_KEYS_JSON``). Tidak ada ``api_key``,
  ``file_uri``, atau ``raw_account_no`` di schema tool; tidak ada fallback
  dev-key; tanpa kredensial server menolak start. Identitas rekening
  hanya ``account_last4`` opsional (4 digit) — nomor penuh tidak pernah
  diterima/disimpan.
- Ingest ``file_content_base64`` + ``filename`` csv/xlsx maks 10 MiB;
  path lokal tidak dibaca.
- Persistensi file lokal tenant-scoped (namespace ``finance`` di bawah
  ``VERITY_DATA_DIR``) tahan restart; yang disimpan baris canonical hasil
  parse dengan PII teredaksi parser (NIK/telepon/email), bukan file
  mentah. Ingest ulang file sama idempotent (``DUPLICATE_SKIPPED``);
  ingest file berbeda untuk source_type yang sama menggantikan dataset
  sebelumnya (semantik yang sama dengan Marketplace).
- Kerja sinkron CPU/IO di threadpool (``asyncio.to_thread``); ingest
  diserialisasi per (tenant, source_type).
- Completeness/provenance jujur: reconcile wajib dataset bank_mutation;
  settlement/invoice yang belum diunggah dinyatakan di ``completeness``
  (status PARTIAL), bukan dianggap nol diam-diam.
- Metering pay-per-call + hard cap tetap berlaku; default in-memory per
  proses, atau backend bersama opsional
  ``VERITY_METERING_STATE_BACKEND=file|postgres`` agar dibagi
  antar-instance dan tahan restart.
"""

import asyncio
import hashlib
import os
import re
import threading
import uuid
from collections import defaultdict
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path

from verity.api.auth import ApiKeyAuthenticator, UnauthorizedTenantError
from verity.mcp_server.p0_common import (
    HardeningConfig,
    ProductionGuard,
    VERITY_VERSION,
    FilePillarStore,
    IngestLocks,
    decode_upload_base64,
    require_tenant,
    resolve_tenant,
    run_pillar_server,
    partial_narrative_prefix,
    period_warnings,
    validate_period,
)
from verity_finance.core.decimal_math import ZERO, parse_indonesian_number, round_2dp
from verity_finance.core.evidence_guard import EvidenceGuardV2
from verity.mcp_server.metering_state import (
    SharedHardCapExceededError, metering_state_from_env,
)
from verity_finance.core.usage_metering import (
    HardCapExceededError, TierPlan, UsageMeter, WhiteLabelConfig,
)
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

SOURCE_TYPES = ("bank_mutation", "qris_pos_settlement", "ap_ar_ledger")
BANK_CODES = ("BCA", "MANDIRI", "BRI", "OTHER")
_LAST4_RE = re.compile(r"^\d{4}$")

# Kompatibilitas nama error lama untuk pemanggil internal/test.
UnauthorizedFinanceTenantError = UnauthorizedTenantError


def _dec(value) -> str:
    return f"{Decimal(str(value)):.2f}"


def _mutation_to_row(m: BankMutation) -> dict:
    return {
        "tenant_id": m.tenant_id, "bank_code": m.bank_code,
        "account_last4": m.account_last4, "tx_date": m.tx_date.isoformat(),
        "direction": m.direction, "amount": _dec(m.amount),
        "description_masked": m.description_masked,
        "counterparty_norm": m.counterparty_norm, "line_seq": m.line_seq,
        "invoice_ref": m.invoice_ref, "is_recurring_tag": m.is_recurring_tag,
    }


def _row_to_mutation(r: dict) -> BankMutation:
    return BankMutation(
        tenant_id=r["tenant_id"], bank_code=r["bank_code"],
        account_last4=r["account_last4"], tx_date=date.fromisoformat(r["tx_date"]),
        direction=r["direction"], amount=Decimal(r["amount"]),
        description_masked=r["description_masked"],
        counterparty_norm=r.get("counterparty_norm", r["description_masked"][:40]),
        line_seq=int(r["line_seq"]), invoice_ref=r.get("invoice_ref", ""),
        is_recurring_tag=bool(r.get("is_recurring_tag", False)),
    )


def _settlement_to_row(s: PaymentSettlement) -> dict:
    return {
        "tenant_id": s.tenant_id, "provider_code": s.provider_code,
        "payment_method": s.payment_method,
        "settlement_date": s.settlement_date.isoformat(), "batch_ref": s.batch_ref,
        "gross_amount": _dec(s.gross_amount), "mdr_fee_actual": _dec(s.mdr_fee_actual),
        "net_settlement_amount": _dec(s.net_settlement_amount),
    }


def _row_to_settlement(r: dict) -> PaymentSettlement:
    return PaymentSettlement(
        tenant_id=r["tenant_id"], provider_code=r["provider_code"],
        payment_method=r["payment_method"],
        settlement_date=date.fromisoformat(r["settlement_date"]),
        batch_ref=r["batch_ref"], gross_amount=Decimal(r["gross_amount"]),
        mdr_fee_actual=Decimal(r["mdr_fee_actual"]),
        net_settlement_amount=Decimal(r["net_settlement_amount"]),
    )


def _invoice_to_row(i: LedgerInvoice) -> dict:
    return {
        "tenant_id": i.tenant_id, "invoice_type": i.invoice_type,
        "invoice_no": i.invoice_no, "counterparty_code": i.counterparty_code,
        "issue_date": i.issue_date.isoformat(), "due_date": i.due_date.isoformat(),
        "total_amount": _dec(i.total_amount),
    }


def _row_to_invoice(r: dict) -> LedgerInvoice:
    return LedgerInvoice(
        tenant_id=r["tenant_id"], invoice_type=r["invoice_type"],
        invoice_no=r["invoice_no"], counterparty_code=r["counterparty_code"],
        issue_date=date.fromisoformat(r["issue_date"]),
        due_date=date.fromisoformat(r["due_date"]),
        total_amount=Decimal(r["total_amount"]),
    )


class VerityFinanceMcpService:
    """Handler tool Finance; tenant sudah terautentikasi di layer transport."""

    def __init__(
        self,
        authenticator: ApiKeyAuthenticator | None = None,
        store: FilePillarStore | None = None,
        data_dir: str | Path | None = None,
        environ=None,
        metering_backend=None,
    ) -> None:
        self.auth = authenticator if authenticator is not None else ApiKeyAuthenticator()
        self.store = store if store is not None else FilePillarStore(
            "finance", SOURCE_TYPES, data_dir=data_dir
        )
        self._ingest_locks = IngestLocks()
        self._usage_meters: dict[tuple[str, str], UsageMeter] = {}
        self._meter_lock = threading.Lock()
        # None = in-memory per proses (default); backend bersama dibagi
        # antar-instance dan tahan restart.
        self._metering_backend = metering_backend if metering_backend is not None \
            else metering_state_from_env("finance", environ=environ)

    # --- konfigurasi referensi tenant (persisten di state store) -------------
    def set_mdr_rules(self, tenant_id: str, rules: list[MdrRule]) -> None:
        rows = [{
            "provider_code": r.provider_code, "payment_method": r.payment_method,
            "mdr_rate_pct": str(r.mdr_rate_pct), "fixed_fee_idr": _dec(r.fixed_fee_idr),
            "version": r.version, "effective_from": r.effective_from.isoformat(),
            "effective_to": r.effective_to.isoformat() if r.effective_to else None,
        } for r in rules]
        self.store.update_state(tenant_id, lambda s: s.__setitem__("mdr_rules", rows))

    def set_whitelist(self, tenant_id: str, entries: list[VendorWhitelist]) -> None:
        rows = [{
            "tenant_id": w.tenant_id, "counterparty_code": w.counterparty_code,
            "max_single_tx_idr": _dec(w.max_single_tx_idr),
            "max_monthly_idr": _dec(w.max_monthly_idr),
            "is_approved_recurring": w.is_approved_recurring,
        } for w in entries]
        self.store.update_state(tenant_id, lambda s: s.__setitem__("whitelist", rows))

    def set_whitelabel(self, tenant_id: str, config: WhiteLabelConfig) -> None:
        row = {
            "tenant_id": config.tenant_id, "brand_name": config.brand_name,
            "primary_color_hex": config.primary_color_hex, "logo_url": config.logo_url,
            "custom_domain": config.custom_domain, "support_email": config.support_email,
        }
        self.store.update_state(tenant_id, lambda s: s.__setitem__("whitelabel", row))

    def _mdr_rules(self, tenant_id: str) -> list[MdrRule]:
        return [MdrRule(
            provider_code=r["provider_code"], payment_method=r["payment_method"],
            mdr_rate_pct=Decimal(r["mdr_rate_pct"]), fixed_fee_idr=Decimal(r["fixed_fee_idr"]),
            version=r["version"], effective_from=date.fromisoformat(r["effective_from"]),
            effective_to=date.fromisoformat(r["effective_to"]) if r.get("effective_to") else None,
        ) for r in self.store.get_state(tenant_id).get("mdr_rules", [])]

    def _whitelist(self, tenant_id: str) -> list[VendorWhitelist]:
        return [VendorWhitelist(
            tenant_id=r["tenant_id"], counterparty_code=r["counterparty_code"],
            max_single_tx_idr=Decimal(r["max_single_tx_idr"]),
            max_monthly_idr=Decimal(r["max_monthly_idr"]),
            is_approved_recurring=bool(r.get("is_approved_recurring", False)),
        ) for r in self.store.get_state(tenant_id).get("whitelist", [])]

    def _whitelabel(self, tenant_id: str) -> WhiteLabelConfig | None:
        row = self.store.get_state(tenant_id).get("whitelabel")
        return WhiteLabelConfig(**row) if row else None

    # --- metering ---------------------------------------------------------------
    def get_or_create_meter(self, tenant_id: str, billing_month: str,
                            tier_plan: TierPlan = TierPlan.PROFESSIONAL) -> UsageMeter:
        if self._metering_backend is not None:
            snap = self._metering_backend.snapshot(tenant_id, billing_month)
            return UsageMeter(
                tenant_id=tenant_id, billing_month=billing_month,
                tier_plan=tier_plan, free_quota_calls=snap.free_quota_calls,
                calls_used=snap.calls_used,
                price_per_call_idr=snap.price_per_call_idr,
                hard_cap_idr=snap.hard_cap_idr)
        with self._meter_lock:
            key = (tenant_id, billing_month)
            if key not in self._usage_meters:
                self._usage_meters[key] = UsageMeter(
                    tenant_id=tenant_id, billing_month=billing_month, tier_plan=tier_plan
                )
            return self._usage_meters[key]

    def _charge_usage(self, tenant_id: str, period_ref: str) -> None:
        billing_month = period_ref[:7] if len(period_ref) >= 7 else date.today().strftime("%Y-%m")
        if self._metering_backend is not None:
            # Meter yang diinjeksi manual ke _usage_meters (test/operator
            # lama) tetap dihormati konfigurasinya untuk bulan itu.
            injected = self._usage_meters.get((tenant_id, billing_month))
            kwargs = {}
            if injected is not None:
                kwargs = {"free_quota": injected.free_quota_calls,
                          "price_per_call_idr": injected.price_per_call_idr,
                          "hard_cap_idr": injected.hard_cap_idr}
                if injected.calls_used:
                    self._metering_backend.register(
                        tenant_id, billing_month,
                        initial_calls=injected.calls_used, **kwargs)
            try:
                self._metering_backend.consume(tenant_id, billing_month, 1,
                                               **kwargs)
            except SharedHardCapExceededError as exc:
                raise HardCapExceededError(str(exc)) from exc
            return
        self.get_or_create_meter(tenant_id, billing_month).consume_call(1)

    # --- ingest -------------------------------------------------------------------
    def ingest_finance_statement(
        self,
        tenant_id: str,
        source_type: str,
        file_bytes: bytes,
        filename: str,
        period_start: str,
        period_end: str,
        bank_code: str = "BCA",
        account_last4: str = "0000",
    ) -> dict:
        require_tenant(tenant_id)
        if source_type not in SOURCE_TYPES:
            raise ValueError(
                f"ERR_VALIDATION_FAILED: source_type harus salah satu {list(SOURCE_TYPES)}, "
                f"bukan '{source_type}'."
            )
        safe_name = Path(str(filename or "")).name
        if not safe_name.lower().endswith((".csv", ".xlsx")):
            raise ValueError("ERR_VALIDATION_FAILED: filename harus berakhiran .csv atau .xlsx.")
        validate_period(period_start, period_end, "periode ingest")
        if source_type == "bank_mutation":
            if bank_code not in BANK_CODES:
                raise ValueError(f"ERR_VALIDATION_FAILED: bank_code harus salah satu {list(BANK_CODES)}.")
            if not _LAST4_RE.match(str(account_last4 or "")):
                raise ValueError(
                    "ERR_VALIDATION_FAILED: account_last4 harus tepat 4 digit "
                    "(nomor rekening penuh tidak diterima)."
                )
        self._charge_usage(tenant_id, period_end)
        with self._ingest_locks.lock(tenant_id, source_type):
            return self._ingest_locked(
                tenant_id, source_type, file_bytes, safe_name,
                period_start, period_end, bank_code, str(account_last4),
            )

    def _ingest_locked(self, tenant_id, source_type, file_bytes, safe_name,
                       period_start, period_end, bank_code, account_last4) -> dict:
        # Parser menghitung idempotency hash dari isi+tenant(+bank); seen set
        # kosong dipakai agar parser selalu parse — keputusan duplikat dibuat
        # terhadap store persisten di bawah ini.
        if source_type == "bank_mutation":
            if safe_name.lower().endswith(".xlsx") or file_bytes[:2] == b"PK":
                parsed = parse_bank_xlsx_in_memory(file_bytes, tenant_id, bank_code, account_last4, set())
            else:
                parsed = parse_bank_csv_in_memory(file_bytes, tenant_id, bank_code, account_last4, set())
            rows = [_mutation_to_row(BankMutation(
                tenant_id=r["tenant_id"], bank_code=r["bank_code"],
                account_last4=r["account_last4"], tx_date=r["tx_date"],
                direction=r["direction"], amount=r["amount"],
                description_masked=r["description_masked"],
                counterparty_norm=r.get("counterparty_norm", r["description_masked"][:40]),
                line_seq=r["line_seq"], invoice_ref=r.get("invoice_ref", ""),
                is_recurring_tag=bool(r.get("is_recurring_tag", False)),
            )) for r in parsed["rows"]]
        elif source_type == "qris_pos_settlement":
            if safe_name.lower().endswith(".xlsx"):
                raise ValueError("ERR_VALIDATION_FAILED: qris_pos_settlement hanya menerima .csv.")
            parsed = parse_settlement_csv_in_memory(file_bytes, tenant_id, set())
            rows = [_settlement_to_row(r) for r in parsed["rows"]]
        else:
            if safe_name.lower().endswith(".xlsx"):
                raise ValueError("ERR_VALIDATION_FAILED: ap_ar_ledger hanya menerima .csv.")
            parsed = parse_invoice_ledger_csv_in_memory(file_bytes, tenant_id, set())
            rows = [_invoice_to_row(r) for r in parsed["rows"]]

        idem_hash = parsed["idempotency_hash"]
        existing = self.store.get_upload(tenant_id, source_type)
        if existing is not None and existing.get("idempotency_hash") == idem_hash:
            return self._ingest_response(existing, status="DUPLICATE_SKIPPED", duplicate=True)

        record = {
            "upload_id": str(uuid.uuid5(
                uuid.NAMESPACE_URL, f"verity-finance:{tenant_id}:{source_type}:{idem_hash}")),
            "tenant_id": tenant_id,
            "source_type": source_type,
            "filename": safe_name,
            "period_start": str(period_start),
            "period_end": str(period_end),
            "bank_code": bank_code if source_type == "bank_mutation" else None,
            "account_last4": account_last4 if source_type == "bank_mutation" else None,
            "idempotency_hash": idem_hash,
            "rows_parsed": parsed["rows_parsed"],
            "detected_sheet": parsed.get("detected_sheet", "CSV"),
            "detected_header_row": parsed.get("detected_header_row", 1),
            "period_warnings": period_warnings(
                parsed["rows_parsed"], [],
                date.fromisoformat(str(period_start)),
                date.fromisoformat(str(period_end))),
            "rows": rows,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }
        self.store.save_upload(tenant_id, source_type, record)
        return self._ingest_response(record, status="INGESTED", duplicate=False)

    @staticmethod
    def _ingest_response(record: dict, status: str, duplicate: bool) -> dict:
        return {
            "upload_id": record["upload_id"],
            "tenant_id": record["tenant_id"],
            "source_type": record["source_type"],
            "filename": record["filename"],
            "period_start": record["period_start"],
            "period_end": record["period_end"],
            "status": status,
            "duplicate": duplicate,
            "rows_parsed": record["rows_parsed"],
            "detected_sheet": record["detected_sheet"],
            "detected_header_row": record["detected_header_row"],
            "rows_quarantined": None,
            "rows_quarantined_status": "unknown_parser_does_not_track",
            "schema_warnings": None,
            "schema_warnings_status": "unknown_parser_does_not_track",
            "period_warnings": record.get("period_warnings", []),
            "idempotency_hash": record["idempotency_hash"],
        }

    # --- reconcile ------------------------------------------------------------------
    def reconcile_cash_and_invoices(
        self,
        tenant_id: str,
        audit_period_start: str,
        audit_period_end: str,
        settlement_grace_days: int = 3,
        mdr_tolerance_idr: str | int | Decimal = Decimal("500.00"),
    ) -> dict:
        require_tenant(tenant_id)
        p_start, p_end = validate_period(audit_period_start, audit_period_end, "periode audit")
        if settlement_grace_days < 0:
            raise ValueError("ERR_VALIDATION_FAILED: settlement_grace_days tidak boleh negatif.")
        tol = (mdr_tolerance_idr if isinstance(mdr_tolerance_idr, Decimal)
               else parse_indonesian_number(str(mdr_tolerance_idr)))
        if tol < 0:
            raise ValueError("ERR_VALIDATION_FAILED: mdr_tolerance_idr tidak boleh negatif.")
        self._charge_usage(tenant_id, audit_period_end)

        uploads = self.store.get_uploads(tenant_id)
        if "bank_mutation" not in uploads:
            raise ValueError(
                "ERR_MISSING_REQUIRED_DATASET: completeness gate gagal, dataset wajib "
                "belum diunggah: bank_mutation. Unggah mutasi bank sebelum reconcile."
            )
        mutations = [_row_to_mutation(r) for r in uploads["bank_mutation"]["rows"]
                     if p_start <= date.fromisoformat(r["tx_date"]) <= p_end]
        settlements = [_row_to_settlement(r)
                       for r in uploads.get("qris_pos_settlement", {}).get("rows", [])
                       if p_start <= date.fromisoformat(r["settlement_date"]) <= p_end]
        invoices = [_row_to_invoice(r) for r in uploads.get("ap_ar_ledger", {}).get("rows", [])]

        raw = reconcile_finance_period(
            mutations=mutations, settlements=settlements, invoices=invoices,
            mdr_rules=self._mdr_rules(tenant_id), whitelist=self._whitelist(tenant_id),
            audit_period_end=p_end, settlement_grace_days=settlement_grace_days,
            mdr_tolerance_idr=tol,
        )
        total_outflow = round_2dp(sum((m.amount for m in mutations if m.direction == "DB"), ZERO))
        missing = [s for s in SOURCE_TYPES if s not in uploads]
        completeness = {
            "completeness_status": "COMPLETE" if not missing else "PARTIAL",
            "missing_datasets": missing,
            "scope": "kelengkapan dataset terunggah; dataset yang hilang tidak dianggap nol",
        }
        provenance = {
            "audit_period_start": str(audit_period_start),
            "audit_period_end": str(audit_period_end),
            "settlement_grace_days": settlement_grace_days,
            "mdr_tolerance_idr": _dec(tol),
            "datasets": {
                s: {
                    "upload_id": uploads[s]["upload_id"],
                    "filename": uploads[s]["filename"],
                    "idempotency_hash": uploads[s]["idempotency_hash"],
                    "rows_parsed": uploads[s]["rows_parsed"],
                    "period_start": uploads[s]["period_start"],
                    "period_end": uploads[s]["period_end"],
                } for s in uploads
            },
        }
        serialized_findings = [{
            "category": f.category.value, "severity": f.severity,
            "detected_amount_idr": _dec(f.detected_amount),
            "description": f.description, "reference_data": f.reference_data,
        } for f in raw["findings"]]
        run_payload = {
            "period_start": str(audit_period_start), "period_end": str(audit_period_end),
            "total_outflow": _dec(total_outflow),
            "matched_inflow_count": raw["matched_inflow_count"],
            "in_transit_count": raw["in_transit_count"],
            "leakage_count": raw["leakage_count"],
            "total_direct_leakage_idr": raw["total_direct_leakage_idr"],
            "total_cash_at_risk_idr": raw["total_cash_at_risk_idr"],
            "findings": serialized_findings,
            "executive_metrics_locked": raw["executive_metrics_locked"],
            "verified_narrative": raw["verified_narrative"],
            "findings_csv": raw["findings_csv"],
            "evidence_bundle_hash": raw["evidence_bundle_hash"],
            "completeness": completeness, "provenance": provenance,
        }
        audit_run_id = self.store.save_run(tenant_id, run_payload)
        return {
            "audit_run_id": audit_run_id,
            "matched_inflow_count": raw["matched_inflow_count"],
            "in_transit_count": raw["in_transit_count"],
            "leakage_count": raw["leakage_count"],
            "total_direct_leakage_idr": raw["total_direct_leakage_idr"],
            "total_cash_at_risk_idr": raw["total_cash_at_risk_idr"],
            "findings": serialized_findings,
            "completeness_status": completeness["completeness_status"],
            "completeness": completeness,
            "provenance": provenance,
        }

    def _get_run_for_tenant(self, tenant_id: str, audit_run_id: str) -> dict:
        require_tenant(tenant_id)
        rec = self.store.get_run(tenant_id, audit_run_id)
        if rec is None:
            raise UnauthorizedTenantError(
                "ERR_TENANT_UNAUTHORIZED: audit_run_id tidak ditemukan untuk tenant ini."
            )
        return rec

    def analyze_cashflow_and_anomalies(self, tenant_id: str, audit_run_id: str) -> dict:
        rec = self._get_run_for_tenant(tenant_id, audit_run_id)
        self._charge_usage(tenant_id, rec["period_end"])
        locked = rec["executive_metrics_locked"]
        actual_inflow = Decimal(locked["actual_bank_inflow_idr"])
        total_outflow = Decimal(rec["total_outflow"])
        net_cash_position = round_2dp(actual_inflow - total_outflow)

        vendor_totals: dict[str, Decimal] = defaultdict(lambda: ZERO)
        overdue_ar_list: list[dict] = []
        for f in rec["findings"]:
            if f["category"] == FinanceFindingCategory.OVERDUE_AR_TRAP.value:
                overdue_ar_list.append({
                    "invoice_no": f["reference_data"].get("invoice_no", ""),
                    "days_overdue": f["reference_data"].get("days_overdue", 0),
                    "amount_idr": f["detected_amount_idr"],
                    "description": f["description"],
                })
            else:
                vendor_key = str(
                    f["reference_data"].get("counterparty")
                    or f["reference_data"].get("batch_ref")
                    or f["reference_data"].get("invoice_no")
                    or "UNKNOWN"
                )
                vendor_totals[vendor_key] = round_2dp(
                    vendor_totals[vendor_key] + Decimal(f["detected_amount_idr"]))
        return {
            "cashflow_summary": {
                "expected_inflow": locked["expected_inflow_idr"],
                "actual_bank_inflow": locked["actual_bank_inflow_idr"],
                "unreconciled_gap": locked["unreconciled_gap_idr"],
                "total_outflow": _dec(total_outflow),
                "direct_leakage": locked["total_direct_leakage_idr"],
                "overdue_ar": locked["overdue_ar_idr"],
                "net_cash_position": _dec(net_cash_position),
            },
            "vendor_risk_breakdown": [
                {"vendor_or_ref": k, "total_risk_idr": _dec(v)}
                for k, v in sorted(vendor_totals.items(), key=lambda kv: kv[1], reverse=True)
            ],
            "overdue_ar_list": overdue_ar_list,
            "completeness": rec.get("completeness"),
            "provenance": rec.get("provenance"),
        }

    def generate_finance_audit_pack(
        self, tenant_id: str, audit_run_id: str, output_format: str = "json"
    ) -> dict:
        rec = self._get_run_for_tenant(tenant_id, audit_run_id)
        self._charge_usage(tenant_id, rec["period_end"])
        if output_format not in ("json", "csv_findings", "markdown_exec"):
            raise ValueError(f"ERR_VALIDATION_FAILED: output_format '{output_format}' tidak valid.")
        locked = rec["executive_metrics_locked"]
        narrative = rec["verified_narrative"]
        EvidenceGuardV2.verify_payload(narrative, locked)
        wl = self._whitelabel(tenant_id)
        brand_prefix = f"[{wl.brand_name}] " if wl is not None else ""
        return {
            "audit_run_id": audit_run_id,
            "evidence_bundle_hash": rec["evidence_bundle_hash"],
            "executive_metrics_locked": locked,
            "verified_narrative": partial_narrative_prefix(rec.get("completeness")) + f"{brand_prefix}{narrative}",
            "findings_csv": rec["findings_csv"],
            "output_format": output_format,
            "completeness": rec.get("completeness"),
            "provenance": rec.get("provenance"),
        }

    # --- wrapper async: kerja sinkron di threadpool -------------------------
    def list_audit_runs(self, tenant_id: str, limit: int = 20, offset: int = 0) -> dict:
        return self.store.list_runs(tenant_id, limit, offset)

    async def list_audit_runs_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.list_audit_runs, *args, **kwargs)

    async def ingest_finance_statement_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.ingest_finance_statement, *args, **kwargs)

    async def reconcile_cash_and_invoices_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.reconcile_cash_and_invoices, *args, **kwargs)

    async def analyze_cashflow_and_anomalies_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.analyze_cashflow_and_anomalies, *args, **kwargs)

    async def generate_finance_audit_pack_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.generate_finance_audit_pack, *args, **kwargs)


def build_default_service(environ=None) -> VerityFinanceMcpService:
    env = os.environ if environ is None else environ
    authenticator = ApiKeyAuthenticator.from_env(environ=env)
    data_dir = env.get("VERITY_FINANCE_DATA_DIR") or env.get("VERITY_DATA_DIR")
    store = FilePillarStore("finance", SOURCE_TYPES, data_dir=data_dir, environ=env)
    return VerityFinanceMcpService(authenticator=authenticator, store=store, environ=env)


def create_server(service: VerityFinanceMcpService, host: str = "127.0.0.1", port: int = 8010, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc

    guard = guard or ProductionGuard("finance", HardeningConfig.from_env())
    mcp = FastMCP("verity-finance-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def ingest_finance_statement(
        source_type: str,
        filename: str,
        file_content_base64: str,
        period_start: str,
        period_end: str,
        ctx: Context,
        bank_code: str = "BCA",
        account_last4: str = "0000",
    ) -> dict:
        """Ingest mutasi bank/settlement QRIS/ledger AP-AR sebagai base64 csv/xlsx maks 10 MiB."""
        tenant_id = await resolve_tenant(service.auth, ctx)

        def _decode_and_ingest() -> dict:
            file_bytes = decode_upload_base64(file_content_base64, filename)
            return service.ingest_finance_statement(
                tenant_id, source_type, file_bytes, filename, period_start, period_end,
                bank_code=bank_code, account_last4=account_last4,
            )

        return await guard.run_tool(
            tenant_id, "ingest_finance_statement", lambda: asyncio.to_thread(_decode_and_ingest))

    @mcp.tool()
    async def reconcile_cash_and_invoices(
        audit_period_start: str,
        audit_period_end: str,
        ctx: Context,
        settlement_grace_days: int = 3,
        mdr_tolerance_idr: str = "500.00",
    ) -> dict:
        """Rekonsiliasi kas bank vs settlement vs invoice AP/AR; gagal jelas bila mutasi bank belum diunggah."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "reconcile_cash_and_invoices", lambda: service.reconcile_cash_and_invoices_async(
            tenant_id, audit_period_start, audit_period_end,
            settlement_grace_days=settlement_grace_days, mdr_tolerance_idr=mdr_tolerance_idr,
        ))

    @mcp.tool()
    async def analyze_cashflow_and_anomalies(audit_run_id: str, ctx: Context) -> dict:
        """Analisis posisi kas, gap rekonsiliasi, risiko vendor, dan piutang overdue dari audit run."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "analyze_cashflow_and_anomalies", lambda: service.analyze_cashflow_and_anomalies_async(tenant_id, audit_run_id))

    @mcp.tool()
    async def generate_finance_audit_pack(
        audit_run_id: str, ctx: Context, output_format: str = "json"
    ) -> dict:
        """Paket audit Finance: evidence hash, metrik terkunci, narasi terverifikasi, findings CSV."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "generate_finance_audit_pack", lambda: service.generate_finance_audit_pack_async(
            tenant_id, audit_run_id, output_format=output_format))

    @mcp.tool()
    async def list_finance_audit_runs(ctx: Context, limit: int = 20,
                                      offset: int = 0) -> dict:
        """Daftar metadata audit run Finance tenant ini (ID/periode/hash, tanpa PII) untuk menemukan audit_run_id; pagination limit 1..100."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "list_finance_audit_runs",
            lambda: service.list_audit_runs_async(tenant_id, limit, offset))

    return mcp


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Finance MCP Server (P0)",
        env_prefix="VERITY_FINANCE_MCP",
        default_port=8010,
        build_service=build_default_service,
        create_server=create_server,
        argv=argv,
        pillar="finance",
    )


if __name__ == "__main__":
    main()
