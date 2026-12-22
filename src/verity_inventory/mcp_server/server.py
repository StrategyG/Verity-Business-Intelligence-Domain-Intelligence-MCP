"""Verity Inventory MCP Server (MCP #3) — kontrak P0 setara Marketplace.

Kontrak P0:
- Transport streamable-http resmi FastMCP + stdio (sse dipertahankan),
  default bind 127.0.0.1, host/port via argumen/env
  (``VERITY_INVENTORY_MCP_HOST``/``VERITY_INVENTORY_MCP_PORT``, fallback
  ``VERITY_MCP_HOST``/``VERITY_MCP_PORT``). Entrypoint ``python -m
  verity_inventory.mcp_server.server`` dan console script
  ``verity-inventory-mcp`` sama-sama menjalankan server.
- Tenant dari header ``Authorization: Bearer`` / ``X-API-Key`` (HTTP) atau
  env ``VERITY_STDIO_API_KEY`` (stdio), authenticator yang sama dengan
  Marketplace (``VERITY_API_KEYS_JSON``). Tidak ada ``api_key``/``file_uri``
  di schema tool; tidak ada fallback dev/demo; tanpa kredensial server
  menolak start.
- Ingest ``file_content_base64`` + ``filename`` csv/xlsx maks 10 MiB;
  path lokal tidak dibaca. report_type valid: stock_movements,
  return_logistics, stock_opname.
- Persistensi file lokal tenant-scoped (namespace ``inventory`` di bawah
  ``VERITY_DATA_DIR``) tahan restart; baris canonical hasil parse yang
  sudah melewati PII scrubber parser (nama ter-mask, telepon/alamat/email
  dibuang) yang disimpan, bukan file mentah. Nomor resi/order tetap
  disimpan karena dibutuhkan klaim logistik. Ingest ulang file sama
  idempotent (``DUPLICATE_SKIPPED``); file berbeda untuk report_type yang
  sama menggantikan dataset sebelumnya (semantik Marketplace).
- Data referensi hasil seed (alias/BOM/UoM/snapshot/velocity + gerakan
  seed) persisten di state store tenant yang sama.
- Kerja sinkron CPU/IO di threadpool (``asyncio.to_thread``); ingest
  diserialisasi per (tenant, report_type).
- Completeness/provenance jujur di hasil reconcile; reconcile tanpa
  dataset apa pun gagal jelas (completeness gate).
- Metering pay-per-call + hard cap tetap berlaku; default in-memory per
  proses, atau backend bersama opsional
  ``VERITY_METERING_STATE_BACKEND=file|postgres`` agar dibagi
  antar-instance dan tahan restart.
"""

import asyncio
import os
import threading
import uuid
from dataclasses import asdict, is_dataclass
from datetime import date, datetime, timezone
from decimal import Decimal
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from verity.ingest.pii_scrubber import StrictPiiError, strict_pii_enabled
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
from verity_inventory.core.decimal_math import pct_ratio, to_decimal
from verity_inventory.core.evidence_guard import InventoryEvidenceGuardV2
from verity.mcp_server.metering_state import metering_state_from_env
from verity_inventory.core.usage_metering import (
    InventoryUsageMeter, SharedInventoryUsageMeter,
)
from verity_inventory.domain.models import (
    BomComponent,
    ChannelStockSnapshot,
    InventoryAuditResult,
    InventoryFinding,
    InventoryFindingCategory,
    MovementType,
    ReturnLogisticsLog,
    SkuChannelAlias,
    SkuSalesVelocity,
    StockMovement,
    StockOpnameCount,
    UomConversion,
)
from verity_inventory.domain.reconciler import InventoryReconciler
from verity_inventory.ingest.inventory_parser import SmartInventoryParser

REPORT_TYPES = ("stock_movements", "return_logistics", "stock_opname")

# Kompatibilitas nama error lama untuk pemanggil internal/test.
AuthError = UnauthorizedTenantError


def _jsonable(value):
    if is_dataclass(value):
        return {k: _jsonable(v) for k, v in asdict(value).items()}
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    return value


def _movement_from_row(r: dict) -> StockMovement:
    return StockMovement(
        warehouse_code=r["warehouse_code"], sku_code=r["sku_code"],
        movement_type=MovementType(r["movement_type"]), qty_raw=int(r["qty_raw"]),
        unit_cost_idr=Decimal(r["unit_cost_idr"]), ref_doc_no=r["ref_doc_no"],
        movement_date=datetime.fromisoformat(r["movement_date"]),
        unit_name=r.get("unit_name", "PCS"), channel_code=r.get("channel_code", "INTERNAL"),
        line_seq=int(r.get("line_seq", 1)),
    )


def _return_from_row(r: dict) -> ReturnLogisticsLog:
    return ReturnLogisticsLog(
        marketplace=r["marketplace"], order_sn=r["order_sn"],
        tracking_number=r["tracking_number"], sku_code=r["sku_code"],
        qty_returned=int(r["qty_returned"]), courier_name=r["courier_name"],
        courier_status=r["courier_status"], unit_cost_idr=Decimal(r["unit_cost_idr"]),
        delivered_to_seller_date=(datetime.fromisoformat(r["delivered_to_seller_date"])
                                  if r.get("delivered_to_seller_date") else None),
        claim_status=r.get("claim_status", "UNCLAIMED"),
        compensation_received_idr=Decimal(r.get("compensation_received_idr", "0.00")),
        claim_deadline_date=(date.fromisoformat(r["claim_deadline_date"])
                             if r.get("claim_deadline_date") else None),
    )


def _opname_from_row(r: dict) -> StockOpnameCount:
    return StockOpnameCount(
        warehouse_code=r["warehouse_code"], opname_batch_id=r["opname_batch_id"],
        opname_date=date.fromisoformat(r["opname_date"]), sku_code=r["sku_code"],
        physical_qty=int(r["physical_qty"]), unit_cost_idr=Decimal(r["unit_cost_idr"]),
        committed_unshipped_qty=int(r.get("committed_unshipped_qty", 0)),
    )


def _result_to_payload(result: InventoryAuditResult) -> dict:
    return _jsonable(result)


def _result_from_payload(p: dict) -> InventoryAuditResult:
    findings = [InventoryFinding(
        sku_code=f["sku_code"], category=InventoryFindingCategory(f["category"]),
        discrepancy_qty=int(f["discrepancy_qty"]),
        unit_cost_idr=Decimal(f["unit_cost_idr"]),
        leakage_amount_idr=Decimal(f["leakage_amount_idr"]),
        warehouse_code=f.get("warehouse_code"), ref_order_sn=f.get("ref_order_sn"),
        ref_tracking_number=f.get("ref_tracking_number"),
        sla_deadline_date=(date.fromisoformat(f["sla_deadline_date"])
                           if f.get("sla_deadline_date") else None),
        resolution_status=f.get("resolution_status", "OPEN"), notes=f.get("notes", ""),
    ) for f in p.get("findings", [])]
    return InventoryAuditResult(
        audit_run_id=p["audit_run_id"], tenant_id=p["tenant_id"],
        audit_period_start=date.fromisoformat(p["audit_period_start"]),
        audit_period_end=date.fromisoformat(p["audit_period_end"]),
        fencing_token=int(p["fencing_token"]),
        skus_audited_count=int(p["skus_audited_count"]),
        total_inventory_value_idr=Decimal(p["total_inventory_value_idr"]),
        total_direct_leakage_idr=Decimal(p["total_direct_leakage_idr"]),
        dead_stock_capital_idr=Decimal(p["dead_stock_capital_idr"]),
        stockout_revenue_risk_idr=Decimal(p["stockout_revenue_risk_idr"]),
        in_transit_transfer_count=int(p["in_transit_transfer_count"]),
        quarantine_damaged_qty=int(p["quarantine_damaged_qty"]),
        minor_variance_resolved_count=int(p["minor_variance_resolved_count"]),
        findings=findings,
        theoretical_stock_by_key=dict(p.get("theoretical_stock_by_key", {})),
        claims_and_variance_csv=p.get("claims_and_variance_csv", ""),
        evidence_bundle_hash=p.get("evidence_bundle_hash", ""),
        executive_metrics_locked=dict(p.get("executive_metrics_locked", {})),
        verified_narrative=p.get("verified_narrative", ""),
    )


class InventoryMcpService:
    """Handler tool Inventory; tenant sudah terautentikasi di layer transport."""

    def __init__(
        self,
        authenticator: ApiKeyAuthenticator | None = None,
        meter: InventoryUsageMeter | None = None,
        store: FilePillarStore | None = None,
        data_dir: str | Path | None = None,
        environ=None,
    ) -> None:
        self.auth = authenticator if authenticator is not None else ApiKeyAuthenticator()
        if meter is not None:
            self.meter = meter
        else:
            backend = metering_state_from_env("inventory", environ=environ)
            self.meter = (SharedInventoryUsageMeter(backend)
                          if backend is not None else InventoryUsageMeter())
        self.store = store if store is not None else FilePillarStore(
            "inventory", REPORT_TYPES, data_dir=data_dir
        )
        self.environ = environ
        self._ingest_locks = IngestLocks()
        self._fencing_lock = threading.Lock()

    # --- seed data referensi (persisten) --------------------------------------
    def seed_tenant_data(
        self,
        tenant_id: str,
        movements: Sequence[StockMovement] = (),
        returns: Sequence[ReturnLogisticsLog] = (),
        opnames: Sequence[StockOpnameCount] = (),
        channel_snapshots: Sequence[ChannelStockSnapshot] = (),
        velocities: Sequence[SkuSalesVelocity] = (),
        aliases: Sequence[SkuChannelAlias] = (),
        boms: Sequence[BomComponent] = (),
        uoms: Sequence[UomConversion] = (),
    ) -> None:
        additions = {
            "seed_movements": [_jsonable(m) for m in movements],
            "seed_returns": [_jsonable(r) for r in returns],
            "seed_opnames": [_jsonable(o) for o in opnames],
            "channel_snapshots": [_jsonable(c) for c in channel_snapshots],
            "velocities": [_jsonable(v) for v in velocities],
            "aliases": [_jsonable(a) for a in aliases],
            "boms": [_jsonable(b) for b in boms],
            "uoms": [_jsonable(u) for u in uoms],
        }

        def _mutate(state: dict) -> None:
            for key, rows in additions.items():
                if rows:
                    state.setdefault(key, []).extend(rows)

        self.store.update_state(tenant_id, _mutate)

    def _seeded(self, tenant_id: str) -> dict:
        state = self.store.get_state(tenant_id)
        return {
            "movements": [_movement_from_row(r) for r in state.get("seed_movements", [])],
            "returns": [_return_from_row(r) for r in state.get("seed_returns", [])],
            "opnames": [_opname_from_row(r) for r in state.get("seed_opnames", [])],
            "channel_snapshots": [ChannelStockSnapshot(
                channel_code=r["channel_code"], channel_sku_raw=r["channel_sku_raw"],
                warehouse_code=r["warehouse_code"], listed_qty=int(r["listed_qty"]),
                unit_cost_idr=Decimal(r.get("unit_cost_idr", "0.00")),
            ) for r in state.get("channel_snapshots", [])],
            "velocities": [SkuSalesVelocity(
                sku_code=r["sku_code"], current_stock_qty=int(r["current_stock_qty"]),
                unit_cost_idr=Decimal(r["unit_cost_idr"]),
                selling_price_idr=Decimal(r["selling_price_idr"]),
                days_since_last_sale=int(r["days_since_last_sale"]),
                daily_run_rate=Decimal(r["daily_run_rate"]),
                is_hero_sku=bool(r.get("is_hero_sku", False)),
            ) for r in state.get("velocities", [])],
            "aliases": [SkuChannelAlias(**r) for r in state.get("aliases", [])],
            "boms": [BomComponent(parent_bundle_sku=r["parent_bundle_sku"],
                                  component_sku=r["component_sku"],
                                  component_qty=int(r["component_qty"]))
                     for r in state.get("boms", [])],
            "uoms": [UomConversion(sku_code=r["sku_code"], unit_name=r["unit_name"],
                                   multiplier_to_base=int(r["multiplier_to_base"]))
                     for r in state.get("uoms", [])],
        }

    # --- ingest -------------------------------------------------------------------
    def ingest_inventory_report(
        self,
        tenant_id: str,
        report_type: str,
        warehouse_code: str,
        file_bytes: bytes,
        filename: str,
        period_start: str,
        period_end: str,
    ) -> Dict[str, Any]:
        require_tenant(tenant_id)
        if report_type not in REPORT_TYPES:
            raise ValueError(
                f"ERR_VALIDATION_FAILED: report_type harus salah satu {list(REPORT_TYPES)}, "
                f"bukan '{report_type}'."
            )
        safe_name = Path(str(filename or "")).name
        if not safe_name.lower().endswith((".csv", ".xlsx")):
            raise ValueError("ERR_VALIDATION_FAILED: filename harus berakhiran .csv atau .xlsx.")
        if not str(warehouse_code or "").strip():
            raise ValueError("ERR_VALIDATION_FAILED: warehouse_code wajib diisi.")
        validate_period(period_start, period_end, "periode ingest")
        self.meter.record_call(tenant_id)
        with self._ingest_locks.lock(tenant_id, report_type):
            return self._ingest_locked(
                tenant_id, report_type, str(warehouse_code), file_bytes, safe_name,
                period_start, period_end,
            )

    def _ingest_locked(self, tenant_id, report_type, warehouse_code, file_bytes,
                       safe_name, period_start, period_end) -> Dict[str, Any]:
        parsed = SmartInventoryParser.parse_bytes(
            file_bytes=file_bytes, filename=safe_name, tenant_id=tenant_id,
            report_type=report_type, seen_hashes=None,
        )
        if strict_pii_enabled(self.environ) and parsed.pii_columns_dropped:
            raise StrictPiiError(list(parsed.pii_columns_dropped))
        existing = self.store.get_upload(tenant_id, report_type)
        if existing is not None and existing.get("idempotency_hash") == parsed.idempotency_hash:
            return self._ingest_response(existing, status="DUPLICATE_SKIPPED", duplicate=True)
        record = {
            "upload_id": str(uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"verity-inventory:{tenant_id}:{report_type}:{parsed.idempotency_hash}")),
            "tenant_id": tenant_id,
            "report_type": report_type,
            "warehouse_code": warehouse_code,
            "filename": safe_name,
            "period_start": str(period_start),
            "period_end": str(period_end),
            "idempotency_hash": parsed.idempotency_hash,
            "rows_parsed": len(parsed.rows),
            "detected_sheet": parsed.detected_sheet,
            "detected_header_row": parsed.detected_header_row,
            "pii_columns_dropped": parsed.pii_columns_dropped,
            "pii_warning": ("Kolom PII dibuang saat parsing: "
                            + ", ".join(parsed.pii_columns_dropped)
                            if parsed.pii_columns_dropped else None),
            "strict_pii_mode": strict_pii_enabled(self.environ),
            "period_warnings": period_warnings(
                len(parsed.rows), [],
                date.fromisoformat(str(period_start)),
                date.fromisoformat(str(period_end))),
            "rows": parsed.rows,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
        }
        self.store.save_upload(tenant_id, report_type, record)
        return self._ingest_response(record, status="INGESTED", duplicate=False)

    @staticmethod
    def _ingest_response(record: dict, status: str, duplicate: bool) -> Dict[str, Any]:
        return {
            "upload_id": record["upload_id"],
            "tenant_id": record["tenant_id"],
            "report_type": record["report_type"],
            "warehouse_code": record["warehouse_code"],
            "filename": record["filename"],
            "period_start": record["period_start"],
            "period_end": record["period_end"],
            "status": status,
            "duplicate": duplicate,
            "rows_parsed": record["rows_parsed"],
            "detected_sheet": record["detected_sheet"],
            "detected_header_row": record["detected_header_row"],
            "pii_columns_dropped": record.get("pii_columns_dropped", []),
            "pii_warning": record.get("pii_warning"),
            "strict_pii_mode": record.get("strict_pii_mode", False),
            "rows_quarantined": None,
            "rows_quarantined_status": "unknown_parser_does_not_track",
            "schema_warnings": None,
            "schema_warnings_status": "unknown_parser_does_not_track",
            "period_warnings": record.get("period_warnings", []),
            "idempotency_hash": record["idempotency_hash"],
        }

    def _domain_from_uploads(self, uploads: dict) -> dict:
        movements: List[StockMovement] = []
        returns: List[ReturnLogisticsLog] = []
        opnames: List[StockOpnameCount] = []
        for report_type, record in uploads.items():
            period_start, period_end = record["period_start"], record["period_end"]
            for idx, row in enumerate(record["rows"], start=1):
                wh = row.get("warehouse_code") or record["warehouse_code"]
                sku = row["sku_code"]
                cost = to_decimal(row.get("unit_cost_idr") or "0")
                if report_type == "stock_movements":
                    mtype_raw = (row.get("movement_type") or "INBOUND_PO").upper()
                    mtype = (MovementType(mtype_raw)
                             if mtype_raw in MovementType._value2member_map_
                             else MovementType.INBOUND_PO)
                    movements.append(StockMovement(
                        warehouse_code=wh, sku_code=sku, movement_type=mtype,
                        qty_raw=int(Decimal(row.get("qty") or "0")), unit_cost_idr=cost,
                        ref_doc_no=row.get("order_sn") or row.get("tracking_number") or f"DOC-{idx}",
                        movement_date=datetime.fromisoformat(f"{period_end}T00:00:00+00:00"),
                        line_seq=idx,
                    ))
                elif report_type == "return_logistics":
                    returns.append(ReturnLogisticsLog(
                        marketplace=row.get("marketplace") or "SHOPEE",
                        order_sn=row.get("order_sn") or f"ORD-{idx}",
                        tracking_number=row["tracking_number"], sku_code=sku,
                        qty_returned=max(1, int(Decimal(row.get("qty") or "1"))),
                        courier_name=row.get("courier_name") or "EXPEDISI",
                        courier_status=row.get("courier_status") or "DELIVERED_TO_SELLER",
                        unit_cost_idr=cost,
                        delivered_to_seller_date=datetime.fromisoformat(
                            f"{period_start}T00:00:00+00:00"),
                    ))
                elif report_type == "stock_opname":
                    opnames.append(StockOpnameCount(
                        warehouse_code=wh, opname_batch_id=f"OPN-{period_end}",
                        opname_date=date.fromisoformat(period_end), sku_code=sku,
                        physical_qty=max(0, int(Decimal(row.get("qty") or "0"))),
                        unit_cost_idr=cost,
                    ))
        return {"movements": movements, "returns": returns, "opnames": opnames}

    def _next_fencing_token(self, tenant_id: str) -> int:
        with self._fencing_lock:
            holder: dict = {}

            def _mutate(state: dict) -> None:
                state["fencing_seq"] = int(state.get("fencing_seq", 0)) + 1
                holder["seq"] = state["fencing_seq"]

            self.store.update_state(tenant_id, _mutate)
            return holder["seq"]

    # --- reconcile ------------------------------------------------------------------
    def reconcile_inventory_and_returns(
        self,
        tenant_id: str,
        audit_period_start: str,
        audit_period_end: str,
        rto_sla_days: int = 3,
        dead_stock_days: int = 90,
        stockout_cover_days: int = 7,
        total_inventory_value_override_idr: Optional[str] = None,
    ) -> Dict[str, Any]:
        require_tenant(tenant_id)
        p_start, p_end = validate_period(audit_period_start, audit_period_end, "periode audit")
        for label, value in (("rto_sla_days", rto_sla_days),
                             ("dead_stock_days", dead_stock_days),
                             ("stockout_cover_days", stockout_cover_days)):
            if value < 0:
                raise ValueError(f"ERR_VALIDATION_FAILED: {label} tidak boleh negatif.")
        self.meter.record_call(tenant_id)

        uploads = self.store.get_uploads(tenant_id)
        seeded = self._seeded(tenant_id)
        from_uploads = self._domain_from_uploads(uploads)
        movements = seeded["movements"] + from_uploads["movements"]
        returns = seeded["returns"] + from_uploads["returns"]
        opnames = seeded["opnames"] + from_uploads["opnames"]
        if not movements and not returns and not opnames:
            raise ValueError(
                "ERR_MISSING_REQUIRED_DATASET: completeness gate gagal, belum ada dataset "
                "stock_movements/return_logistics/stock_opname terunggah untuk tenant ini."
            )
        missing = [r for r in REPORT_TYPES if r not in uploads]
        completeness = {
            "completeness_status": "COMPLETE" if not missing else "PARTIAL",
            "missing_datasets": missing,
            "seeded_reference_counts": {
                k: len(seeded[k]) for k in
                ("movements", "returns", "opnames", "channel_snapshots",
                 "velocities", "aliases", "boms", "uoms")
            },
            "scope": "kelengkapan dataset terunggah; dataset hilang tidak dianggap nol",
        }
        provenance = {
            "audit_period_start": str(audit_period_start),
            "audit_period_end": str(audit_period_end),
            "rto_sla_days": rto_sla_days, "dead_stock_days": dead_stock_days,
            "stockout_cover_days": stockout_cover_days,
            "datasets": {
                r: {
                    "upload_id": uploads[r]["upload_id"],
                    "filename": uploads[r]["filename"],
                    "idempotency_hash": uploads[r]["idempotency_hash"],
                    "rows_parsed": uploads[r]["rows_parsed"],
                    "period_start": uploads[r]["period_start"],
                    "period_end": uploads[r]["period_end"],
                } for r in uploads
            },
        }
        reconciler = InventoryReconciler(
            aliases=seeded["aliases"], bom_components=seeded["boms"],
            uom_conversions=seeded["uoms"],
        )
        override_dec = (to_decimal(total_inventory_value_override_idr)
                        if total_inventory_value_override_idr is not None else None)
        result = reconciler.run_audit(
            tenant_id=tenant_id, audit_period_start=p_start, audit_period_end=p_end,
            movements=movements, returns=returns, opnames=opnames,
            channel_snapshots=seeded["channel_snapshots"],
            velocities=seeded["velocities"],
            rto_sla_days=rto_sla_days, dead_stock_days=dead_stock_days,
            stockout_cover_days=stockout_cover_days,
            fencing_token=self._next_fencing_token(tenant_id),
            total_inventory_value_override_idr=override_dec,
        )
        payload = _result_to_payload(result)
        payload["completeness"] = completeness
        payload["provenance"] = provenance
        self.store.save_run(tenant_id, payload, run_id=result.audit_run_id)
        return {
            "audit_run_id": result.audit_run_id,
            "skus_audited_count": result.skus_audited_count,
            "in_transit_transfer_count": result.in_transit_transfer_count,
            "leakage_count": len(result.findings),
            "total_direct_leakage_idr": f"{result.total_direct_leakage_idr:.2f}",
            "dead_stock_capital_idr": f"{result.dead_stock_capital_idr:.2f}",
            "stockout_revenue_risk_idr": f"{result.stockout_revenue_risk_idr:.2f}",
            "findings_sample": [{
                "sku_code": f.sku_code, "category": f.category.value,
                "discrepancy_qty": f.discrepancy_qty,
                "leakage_idr": f"{f.leakage_amount_idr:.2f}",
                "tracking_number": f.ref_tracking_number,
            } for f in result.findings[:5]],
            "completeness_status": completeness["completeness_status"],
            "completeness": completeness,
            "provenance": provenance,
        }

    def _get_result(self, tenant_id: str, audit_run_id: str) -> tuple[InventoryAuditResult, dict]:
        require_tenant(tenant_id)
        payload = self.store.get_run(tenant_id, audit_run_id)
        if payload is None:
            raise UnauthorizedTenantError(
                "ERR_TENANT_UNAUTHORIZED: audit_run_id tidak ditemukan untuk tenant ini."
            )
        return _result_from_payload(payload), payload

    def analyze_stock_health_and_claims(self, tenant_id: str, audit_run_id: str) -> Dict[str, Any]:
        result, payload = self._get_result(tenant_id, audit_run_id)
        self.meter.record_call(tenant_id)
        shrinkage_rate = pct_ratio(result.total_direct_leakage_idr, result.total_inventory_value_idr)
        urgent_claims, dead_list, reorder_list = [], [], []
        for f in result.findings:
            if f.category in (InventoryFindingCategory.LOGISTICS_CLAIM_UNPAID,
                              InventoryFindingCategory.RETURN_GOODS_UNRECEIVED):
                days_left = ((f.sla_deadline_date - result.audit_period_end).days
                             if f.sla_deadline_date else 0)
                urgent_claims.append({
                    "tracking_number": f.ref_tracking_number,
                    "order_sn": f.ref_order_sn, "sku_code": f.sku_code,
                    "category": f.category.value,
                    "claimable_amount_idr": f"{f.leakage_amount_idr:.2f}",
                    "days_left": days_left,
                    "claim_deadline": f.sla_deadline_date.isoformat() if f.sla_deadline_date else None,
                })
            elif f.category == InventoryFindingCategory.DEAD_STOCK_CAPITAL_TRAP:
                dead_list.append({"sku_code": f.sku_code, "units_idle": f.discrepancy_qty,
                                  "cogs_tied_idr": f"{f.leakage_amount_idr:.2f}", "notes": f.notes})
            elif f.category == InventoryFindingCategory.STOCKOUT_REVENUE_RISK:
                reorder_list.append({"sku_code": f.sku_code, "shortfall_units": abs(f.discrepancy_qty),
                                     "revenue_risk_idr": f"{f.leakage_amount_idr:.2f}", "notes": f.notes})
        urgent_claims.sort(key=lambda x: (x["days_left"], -to_decimal(x["claimable_amount_idr"])))
        return {
            "inventory_summary": {
                "total_inventory_value_idr": f"{result.total_inventory_value_idr:.2f}",
                "direct_leakage_idr": f"{result.total_direct_leakage_idr:.2f}",
                "shrinkage_rate_pct": f"{shrinkage_rate:.2f}",
                "dead_stock_idr": f"{result.dead_stock_capital_idr:.2f}",
                "stockout_risk_idr": f"{result.stockout_revenue_risk_idr:.2f}",
            },
            "urgent_claims_expiring": urgent_claims,
            "dead_stock_liquidation_list": dead_list,
            "reorder_alert_list": reorder_list,
            "completeness": payload.get("completeness"),
            "provenance": payload.get("provenance"),
        }

    def generate_inventory_audit_pack(
        self,
        tenant_id: str,
        audit_run_id: str,
        output_format: str = "markdown_exec",
        candidate_narrative: Optional[str] = None,
    ) -> Dict[str, Any]:
        result, payload = self._get_result(tenant_id, audit_run_id)
        self.meter.record_call(tenant_id)
        if output_format not in ("markdown_exec", "json", "csv_claims"):
            raise ValueError(f"ERR_VALIDATION_FAILED: output_format '{output_format}' tidak valid.")
        if candidate_narrative is not None:
            verified_narrative = InventoryEvidenceGuardV2.verify_narrative(
                candidate_narrative, result.executive_metrics_locked)
        else:
            verified_narrative = result.verified_narrative
        return {
            "audit_run_id": audit_run_id,
            "output_format": output_format,
            "evidence_bundle_hash": result.evidence_bundle_hash,
            "executive_metrics_locked": result.executive_metrics_locked,
            "claims_and_variance_csv": result.claims_and_variance_csv,
            "verified_narrative": partial_narrative_prefix(payload.get("completeness")) + verified_narrative,
            "completeness": payload.get("completeness"),
            "provenance": payload.get("provenance"),
        }

    # --- wrapper async: kerja sinkron di threadpool -------------------------
    def list_audit_runs(self, tenant_id: str, limit: int = 20, offset: int = 0) -> dict:
        return self.store.list_runs(tenant_id, limit, offset)

    async def list_audit_runs_async(self, *args, **kwargs) -> dict:
        return await asyncio.to_thread(self.list_audit_runs, *args, **kwargs)

    async def ingest_inventory_report_async(self, *args, **kwargs) -> Dict[str, Any]:
        return await asyncio.to_thread(self.ingest_inventory_report, *args, **kwargs)

    async def reconcile_inventory_and_returns_async(self, *args, **kwargs) -> Dict[str, Any]:
        return await asyncio.to_thread(self.reconcile_inventory_and_returns, *args, **kwargs)

    async def analyze_stock_health_and_claims_async(self, *args, **kwargs) -> Dict[str, Any]:
        return await asyncio.to_thread(self.analyze_stock_health_and_claims, *args, **kwargs)

    async def generate_inventory_audit_pack_async(self, *args, **kwargs) -> Dict[str, Any]:
        return await asyncio.to_thread(self.generate_inventory_audit_pack, *args, **kwargs)


def build_default_service(environ=None) -> InventoryMcpService:
    env = os.environ if environ is None else environ
    authenticator = ApiKeyAuthenticator.from_env(environ=env)
    data_dir = env.get("VERITY_INVENTORY_DATA_DIR") or env.get("VERITY_DATA_DIR")
    store = FilePillarStore("inventory", REPORT_TYPES, data_dir=data_dir, environ=env)
    return InventoryMcpService(authenticator=authenticator, store=store, environ=env)


def create_server(service: InventoryMcpService, host: str = "127.0.0.1", port: int = 8020, guard=None):
    try:
        from mcp.server.fastmcp import Context, FastMCP
    except ImportError as exc:
        raise RuntimeError("Package 'mcp' belum terpasang. Jalankan `pip install -e .` terlebih dahulu.") from exc

    guard = guard or ProductionGuard("inventory", HardeningConfig.from_env())
    mcp = FastMCP("verity-inventory-mcp", host=host, port=port,
                  max_request_body_size=16 * 1024 * 1024)
    mcp._mcp_server.version = VERITY_VERSION

    @mcp.tool()
    async def ingest_inventory_report(
        report_type: str,
        warehouse_code: str,
        filename: str,
        file_content_base64: str,
        period_start: str,
        period_end: str,
        ctx: Context,
    ) -> Dict[str, Any]:
        """Ingest laporan stok/retur/opname sebagai base64 csv/xlsx maks 10 MiB."""
        tenant_id = await resolve_tenant(service.auth, ctx)

        def _decode_and_ingest() -> Dict[str, Any]:
            file_bytes = decode_upload_base64(file_content_base64, filename)
            return service.ingest_inventory_report(
                tenant_id, report_type, warehouse_code, file_bytes, filename,
                period_start, period_end,
            )

        return await guard.run_tool(
            tenant_id, "ingest_inventory_report", lambda: asyncio.to_thread(_decode_and_ingest))

    @mcp.tool()
    async def reconcile_inventory_and_returns(
        audit_period_start: str,
        audit_period_end: str,
        ctx: Context,
        rto_sla_days: int = 3,
        dead_stock_days: int = 90,
        stockout_cover_days: int = 7,
    ) -> Dict[str, Any]:
        """Rekonsiliasi kartu stok, retur/RTO, dan opname; gagal jelas bila belum ada dataset."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "reconcile_inventory_and_returns", lambda: service.reconcile_inventory_and_returns_async(
            tenant_id, audit_period_start, audit_period_end,
            rto_sla_days=rto_sla_days, dead_stock_days=dead_stock_days,
            stockout_cover_days=stockout_cover_days,
        ))

    @mcp.tool()
    async def analyze_stock_health_and_claims(audit_run_id: str, ctx: Context) -> Dict[str, Any]:
        """Kesehatan stok, klaim logistik mendesak, dead stock, dan risiko stockout dari audit run."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "analyze_stock_health_and_claims", lambda: service.analyze_stock_health_and_claims_async(tenant_id, audit_run_id))

    @mcp.tool()
    async def generate_inventory_audit_pack(
        audit_run_id: str, ctx: Context, output_format: str = "markdown_exec"
    ) -> Dict[str, Any]:
        """Paket audit Inventory: evidence hash, metrik terkunci, klaim/variance CSV, narasi terverifikasi."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "generate_inventory_audit_pack", lambda: service.generate_inventory_audit_pack_async(
            tenant_id, audit_run_id, output_format=output_format))

    @mcp.tool()
    async def list_inventory_audit_runs(ctx: Context, limit: int = 20,
                                        offset: int = 0) -> Dict[str, Any]:
        """Daftar metadata audit run Inventory tenant ini (ID/periode/hash, tanpa PII) untuk menemukan audit_run_id; pagination limit 1..100."""
        tenant_id = await resolve_tenant(service.auth, ctx)
        return await guard.run_tool(
            tenant_id, "list_inventory_audit_runs",
            lambda: service.list_audit_runs_async(tenant_id, limit, offset))

    return mcp


# Kompatibilitas nama lama.
create_fastmcp_server = create_server


def main(argv=None) -> None:
    run_pillar_server(
        description="Verity Inventory MCP Server (P0)",
        env_prefix="VERITY_INVENTORY_MCP",
        default_port=8020,
        build_service=build_default_service,
        create_server=create_server,
        argv=argv,
        pillar="inventory",
    )


if __name__ == "__main__":
    main()
