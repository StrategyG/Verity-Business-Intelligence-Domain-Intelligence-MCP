"""Full PostgreSQL 16 repository persisting uploads, raw_orders, raw_settlements, sku_cogs,
audit_runs, leakage_findings, job_leases (fencing_token), audit_logs (append-only),
and loading fee_rules dynamically from PostgreSQL.
"""
import hashlib
import json
import uuid
from datetime import date
from decimal import Decimal
from typing import Any

from verity.db.lease_lock import (
    ACQUIRE_LEASE_SQL,
    FencingTokenMismatchError,
    LockConflictError,
    RELEASE_LEASE_SQL,
    VERIFY_FENCING_SQL,
)
from verity.domain.models import FeeRule, OrderLine, SettlementRecord, SkuCogs


UPSERT_UPLOAD_SQL = """
INSERT INTO uploads (id, tenant_id, marketplace, report_type, idempotency_hash, file_name, rows_parsed)
VALUES (:id, :tenant_id, :marketplace, :report_type, :idempotency_hash, :file_name, :rows_parsed)
ON CONFLICT (tenant_id, idempotency_hash) DO UPDATE
SET rows_parsed = EXCLUDED.rows_parsed
RETURNING id;
"""

UPSERT_RAW_ORDER_SQL = """
INSERT INTO raw_orders (
    tenant_id, upload_id, order_sn, line_index, seller_tier, order_status, created_at,
    sku_code, variation_name, quantity, returned_qty, return_restockable,
    product_price_gross, deal_price, seller_voucher, buyer_paid_shipping,
    estimated_shipping_by_sku_weight, tracking_number
) VALUES (
    :tenant_id, :upload_id, :order_sn, :line_index, :seller_tier, :order_status, :created_at,
    :sku_code, :variation_name, :quantity, :returned_qty, :return_restockable,
    :product_price_gross, :deal_price, :seller_voucher, :buyer_paid_shipping,
    :estimated_shipping_by_sku_weight, :tracking_number
)
ON CONFLICT (tenant_id, order_sn, sku_code, line_index) DO UPDATE
SET order_status = EXCLUDED.order_status,
    returned_qty = EXCLUDED.returned_qty,
    return_restockable = EXCLUDED.return_restockable,
    product_price_gross = EXCLUDED.product_price_gross,
    seller_voucher = EXCLUDED.seller_voucher;
"""

UPSERT_RAW_SETTLEMENT_SQL = """
INSERT INTO raw_settlements (
    tenant_id, upload_id, order_sn, adjustment_seq, payout_date, settlement_batch_id,
    escrow_amount, admin_fee_actual, service_fee_actual, order_processing_fee_actual,
    shipping_fee_charged_to_seller, shopee_shipping_rebate, seller_shipping_adjustment,
    return_shipping_fee_charged, refund_adjustment_amount, vat_on_fees_actual
) VALUES (
    :tenant_id, :upload_id, :order_sn, :adjustment_seq, :payout_date, :settlement_batch_id,
    :escrow_amount, :admin_fee_actual, :service_fee_actual, :order_processing_fee_actual,
    :shipping_fee_charged_to_seller, :shopee_shipping_rebate, :seller_shipping_adjustment,
    :return_shipping_fee_charged, :refund_adjustment_amount, :vat_on_fees_actual
)
ON CONFLICT (tenant_id, order_sn, settlement_batch_id, adjustment_seq) DO UPDATE
SET escrow_amount = EXCLUDED.escrow_amount,
    admin_fee_actual = EXCLUDED.admin_fee_actual,
    service_fee_actual = EXCLUDED.service_fee_actual,
    order_processing_fee_actual = EXCLUDED.order_processing_fee_actual,
    seller_shipping_adjustment = EXCLUDED.seller_shipping_adjustment,
    return_shipping_fee_charged = EXCLUDED.return_shipping_fee_charged;
"""

UPSERT_SKU_COGS_SQL = """
INSERT INTO sku_cogs (
    tenant_id, sku_code, hpp_unit, packaging_cost_unit, effective_from, effective_to, category_code
) VALUES (
    :tenant_id, :sku_code, :hpp_unit, :packaging_cost_unit, :effective_from, :effective_to, :category_code
)
ON CONFLICT (tenant_id, sku_code, effective_from) DO UPDATE
SET hpp_unit = EXCLUDED.hpp_unit,
    packaging_cost_unit = EXCLUDED.packaging_cost_unit,
    effective_to = EXCLUDED.effective_to,
    category_code = EXCLUDED.category_code;
"""

SELECT_FEE_RULES_SQL = """
SELECT marketplace, seller_tier, category_code, admin_rate_pct, admin_fee_cap_idr,
       service_rate_pct, service_fee_cap_idr, processing_fee_idr, vat_rate_pct,
       is_vat_inclusive, version, source_url, effective_from, effective_to, verified_by
FROM fee_rules
WHERE marketplace = :marketplace;
"""

INSERT_AUDIT_RUN_SQL = """
INSERT INTO audit_runs (
    id, tenant_id, period_start, period_end, total_orders_audited,
    total_leakage_idr, status, fencing_token, evidence_bundle_hash, dispute_claim_csv
) VALUES (
    :id, :tenant_id, :period_start, :period_end, :total_orders_audited,
    :total_leakage_idr, :status, :fencing_token, :evidence_bundle_hash, :dispute_claim_csv
);
"""

INSERT_FINDING_SQL = """
INSERT INTO leakage_findings (
    tenant_id, audit_run_id, order_sn, finding_category, expected_amount,
    actual_amount, variance_amount, rule_version_ref, calculation_trace, is_claimable, fencing_token
) VALUES (
    :tenant_id, :audit_run_id, :order_sn, :finding_category, :expected_amount,
    :actual_amount, :variance_amount, :rule_version_ref, :calculation_trace, :is_claimable, :fencing_token
);
"""

APPEND_AUDIT_LOG_SQL = """
INSERT INTO audit_logs (tenant_id, actor_id, action, payload_digest)
VALUES (:tenant_id, :actor_id, :action, :payload_digest);
"""

SELECT_DISPUTE_CSV_SQL = "SELECT dispute_claim_csv FROM audit_runs WHERE id = :audit_run_id;"
RESOLVE_API_KEY_SQL = "SELECT resolve_tenant_by_api_key_hash(:key_hash);"


def compute_payload_digest(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


class InMemoryAuditStore:
    """Thread-safe fallback persistence store mirroring PostgresAuditRepository interface for offline/unit tests."""

    def __init__(self):
        self.uploads: dict[str, dict[str, tuple[bytes, str]]] = {}
        self.runs: dict[str, dict[str, Any]] = {}
        self.seen_hashes: set[str] = set()

    def clear(self) -> None:
        self.uploads.clear()
        self.runs.clear()
        self.seen_hashes.clear()

    def save_upload(self, tenant_id: str, report_type: str, file_bytes: bytes, filename: str) -> None:
        self.uploads.setdefault(tenant_id, {})[report_type] = (file_bytes, filename)

    def get_uploads(self, tenant_id: str) -> dict[str, tuple[bytes, str]]:
        return self.uploads.get(tenant_id, {})

    def save_run(self, tenant_id: str, audit_payload: dict) -> str:
        run_id = str(uuid.uuid4())
        clean = {k: v for k, v in audit_payload.items() if k != "_domain_objects"}
        self.runs[run_id] = {"tenant_id": tenant_id, "result": clean}
        return run_id

    def get_run(self, tenant_id: str, audit_run_id: str) -> dict | None:
        entry = self.runs.get(audit_run_id)
        if not entry or entry["tenant_id"] != tenant_id:
            return None
        return entry["result"]


class PostgresAuditRepository:
    """Full PostgreSQL 16 repository persisting ALL 9 tenant tables under PERMISSIVE+WITH CHECK RLS."""

    def __init__(self, session_factory):
        self._session_factory = session_factory

    async def resolve_tenant_id_from_key_hash(self, key_hash: str) -> str | None:
        from sqlalchemy import text
        async with self._session_factory() as session:
            res = await session.execute(text(RESOLVE_API_KEY_SQL), {"key_hash": key_hash})
            row = res.scalar_one_or_none()
            return str(row) if row is not None else None

    async def load_fee_rules_from_db(self, marketplace: str = "shopee_id") -> list[FeeRule]:
        from sqlalchemy import text
        async with self._session_factory() as session:
            res = await session.execute(text(SELECT_FEE_RULES_SQL), {"marketplace": marketplace})
            rows = res.mappings().all()
            return [
                FeeRule(
                    marketplace=r["marketplace"],
                    seller_tier=r["seller_tier"],
                    category_code=r["category_code"],
                    admin_rate_pct=Decimal(str(r["admin_rate_pct"])),
                    admin_fee_cap_idr=Decimal(str(r["admin_fee_cap_idr"])) if r["admin_fee_cap_idr"] is not None else None,
                    service_rate_pct=Decimal(str(r["service_rate_pct"])),
                    service_fee_cap_idr=Decimal(str(r["service_fee_cap_idr"])) if r["service_fee_cap_idr"] is not None else None,
                    processing_fee_idr=Decimal(str(r["processing_fee_idr"])),
                    vat_rate_pct=Decimal(str(r["vat_rate_pct"])),
                    is_vat_inclusive=bool(r["is_vat_inclusive"]),
                    version=r["version"],
                    source_url=r["source_url"],
                    effective_from=r["effective_from"],
                    effective_to=r["effective_to"],
                    verified_by=r["verified_by"],
                )
                for r in rows
            ]

    async def persist_full_audit_transaction(
        self,
        tenant_id: str,
        actor_id: str,
        period_start: date,
        period_end: date,
        audit_payload: dict,
        worker_id: str = "verity-api-worker",
    ) -> str:
        from sqlalchemy import text
        from verity.db.rls_session import tenant_context

        lease_key = f"audit:{tenant_id}"
        run_id = str(uuid.uuid4())
        ingest = audit_payload["ingest"]
        dom = audit_payload.get("_domain_objects", {})
        orders: list[OrderLine] = dom.get("orders", [])
        settlements: list[SettlementRecord] = dom.get("settlements", [])
        cogs_list: list[SkuCogs] = dom.get("sku_cogs", [])

        async with self._session_factory() as session:
            async with tenant_context(session, tenant_id):
                # 1. Acquire job_leases lock with RETURNING fencing_token
                lease_res = await session.execute(
                    text(ACQUIRE_LEASE_SQL),
                    {"lease_key": lease_key, "tenant_id": tenant_id, "worker_id": worker_id},
                )
                token = lease_res.scalar_one_or_none()
                if token is None:
                    raise LockConflictError(f"ERR_LOCK_CONFLICT: Proses audit sedang aktif untuk tenant {tenant_id}")

                # 2. Persist upload metadata (Zero Raw File Storage — hash only) & idempotent rows
                ord_up_id = (await session.execute(text(UPSERT_UPLOAD_SQL), {
                    "id": str(uuid.uuid4()), "tenant_id": tenant_id, "marketplace": "shopee_id",
                    "report_type": "orders", "idempotency_hash": ingest["orders_hash"],
                    "file_name": ingest.get("orders_filename", "orders.xlsx"), "rows_parsed": ingest["orders_rows"],
                })).scalar_one()

                set_up_id = (await session.execute(text(UPSERT_UPLOAD_SQL), {
                    "id": str(uuid.uuid4()), "tenant_id": tenant_id, "marketplace": "shopee_id",
                    "report_type": "settlements", "idempotency_hash": ingest["settlements_hash"],
                    "file_name": ingest.get("settlements_filename", "settlements.xlsx"), "rows_parsed": ingest["settlements_rows"],
                })).scalar_one()

                await session.execute(text(UPSERT_UPLOAD_SQL), {
                    "id": str(uuid.uuid4()), "tenant_id": tenant_id, "marketplace": "shopee_id",
                    "report_type": "sku_cogs", "idempotency_hash": ingest["sku_cogs_hash"],
                    "file_name": ingest.get("cogs_filename", "sku_cogs.xlsx"), "rows_parsed": ingest["sku_cogs_rows"],
                })

                for o in orders:
                    await session.execute(text(UPSERT_RAW_ORDER_SQL), {
                        "tenant_id": tenant_id, "upload_id": str(ord_up_id), "order_sn": o.order_sn,
                        "line_index": o.line_index, "seller_tier": o.seller_tier, "order_status": o.order_status,
                        "created_at": o.created_at, "sku_code": o.sku_code, "variation_name": o.variation_name,
                        "quantity": o.quantity, "returned_qty": o.returned_qty, "return_restockable": o.return_restockable,
                        "product_price_gross": o.product_price_gross, "deal_price": o.deal_price,
                        "seller_voucher": o.seller_voucher, "buyer_paid_shipping": o.buyer_paid_shipping,
                        "estimated_shipping_by_sku_weight": o.estimated_shipping_by_sku_weight,
                        "tracking_number": o.tracking_number,
                    })

                for s in settlements:
                    await session.execute(text(UPSERT_RAW_SETTLEMENT_SQL), {
                        "tenant_id": tenant_id, "upload_id": str(set_up_id), "order_sn": s.order_sn,
                        "adjustment_seq": s.adjustment_seq, "payout_date": s.payout_date,
                        "settlement_batch_id": s.settlement_batch_id, "escrow_amount": s.escrow_amount,
                        "admin_fee_actual": s.admin_fee_actual, "service_fee_actual": s.service_fee_actual,
                        "order_processing_fee_actual": s.order_processing_fee_actual,
                        "shipping_fee_charged_to_seller": s.shipping_fee_charged_to_seller,
                        "shopee_shipping_rebate": s.shopee_shipping_rebate,
                        "seller_shipping_adjustment": s.seller_shipping_adjustment,
                        "return_shipping_fee_charged": s.return_shipping_fee_charged,
                        "refund_adjustment_amount": s.refund_adjustment_amount,
                        "vat_on_fees_actual": s.vat_on_fees_actual,
                    })

                for c in cogs_list:
                    await session.execute(text(UPSERT_SKU_COGS_SQL), {
                        "tenant_id": tenant_id, "sku_code": c.sku_code, "hpp_unit": c.hpp_unit,
                        "packaging_cost_unit": c.packaging_cost_unit, "effective_from": c.effective_from,
                        "effective_to": c.effective_to, "category_code": c.category_code,
                    })

                # 3. Pre-commit fencing token verification
                active_token = (await session.execute(text(VERIFY_FENCING_SQL), {"lease_key": lease_key})).scalar_one_or_none()
                if active_token != token:
                    raise FencingTokenMismatchError(f"ERR_FENCING_TOKEN_MISMATCH: expected={token}, active={active_token}")

                # 4. Persist audit_runs & leakage_findings tagged with fencing_token
                rec = audit_payload["reconcile"]
                rep = audit_payload["report"]
                await session.execute(text(INSERT_AUDIT_RUN_SQL), {
                    "id": run_id, "tenant_id": tenant_id, "period_start": period_start, "period_end": period_end,
                    "total_orders_audited": rec["matched_orders_count"], "total_leakage_idr": rec["total_leakage_idr"],
                    "status": "COMPLETED", "fencing_token": token,
                    "evidence_bundle_hash": rep["evidence_bundle_hash"], "dispute_claim_csv": rep["dispute_claim_csv"],
                })
                for f in rec["findings"]:
                    await session.execute(text(INSERT_FINDING_SQL), {
                        "tenant_id": tenant_id, "audit_run_id": run_id, "order_sn": f["order_sn"],
                        "finding_category": f["category"], "expected_amount": f["expected_idr"],
                        "actual_amount": f["actual_idr"], "variance_amount": f["variance_idr"],
                        "rule_version_ref": f["rule_version_ref"], "calculation_trace": f["calculation_trace"],
                        "is_claimable": True, "fencing_token": token,
                    })

                # 5. Append-only audit log
                await session.execute(text(APPEND_AUDIT_LOG_SQL), {
                    "tenant_id": tenant_id, "actor_id": actor_id, "action": "AUDIT_RUN_COMPLETED",
                    "payload_digest": compute_payload_digest(
                        {"audit_run_id": run_id, "evidence_bundle_hash": rep["evidence_bundle_hash"]}
                    ),
                })

                # 6. Release lease
                await session.execute(text(RELEASE_LEASE_SQL), {"lease_key": lease_key, "fencing_token": token})
        return run_id

    persist_audit_result_with_fencing = persist_full_audit_transaction

    async def get_dispute_csv(self, tenant_id: str, audit_run_id: str) -> str | None:
        from sqlalchemy import text
        from verity.db.rls_session import tenant_context

        async with self._session_factory() as session:
            async with tenant_context(session, tenant_id):
                res = await session.execute(text(SELECT_DISPUTE_CSV_SQL), {"audit_run_id": audit_run_id})
                return res.scalar_one_or_none()
