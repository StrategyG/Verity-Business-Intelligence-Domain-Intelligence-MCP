from collections import defaultdict
from datetime import date, timedelta
from decimal import Decimal
import csv
import hashlib
import io
import json

from verity_finance.core.decimal_math import ZERO, round_2dp, round_idr
from verity_finance.core.evidence_guard import EvidenceGuardV2
from .models import (
    BankMutation,
    FinanceFinding,
    FinanceFindingCategory,
    LedgerInvoice,
    MdrRule,
    PaymentSettlement,
    VendorWhitelist,
)

STANDARD_BANK_TRANSFER_FEES = {Decimal("2500.00"), Decimal("2900.00"), Decimal("6500.00")}


def _lookup_mdr_rule(rules: list[MdrRule], provider: str, method: str, tx_date: date) -> MdrRule | None:
    for r in rules:
        if (
            r.provider_code.upper() == provider.upper()
            and r.payment_method.upper() == method.upper()
            and r.effective_from <= tx_date
            and (r.effective_to is None or tx_date <= r.effective_to)
        ):
            return r
    return None


def reconcile_finance_period(
    mutations: list[BankMutation],
    settlements: list[PaymentSettlement],
    invoices: list[LedgerInvoice],
    mdr_rules: list[MdrRule],
    whitelist: list[VendorWhitelist],
    audit_period_end: date,
    settlement_grace_days: int = 3,
    mdr_tolerance_idr: Decimal = Decimal("500.00"),
) -> dict:
    findings: list[FinanceFinding] = []
    whitelist_map = {w.counterparty_code.upper(): w for w in whitelist}

    credits = [m for m in mutations if m.direction == "CR"]
    debits = [m for m in mutations if m.direction == "DB"]
    used_credit_indices: set[int] = set()

    matched_inflow_count = 0
    in_transit_count = 0
    rounding_diff_count = 0

    # 1. Many-to-One Pre-Aggregation for QRIS/POS Settlement Batches (FTC-02, FTC-04, FTC-05, FTC-06)
    batch_groups: dict[tuple[str, str, date, str], list[PaymentSettlement]] = defaultdict(list)
    for s in settlements:
        batch_groups[(s.provider_code, s.payment_method, s.settlement_date, s.batch_ref)].append(s)

    for (provider, method, s_date, batch_ref), items in sorted(batch_groups.items()):
        gross_sum = round_2dp(sum((i.gross_amount for i in items), ZERO))
        mdr_actual_sum = round_2dp(sum((i.mdr_fee_actual for i in items), ZERO))
        net_sum = round_2dp(sum((i.net_settlement_amount for i in items), ZERO))

        # Validate MDR against versioned contract rule
        rule = _lookup_mdr_rule(mdr_rules, provider, method, s_date)
        if rule is not None:
            expected_mdr = round_idr(gross_sum * rule.mdr_rate_pct) + round_idr(rule.fixed_fee_idr)
            mdr_var = round_2dp(mdr_actual_sum - expected_mdr)
            if mdr_var > mdr_tolerance_idr:
                findings.append(FinanceFinding(
                    category=FinanceFindingCategory.MDR_FEE_OVERCHARGE,
                    severity="HIGH",
                    detected_amount=mdr_var,
                    description=f"MDR batch {batch_ref} ({provider}/{method}) aktual Rp{mdr_actual_sum} > kontrak Rp{expected_mdr}",
                    reference_data={"batch_ref": batch_ref, "rule_version": rule.version, "variance_idr": str(mdr_var)},
                ))
            elif abs(mdr_var) > ZERO:
                rounding_diff_count += 1

        # Match aggregated batch net against 1 bank credit within grace window
        matched_idx = None
        for idx, cr in enumerate(credits):
            if idx in used_credit_indices:
                continue
            if cr.amount == net_sum and s_date <= cr.tx_date <= s_date + timedelta(days=settlement_grace_days):
                matched_idx = idx
                break

        if matched_idx is not None:
            used_credit_indices.add(matched_idx)
            matched_inflow_count += 1
        elif (audit_period_end - s_date).days <= settlement_grace_days:
            in_transit_count += 1
        else:
            findings.append(FinanceFinding(
                category=FinanceFindingCategory.UNRECONCILED_INFLOW_GAP,
                severity="HIGH",
                detected_amount=net_sum,
                description=f"Batch settlement {batch_ref} tgl {s_date} sebesar Rp{net_sum} belum masuk mutasi bank melewati T+{settlement_grace_days}",
                reference_data={"batch_ref": batch_ref, "settlement_date": s_date.isoformat()},
            ))

    # 2. AR Invoice Matching (1-to-1, Partial Termin, & Overdue AR > 30 days) (FTC-01, FTC-09, FTC-10)
    ar_invoices = [inv for inv in invoices if inv.invoice_type == "AR"]
    invoice_statuses: dict[str, str] = {}
    overdue_ar_total = ZERO

    for inv in ar_invoices:
        paid_sum = ZERO
        for idx, cr in enumerate(credits):
            if idx in used_credit_indices:
                continue
            ref_match = (inv.invoice_no and inv.invoice_no.upper() in cr.description_masked.upper()) or (cr.invoice_ref == inv.invoice_no)
            cp_match = inv.counterparty_code.upper() == cr.counterparty_norm.upper()
            if ref_match or (cp_match and cr.amount == inv.total_amount):
                used_credit_indices.add(idx)
                paid_sum += cr.amount
                matched_inflow_count += 1

        if paid_sum >= inv.total_amount:
            invoice_statuses[inv.invoice_no] = "FULLY_PAID"
        elif paid_sum > ZERO:
            invoice_statuses[inv.invoice_no] = "PARTIAL"
        else:
            days_overdue = (audit_period_end - inv.due_date).days
            if days_overdue > 30:
                invoice_statuses[inv.invoice_no] = "OVERDUE"
                overdue_ar_total += inv.total_amount
                findings.append(FinanceFinding(
                    category=FinanceFindingCategory.OVERDUE_AR_TRAP,
                    severity="MEDIUM",
                    detected_amount=inv.total_amount,
                    description=f"Piutang {inv.invoice_no} ({inv.counterparty_code}) jatuh tempo {days_overdue} hari lalu belum dibayar",
                    reference_data={"invoice_no": inv.invoice_no, "days_overdue": days_overdue},
                ))
            else:
                invoice_statuses[inv.invoice_no] = "UNPAID"

    # 3. AP Supplier Invoice Matching, Partial Termin, Duplicate Payment, Whitelist & Recurring Leak (FTC-03, FTC-07, FTC-08, FTC-10)
    ap_invoices = {inv.invoice_no: inv for inv in invoices if inv.invoice_type == "AP"}
    ap_paid_by_inv: dict[str, list[BankMutation]] = defaultdict(list)

    for db in debits:
        # Ignore standard BI-FAST / LLG / Online bank transfer fees
        if db.amount in STANDARD_BANK_TRANSFER_FEES and "BI-FAST" in db.description_masked.upper():
            continue

        # Track AP invoice payments
        matched_ap_no = db.invoice_ref if db.invoice_ref in ap_invoices else ""
        if not matched_ap_no:
            for inv_no in ap_invoices:
                if inv_no.upper() in db.description_masked.upper():
                    matched_ap_no = inv_no
                    break
        if matched_ap_no:
            ap_paid_by_inv[matched_ap_no].append(db)

        # Outflow Whitelist & Recurring Subscription Guard
        cp_key = db.counterparty_norm.upper()
        wl = whitelist_map.get(cp_key)
        if db.is_recurring_tag and (wl is None or not wl.is_approved_recurring):
            findings.append(FinanceFinding(
                category=FinanceFindingCategory.RECURRING_LEAK_SUBSCRIPTION,
                severity="MEDIUM",
                detected_amount=db.amount,
                description=f"Debit langganan berulang Rp{db.amount} ke {db.counterparty_norm} tidak memiliki izin aktif",
                reference_data={"counterparty": db.counterparty_norm, "tx_date": db.tx_date.isoformat()},
            ))
        elif wl is None and not matched_ap_no:
            findings.append(FinanceFinding(
                category=FinanceFindingCategory.UNAUTHORIZED_OUTFLOW_SPIKE,
                severity="HIGH",
                detected_amount=db.amount,
                description=f"Pengeluaran Rp{db.amount} ke {db.counterparty_norm} di luar vendor whitelist",
                reference_data={"counterparty": db.counterparty_norm, "tx_date": db.tx_date.isoformat()},
            ))
        elif wl is not None and db.amount > wl.max_single_tx_idr:
            findings.append(FinanceFinding(
                category=FinanceFindingCategory.UNAUTHORIZED_OUTFLOW_SPIKE,
                severity="HIGH",
                detected_amount=db.amount,
                description=f"Pengeluaran Rp{db.amount} ke {db.counterparty_norm} melampaui plafon transaksi Rp{wl.max_single_tx_idr}",
                reference_data={"counterparty": db.counterparty_norm, "limit": str(wl.max_single_tx_idr)},
            ))

    # Evaluate AP invoice totals for Partial Termin vs Duplicate Supplier Payment
    for inv_no, inv in ap_invoices.items():
        payments = sorted(ap_paid_by_inv.get(inv_no, []), key=lambda m: m.tx_date)
        total_paid = round_2dp(sum((p.amount for p in payments), ZERO))
        if total_paid == inv.total_amount:
            invoice_statuses[inv_no] = "FULLY_PAID"
        elif total_paid > inv.total_amount:
            # Check if there is a refund credit offset from same supplier
            refund_offset = sum(
                (cr.amount for cr in credits if cr.counterparty_norm.upper() == inv.counterparty_code.upper() and cr.amount == (total_paid - inv.total_amount)),
                ZERO,
            )
            net_overpaid = round_2dp(total_paid - inv.total_amount - refund_offset)
            if net_overpaid > ZERO:
                invoice_statuses[inv_no] = "OVERPAID_DUPLICATE"
                findings.append(FinanceFinding(
                    category=FinanceFindingCategory.DUPLICATE_SUPPLIER_PAYMENT,
                    severity="CRITICAL",
                    detected_amount=net_overpaid,
                    description=f"Pembayaran ganda invoice {inv_no} ({inv.counterparty_code}): dibayar {len(payments)}x total Rp{total_paid} vs tagihan Rp{inv.total_amount}",
                    reference_data={"invoice_no": inv_no, "payment_dates": [p.tx_date.isoformat() for p in payments]},
                ))
        elif total_paid > ZERO:
            invoice_statuses[inv_no] = "PARTIAL"
        else:
            invoice_statuses[inv_no] = "UNPAID"

    direct_leakage = round_2dp(
        sum((f.detected_amount for f in findings if f.category != FinanceFindingCategory.OVERDUE_AR_TRAP), ZERO)
    )
    total_cash_at_risk = round_2dp(direct_leakage + overdue_ar_total)

    expected_inflow = round_2dp(
        sum((s.net_settlement_amount for s in settlements), ZERO)
        + sum((inv.total_amount for inv in ar_invoices), ZERO)
    )
    actual_bank_inflow = round_2dp(sum((cr.amount for cr in credits), ZERO))
    unreconciled_gap = round_2dp(max(ZERO, expected_inflow - actual_bank_inflow))

    # Build locked executive metrics JSON (aligned with Verity Core EvidenceGuardV2!)
    executive_metrics_locked = {
        "expected_inflow_idr": f"{expected_inflow:.2f}",
        "actual_bank_inflow_idr": f"{actual_bank_inflow:.2f}",
        "unreconciled_gap_idr": f"{unreconciled_gap:.2f}",
        "total_direct_leakage_idr": f"{direct_leakage:.2f}",
        "overdue_ar_idr": f"{overdue_ar_total:.2f}",
        "total_cash_at_risk_idr": f"{total_cash_at_risk:.2f}",
        "leakage_count": len(findings),
    }

    narrative = (
        f"Audit Kas selesai [RULE: finance_v1_0]. "
        f"Ditemukan {len(findings)} temuan dengan kebocoran langsung Rp{direct_leakage:.2f} "
        f"dan total kas berisiko Rp{total_cash_at_risk:.2f}."
    )
    EvidenceGuardV2.verify_payload(narrative, executive_metrics_locked)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["category", "severity", "detected_amount_idr", "description"])
    for f in findings:
        writer.writerow([f.category.value, f.severity, f"{f.detected_amount:.2f}", f.description])
    findings_csv = buf.getvalue()

    bundle_hash = hashlib.sha256(
        json.dumps({"metrics": executive_metrics_locked, "csv": findings_csv}, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "matched_inflow_count": matched_inflow_count,
        "in_transit_count": in_transit_count,
        "rounding_diff_count": rounding_diff_count,
        "leakage_count": len(findings),
        "total_direct_leakage_idr": f"{direct_leakage:.2f}",
        "total_cash_at_risk_idr": f"{total_cash_at_risk:.2f}",
        "invoice_statuses": invoice_statuses,
        "findings": findings,
        "executive_metrics_locked": executive_metrics_locked,
        "verified_narrative": narrative,
        "findings_csv": findings_csv,
        "evidence_bundle_hash": bundle_hash,
    }
