import hashlib
import io
import re
from datetime import date, datetime
import openpyxl

from verity_finance.core.decimal_math import parse_flexible_date, parse_indonesian_number

NIK_RE = re.compile(r"(?<!\d)\d{16}(?!\d)")
PHONE_RE = re.compile(r"(?<!\d)(?:\+62|62|0)8\d{8,12}(?!\d)")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")

HEADER_KEYWORDS = {"tanggal", "date", "keterangan", "description", "mutasi", "debit", "kredit", "saldo", "balance"}


def mask_account_number(raw_account: str) -> str:
    digits = re.sub(r"\D", "", str(raw_account or ""))
    return digits[-4:] if len(digits) >= 4 else digits.zfill(4)


def redact_pii_description(desc: str) -> str:
    s = NIK_RE.sub("[REDACTED_NIK]", desc)
    s = PHONE_RE.sub("[REDACTED_PHONE]", s)
    s = EMAIL_RE.sub("[REDACTED_EMAIL]", s)
    return s.strip()


def parse_bank_xlsx_in_memory(
    file_bytes: bytes,
    tenant_id: str,
    bank_code: str,
    raw_account_no: str,
    seen_hashes: set[str] | None = None,
) -> dict:
    """In-memory multi-sheet & preamble-aware bank mutation parser (BCA/Mandiri/BRI) with UU PDP masking."""
    idem_hash = hashlib.sha256(file_bytes + f":{tenant_id}:{bank_code}".encode("utf-8")).hexdigest()
    if seen_hashes is not None and idem_hash in seen_hashes:
        return {"status": "ALREADY_EXISTS", "idempotency_hash": idem_hash, "rows_parsed": 0, "rows": []}

    account_last4 = mask_account_number(raw_account_no)
    wb = openpyxl.load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            row_iter = ws.iter_rows(values_only=True)
            header_row_idx = None
            headers: list[str] = []

            for r_idx in range(1, 26):
                vals = next(row_iter, None)
                if vals is None:
                    break
                cand = [str(v).strip() if v is not None else "" for v in vals]
                lower_set = {c.lower() for c in cand if c}
                if len(lower_set & HEADER_KEYWORDS) >= 3:
                    header_row_idx = r_idx
                    headers = cand
                    break

            if header_row_idx is not None:
                rows = []
                for seq, vals in enumerate(row_iter, start=1):
                    if all(v is None or str(v).strip() == "" for v in vals):
                        continue
                    rec = {headers[i].lower(): vals[i] for i in range(min(len(headers), len(vals))) if headers[i]}
                    tx_raw = rec.get("tanggal") or rec.get("date")
                    if not tx_raw or str(tx_raw).strip().lower().startswith("saldo"):
                        continue
                    desc = redact_pii_description(str(rec.get("keterangan") or rec.get("description") or ""))
                    debit = parse_indonesian_number(str(rec.get("debit") or "0"))
                    kredit = parse_indonesian_number(str(rec.get("kredit") or "0"))
                    direction = "CR" if kredit > 0 else "DB"
                    amount = kredit if kredit > 0 else debit
                    if amount <= 0:
                        continue
                    rows.append({
                        "tenant_id": tenant_id,
                        "bank_code": bank_code,
                        "account_last4": account_last4,
                        "tx_date": parse_flexible_date(tx_raw),
                        "direction": direction,
                        "amount": amount,
                        "description_masked": desc,
                        "line_seq": seq,
                    })
                if seen_hashes is not None:
                    seen_hashes.add(idem_hash)
                return {
                    "status": "PARSED",
                    "idempotency_hash": idem_hash,
                    "detected_sheet": sheet_name,
                    "detected_header_row": header_row_idx,
                    "rows_parsed": len(rows),
                    "rows": rows,
                }
        raise ValueError("ERR_SCHEMA_DRIFT: Header tabel mutasi bank tidak ditemukan pada workbook.")
    finally:
        wb.close()


import csv as _csv
from decimal import Decimal as _Decimal
from verity_finance.domain.models import BankMutation, LedgerInvoice, PaymentSettlement


def parse_bank_csv_in_memory(
    file_bytes: bytes,
    tenant_id: str,
    bank_code: str,
    raw_account_no: str,
    seen_hashes: set[str] | None = None,
) -> dict:
    """In-memory preamble-aware CSV bank mutation parser with UU PDP masking."""
    idem_hash = hashlib.sha256(file_bytes + f":{tenant_id}:{bank_code}".encode("utf-8")).hexdigest()
    if seen_hashes is not None and idem_hash in seen_hashes:
        return {"status": "ALREADY_EXISTS", "idempotency_hash": idem_hash, "rows_parsed": 0, "rows": []}

    account_last4 = mask_account_number(raw_account_no)
    text = file_bytes.decode("utf-8-sig", errors="replace")
    reader = list(_csv.reader(io.StringIO(text)))

    header_row_idx = None
    headers: list[str] = []
    for r_idx, vals in enumerate(reader[:25], start=1):
        cand = [str(v).strip() for v in vals]
        lower_set = {c.lower() for c in cand if c}
        if len(lower_set & HEADER_KEYWORDS) >= 3:
            header_row_idx = r_idx
            headers = cand
            break

    if header_row_idx is None:
        raise ValueError("ERR_SCHEMA_DRIFT: Header mutasi bank CSV tidak terdeteksi dalam 25 baris pertama.")

    rows = []
    for seq, vals in enumerate(reader[header_row_idx:], start=1):
        if not vals or all(str(v).strip() == "" for v in vals):
            continue
        rec = {headers[i].lower(): vals[i] for i in range(min(len(headers), len(vals))) if headers[i]}
        tx_raw = rec.get("tanggal") or rec.get("date")
        if not tx_raw or str(tx_raw).strip().lower().startswith("saldo"):
            continue
        desc = redact_pii_description(str(rec.get("keterangan") or rec.get("description") or ""))
        debit = parse_indonesian_number(str(rec.get("debit") or "0"))
        kredit = parse_indonesian_number(str(rec.get("kredit") or "0"))
        direction = "CR" if kredit > 0 else "DB"
        amount = kredit if kredit > 0 else debit
        if amount <= 0:
            continue
        rows.append({
            "tenant_id": tenant_id,
            "bank_code": bank_code,
            "account_last4": account_last4,
            "tx_date": parse_flexible_date(tx_raw),
            "direction": direction,
            "amount": amount,
            "description_masked": desc,
            "counterparty_norm": str(rec.get("counterparty") or rec.get("vendor") or desc[:40]).strip(),
            "invoice_ref": str(rec.get("invoice_ref") or "").strip(),
            "is_recurring_tag": str(rec.get("is_recurring") or "").strip().lower() in ("1", "true", "yes"),
            "line_seq": seq,
        })
    if seen_hashes is not None:
        seen_hashes.add(idem_hash)
    return {
        "status": "PARSED",
        "idempotency_hash": idem_hash,
        "detected_sheet": "CSV",
        "detected_header_row": header_row_idx,
        "rows_parsed": len(rows),
        "rows": rows,
    }


def parse_settlement_csv_in_memory(
    file_bytes: bytes,
    tenant_id: str,
    seen_hashes: set[str] | None = None,
) -> dict:
    """In-memory CSV parser for QRIS/POS/Payment Gateway settlement batches."""
    idem_hash = hashlib.sha256(file_bytes + f":{tenant_id}:qris_pos_settlement".encode("utf-8")).hexdigest()
    if seen_hashes is not None and idem_hash in seen_hashes:
        return {"status": "ALREADY_EXISTS", "idempotency_hash": idem_hash, "rows_parsed": 0, "rows": []}

    text = file_bytes.decode("utf-8-sig", errors="replace")
    reader = _csv.DictReader(io.StringIO(text))
    rows: list[PaymentSettlement] = []
    for row in reader:
        norm = {str(k).strip().lower(): str(v).strip() for k, v in row.items() if k is not None}
        if not norm.get("batch_ref"):
            continue
        gross = parse_indonesian_number(norm.get("gross_amount", "0"))
        mdr = parse_indonesian_number(norm.get("mdr_fee_actual", "0"))
        net_raw = norm.get("net_settlement_amount")
        net = parse_indonesian_number(net_raw) if net_raw else (gross - mdr)
        rows.append(
            PaymentSettlement(
                tenant_id=tenant_id,
                provider_code=norm.get("provider_code", "QRIS_BCA"),
                payment_method=norm.get("payment_method", "QRIS"),
                settlement_date=parse_flexible_date(norm["settlement_date"]),
                batch_ref=norm["batch_ref"],
                gross_amount=gross,
                mdr_fee_actual=mdr,
                net_settlement_amount=net,
            )
        )
    if seen_hashes is not None:
        seen_hashes.add(idem_hash)
    return {
        "status": "PARSED",
        "idempotency_hash": idem_hash,
        "detected_sheet": "CSV",
        "detected_header_row": 1,
        "rows_parsed": len(rows),
        "rows": rows,
    }


def parse_invoice_ledger_csv_in_memory(
    file_bytes: bytes,
    tenant_id: str,
    seen_hashes: set[str] | None = None,
) -> dict:
    """In-memory CSV parser for AP/AR invoice ledger."""
    idem_hash = hashlib.sha256(file_bytes + f":{tenant_id}:ap_ar_ledger".encode("utf-8")).hexdigest()
    if seen_hashes is not None and idem_hash in seen_hashes:
        return {"status": "ALREADY_EXISTS", "idempotency_hash": idem_hash, "rows_parsed": 0, "rows": []}

    text = file_bytes.decode("utf-8-sig", errors="replace")
    reader = _csv.DictReader(io.StringIO(text))
    rows: list[LedgerInvoice] = []
    for row in reader:
        norm = {str(k).strip().lower(): str(v).strip() for k, v in row.items() if k is not None}
        if not norm.get("invoice_no"):
            continue
        rows.append(
            LedgerInvoice(
                tenant_id=tenant_id,
                invoice_type=norm.get("invoice_type", "AR").upper(),
                invoice_no=norm["invoice_no"],
                counterparty_code=norm["counterparty_code"],
                issue_date=parse_flexible_date(norm["issue_date"]),
                due_date=parse_flexible_date(norm["due_date"]),
                total_amount=parse_indonesian_number(norm["total_amount"]),
            )
        )
    if seen_hashes is not None:
        seen_hashes.add(idem_hash)
    return {
        "status": "PARSED",
        "idempotency_hash": idem_hash,
        "detected_sheet": "CSV",
        "detected_header_row": 1,
        "rows_parsed": len(rows),
        "rows": rows,
    }
