"""Smart Multi-Sheet CSV/XLSX Parser, UU PDP In-Memory PII Scrubber & Canonical Idempotency."""
import csv
import hashlib
import io
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple


class SchemaDriftError(ValueError):
    """Fail-fast error when mandatory columns are missing within header scan rows 1..25."""

    def __init__(self, missing_columns: Sequence[str]) -> None:
        self.error_code = "ERR_SCHEMA_DRIFT"
        self.missing_columns = list(missing_columns)
        super().__init__(
            f"ERR_SCHEMA_DRIFT: Kolom wajib {list(missing_columns)} tidak teridentifikasi pada berkas."
        )


class DuplicateUploadError(ValueError):
    """Raised when an identical file upload (same SHA-256 + tenant + report_type) is submitted."""

    def __init__(self, idempotency_hash: str) -> None:
        self.error_code = "ERR_DUPLICATE_UPLOAD"
        self.idempotency_hash = idempotency_hash
        super().__init__(f"ERR_DUPLICATE_UPLOAD: Berkas sudah pernah diproses ({idempotency_hash[:12]}).")


HEADER_MAPPINGS: Dict[str, List[str]] = {
    "sku_code": ["sku", "kode barang", "item code", "nomor sku", "seller sku", "item no", "sku_code"],
    "movement_type": ["tipe transaksi", "movement type", "jenis mutasi", "tipe mutasi", "kategori", "movement_type"],
    "qty": ["qty", "jumlah", "kuantitas", "quantity", "total pcs", "qty keluar", "qty masuk", "physical_qty"],
    "order_sn": ["no. pesanan", "order id", "nomor order", "order number", "order sn", "order_sn"],
    "tracking_number": ["no. resi", "tracking number", "airwaybill", "awb", "no tracking", "tracking_number"],
    "warehouse_code": ["gudang", "warehouse", "kode gudang", "lokasi", "location", "warehouse_code"],
    "unit_cost_idr": ["hpp", "unit cost", "harga pokok", "unit_cost_idr", "cogs"],
    "courier_status": ["status kurir", "courier status", "status pengiriman", "courier_status"],
}

REQUIRED_COLUMNS_BY_REPORT: Dict[str, List[str]] = {
    "stock_movements": ["sku_code", "qty"],
    "return_logistics": ["sku_code", "tracking_number"],
    "stock_opname": ["sku_code", "qty"],
    "bom_mapping": ["sku_code", "qty"],
}

PII_NAME_HEADERS = {
    "nama pembeli", "buyer name", "nama penerima", "recipient name", "nama", "customer name", "pelanggan"
}
PII_DROP_HEADERS = {
    "no. hp", "no hp", "nomor hp", "phone", "telepon", "whatsapp", "no wa", "alamat", "address", "alamat pengiriman", "email"
}
FOOTER_MARKERS = ("total", "grand total", "jumlah", "subtotal")


class DataPrivacyScrubber:
    """UU PDP No. 27/2022 compliant in-memory PII sanitizer."""

    _PHONE_RE = re.compile(r"(?:\+62|62|0)8[1-9][0-9\-\s]{6,13}")

    @staticmethod
    def mask_name(raw_name: str) -> str:
        digest = hashlib.sha256(raw_name.strip().encode("utf-8")).hexdigest()[:8]
        return f"RECIP_MASK_{digest}"

    @classmethod
    def scrub_row(cls, row: Dict[str, Any]) -> Dict[str, Any]:
        cleaned: Dict[str, Any] = {}
        for k, v in row.items():
            k_low = str(k).strip().lower()
            if k_low in PII_DROP_HEADERS:
                continue
            if k_low in PII_NAME_HEADERS:
                cleaned[k] = cls.mask_name(str(v)) if v else ""
                continue
            if isinstance(v, str) and cls._PHONE_RE.search(v):
                cleaned[k] = cls._PHONE_RE.sub("[REDACTED_PHONE]", v)
            else:
                cleaned[k] = v
        return cleaned


def compute_upload_idempotency(file_bytes: bytes, tenant_id: str, report_type: str) -> str:
    return hashlib.sha256(file_bytes + str(tenant_id).encode("utf-8") + report_type.encode("utf-8")).hexdigest()


def compute_movement_idempotency(
    tenant_id: str, warehouse_code: str, sku_code: str, movement_type: str, ref_doc_no: str, line_seq: int
) -> str:
    payload = f"{tenant_id}:{warehouse_code}:{sku_code}:{movement_type}:{ref_doc_no}:{line_seq}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_return_idempotency(
    tenant_id: str, marketplace: str, order_sn: str, tracking_number: str, sku_code: str
) -> str:
    payload = f"{tenant_id}:{marketplace}:{order_sn}:{tracking_number}:{sku_code}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_opname_idempotency(
    tenant_id: str, warehouse_code: str, opname_batch_id: str, sku_code: str
) -> str:
    payload = f"{tenant_id}:{warehouse_code}:{opname_batch_id}:{sku_code}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class ParsedInventoryReport:
    report_type: str
    detected_sheet: str
    detected_header_row: int
    idempotency_hash: str
    rows: List[Dict[str, Any]]
    pii_columns_dropped: List[str]


class SmartInventoryParser:
    """Scans rows 1..25 for canonical headers, strips footer rows & scrubs PII in memory."""

    MAX_HEADER_SCAN_ROWS = 25

    @classmethod
    def _normalize_header(cls, raw_header: str) -> str:
        low = str(raw_header or "").strip().lower()
        for canonical, aliases in HEADER_MAPPINGS.items():
            if low in aliases:
                return canonical
        return raw_header.strip()

    @classmethod
    def _find_header_row(
        cls, raw_rows: List[List[Any]], required_cols: Sequence[str]
    ) -> Tuple[int, List[str], List[str]]:
        limit = min(len(raw_rows), cls.MAX_HEADER_SCAN_ROWS)
        for idx in range(limit):
            row = raw_rows[idx]
            normalized = [cls._normalize_header(str(c)) for c in row]
            if all(req in normalized for req in required_cols):
                raw_headers = [str(c).strip() for c in row]
                return idx + 1, normalized, raw_headers
        raise SchemaDriftError(required_cols)

    @classmethod
    def parse_bytes(
        cls,
        file_bytes: bytes,
        filename: str,
        tenant_id: str,
        report_type: str,
        seen_hashes: Optional[set[str]] = None,
    ) -> ParsedInventoryReport:
        idem_hash = compute_upload_idempotency(file_bytes, tenant_id, report_type)
        if seen_hashes is not None and idem_hash in seen_hashes:
            raise DuplicateUploadError(idem_hash)

        required = REQUIRED_COLUMNS_BY_REPORT.get(report_type, ["sku_code", "qty"])
        ext = Path(filename).suffix.lower()

        if ext in (".xlsx", ".xlsm"):
            import openpyxl

            wb = openpyxl.load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
            chosen_sheet = wb.sheetnames[0]
            chosen_rows: List[List[Any]] = []
            header_row_num = 1
            norm_headers: List[str] = []
            raw_headers: List[str] = []
            found = False

            for name in wb.sheetnames:
                ws = wb[name]
                matrix = [list(r) for r in ws.iter_rows(values_only=True)]
                try:
                    header_row_num, norm_headers, raw_headers = cls._find_header_row(matrix, required)
                    chosen_sheet = name
                    chosen_rows = matrix
                    found = True
                    break
                except SchemaDriftError:
                    continue
            wb.close()
            if not found:
                raise SchemaDriftError(required)
        else:
            text = file_bytes.decode("utf-8-sig")
            reader = csv.reader(io.StringIO(text))
            chosen_rows = [row for row in reader]
            chosen_sheet = "CSV"
            header_row_num, norm_headers, raw_headers = cls._find_header_row(chosen_rows, required)

        pii_dropped = [h for h in raw_headers if h.strip().lower() in PII_DROP_HEADERS]
        parsed_rows: List[Dict[str, Any]] = []

        for raw_row in chosen_rows[header_row_num:]:
            if not any(cell is not None and str(cell).strip() != "" for cell in raw_row):
                continue
            first_non_empty = next((str(c).strip().lower() for c in raw_row if c is not None and str(c).strip()), "")
            if any(first_non_empty.startswith(m) for m in FOOTER_MARKERS):
                continue

            row_dict: Dict[str, Any] = {}
            for i, col_name in enumerate(norm_headers):
                val = raw_row[i] if i < len(raw_row) else ""
                row_dict[col_name] = "" if val is None else str(val).strip()

            scrubbed = DataPrivacyScrubber.scrub_row(row_dict)
            if not scrubbed.get("sku_code"):
                continue
            parsed_rows.append(scrubbed)

        if seen_hashes is not None:
            seen_hashes.add(idem_hash)

        return ParsedInventoryReport(
            report_type=report_type,
            detected_sheet=chosen_sheet,
            detected_header_row=header_row_num,
            idempotency_hash=idem_hash,
            rows=parsed_rows,
            pii_columns_dropped=pii_dropped,
        )
