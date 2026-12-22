import csv
import hashlib
import io
from datetime import date, datetime
from pathlib import Path

from .pii_scrubber import StrictPiiError, pii_columns_present, scrub_pii_row
from .schema_validator import SchemaDriftError, load_schema_config, resolve_column_map, try_resolve_column_map

try:
    import openpyxl
except ImportError:
    openpyxl = None

MAX_HEADER_SCAN_ROWS = 25


def compute_upload_idempotency_hash(file_bytes: bytes, tenant_id: str, report_type: str) -> str:
    h = hashlib.sha256()
    h.update(file_bytes)
    h.update(f":{tenant_id}:{report_type}".encode("utf-8"))
    return h.hexdigest()


def _is_xlsx_bytes(file_bytes: bytes, filename: str = "") -> bool:
    return filename.lower().endswith(".xlsx") or file_bytes[:4] == b"PK\x03\x04"


def _cell_to_str(val: object) -> str:
    if val is None:
        return ""
    if isinstance(val, datetime):
        return val.strftime("%Y-%m-%d %H:%M:%S")
    if isinstance(val, date):
        return val.strftime("%Y-%m-%d")
    return str(val).strip()


def _extract_matching_table_from_xlsx(
    file_bytes: bytes, schema_cfg: dict, report_type: str
) -> tuple[str, int, dict[str, str], list[dict[str, str]]]:
    """Scan ALL sheets and up to MAX_HEADER_SCAN_ROWS to auto-detect Shopee's real table sheet & header row."""
    if openpyxl is None:
        raise RuntimeError("openpyxl wajib terpasang untuk membaca berkas .xlsx Shopee.")

    wb = openpyxl.load_workbook(io.BytesIO(file_bytes), read_only=True, data_only=True)
    best_missing: list[str] | None = None
    best_headers: list[str] = []

    try:
        for sheet_name in wb.sheetnames:
            ws = wb[sheet_name]
            row_iter = ws.iter_rows(values_only=True)
            matched_header_idx = None
            matched_headers: list[str] = []
            matched_col_map: dict[str, str] = {}

            for r_idx in range(1, MAX_HEADER_SCAN_ROWS + 1):
                row_vals = next(row_iter, None)
                if row_vals is None:
                    break
                candidate_headers = [_cell_to_str(v) for v in row_vals]
                non_empty = [h for h in candidate_headers if h]
                if not non_empty:
                    continue
                resolved, missing = try_resolve_column_map(candidate_headers, schema_cfg, report_type)
                if not missing:
                    matched_header_idx = r_idx
                    matched_headers = candidate_headers
                    matched_col_map = resolved
                    break
                if best_missing is None or len(missing) < len(best_missing):
                    best_missing = missing
                    best_headers = non_empty

            if matched_header_idx is not None:
                rows: list[dict[str, str]] = []
                for row_vals in row_iter:
                    if all(v is None or str(v).strip() == "" for v in row_vals):
                        continue
                    row_dict = {
                        matched_headers[i]: _cell_to_str(row_vals[i])
                        for i in range(min(len(matched_headers), len(row_vals)))
                        if matched_headers[i]
                    }
                    # Skip summary/footer rows that lack primary key (e.g., "Total" rows in Shopee Excel)
                    if report_type in ("orders", "settlements"):
                        sn_col = matched_col_map.get("order_sn", "")
                        sn_val = row_dict.get(sn_col, "").strip()
                        if not sn_val or sn_val.lower().startswith("total"):
                            continue
                    rows.append(row_dict)
                return sheet_name, matched_header_idx, matched_col_map, rows

        req = schema_cfg["mappings"][report_type]["required"]
        raise SchemaDriftError(
            report_type=report_type,
            missing_fields=best_missing if best_missing is not None else req,
            detected_columns=best_headers,
        )
    finally:
        wb.close()


def _extract_matching_table_from_csv(
    file_bytes: bytes, schema_cfg: dict, report_type: str
) -> tuple[str, int, dict[str, str], list[dict[str, str]]]:
    try:
        text = file_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = file_bytes.decode("cp1252")

    reader = csv.reader(io.StringIO(text))
    best_missing: list[str] | None = None
    best_headers: list[str] = []
    matched_header_idx = None
    matched_headers: list[str] = []
    matched_col_map: dict[str, str] = {}

    for r_idx in range(1, MAX_HEADER_SCAN_ROWS + 1):
        row_vals = next(reader, None)
        if row_vals is None:
            break
        candidate_headers = [c.strip() for c in row_vals]
        non_empty = [h for h in candidate_headers if h]
        if not non_empty:
            continue
        resolved, missing = try_resolve_column_map(candidate_headers, schema_cfg, report_type)
        if not missing:
            matched_header_idx = r_idx
            matched_headers = candidate_headers
            matched_col_map = resolved
            break
        if best_missing is None or len(missing) < len(best_missing):
            best_missing = missing
            best_headers = non_empty

    if matched_header_idx is None:
        req = schema_cfg["mappings"][report_type]["required"]
        raise SchemaDriftError(
            report_type=report_type,
            missing_fields=best_missing if best_missing is not None else req,
            detected_columns=best_headers,
        )

    rows: list[dict[str, str]] = []
    for row_vals in reader:
        if all(not c.strip() for c in row_vals):
            continue
        row_dict = {
            matched_headers[i]: row_vals[i].strip()
            for i in range(min(len(matched_headers), len(row_vals)))
            if matched_headers[i]
        }
        rows.append(row_dict)
    return "csv", matched_header_idx, matched_col_map, rows


def parse_report_in_memory(
    file_bytes: bytes,
    tenant_id: str,
    report_type: str,
    schema_path: str | Path,
    seen_hashes: set[str] | None = None,
    filename: str = "",
    strict_pii: bool = False,
) -> dict:
    """In-memory streaming CSV & multi-sheet XLSX parser with auto-header detection & PII scrubbing."""
    idem_hash = compute_upload_idempotency_hash(file_bytes, tenant_id, report_type)
    if seen_hashes is not None and idem_hash in seen_hashes:
        return {
            "status": "DUPLICATE_SKIPPED",
            "idempotency_hash": idem_hash,
            "rows_parsed": 0,
            "rows": [],
            "detected_sheet": None,
            "detected_header_row": None,
            "pii_columns_dropped": [],
            "pii_warning": None,
            "strict_pii_mode": bool(strict_pii),
        }

    schema_cfg = load_schema_config(schema_path)
    extra_pii = set(schema_cfg.get("pii_drop_columns", []))

    if _is_xlsx_bytes(file_bytes, filename):
        sheet_name, header_row, col_map, raw_rows = _extract_matching_table_from_xlsx(file_bytes, schema_cfg, report_type)
    else:
        sheet_name, header_row, col_map, raw_rows = _extract_matching_table_from_csv(file_bytes, schema_cfg, report_type)

    headers = list(raw_rows[0].keys()) if raw_rows else list(col_map.values())
    pii_dropped = pii_columns_present(headers, extra_pii)
    if strict_pii and pii_dropped:
        raise StrictPiiError(pii_dropped)

    cleaned_rows: list[dict] = []
    line_counter: dict[str, int] = {}
    for raw_row in raw_rows:
        scrubbed = scrub_pii_row(raw_row, extra_pii)
        canonical_row = {canon: str(scrubbed.get(src, "")).strip() for canon, src in col_map.items()}
        if report_type == "orders":
            sn = canonical_row["order_sn"]
            line_counter[sn] = line_counter.get(sn, 0) + 1
            canonical_row["line_index"] = line_counter[sn]
        cleaned_rows.append(canonical_row)

    if seen_hashes is not None:
        seen_hashes.add(idem_hash)

    return {
        "status": "INGESTED",
        "idempotency_hash": idem_hash,
        "rows_parsed": len(cleaned_rows),
        "rows": cleaned_rows,
        "detected_sheet": sheet_name,
        "detected_header_row": header_row,
        "pii_columns_dropped": pii_dropped,
        "pii_warning": (
            "Kolom PII pembeli dibuang saat parsing: " + ", ".join(pii_dropped)
            if pii_dropped else None),
        "strict_pii_mode": bool(strict_pii),
    }


parse_csv_in_memory = parse_report_in_memory
