import os

DEFAULT_PII_COLUMNS = {
    "nama penerima", "no. telepon", "alamat pengiriman", "username (pembeli)",
    "buyer_name", "buyer_phone", "shipping_address", "recipient_name",
}


def scrub_pii_row(row: dict[str, object], extra_pii_columns: set[str] | None = None) -> dict[str, object]:
    drop_set = set(DEFAULT_PII_COLUMNS)
    if extra_pii_columns:
        drop_set.update(c.strip().lower() for c in extra_pii_columns)
    return {k: v for k, v in row.items() if k and str(k).strip().lower() not in drop_set}


def pii_columns_present(headers, extra_pii_columns: set[str] | None = None) -> list[str]:
    """Nama kolom PII pembeli yang ada di header (nama saja, tanpa nilai)."""
    drop_set = set(DEFAULT_PII_COLUMNS)
    if extra_pii_columns:
        drop_set.update(c.strip().lower() for c in extra_pii_columns)
    found = []
    for h in headers or []:
        name = str(h or "").strip()
        if name and name.lower() in drop_set and name not in found:
            found.append(name)
    return found


class StrictPiiError(ValueError):
    """Mode ketat: dataset masih memuat kolom PII pembeli -> ditolak."""

    def __init__(self, columns: list[str]):
        self.columns = list(columns)
        super().__init__(
            "ERR_STRICT_PII: mode ketat VERITY_STRICT_PII menolak dataset yang "
            "masih memuat kolom PII pembeli: " + ", ".join(self.columns)
            + ". Hapus kolom tersebut sebelum ingest (prasyarat DPA pilot).")


def strict_pii_enabled(environ=None) -> bool:
    env = os.environ if environ is None else environ
    return str(env.get("VERITY_STRICT_PII") or "").strip().lower() in ("1", "true", "yes")
