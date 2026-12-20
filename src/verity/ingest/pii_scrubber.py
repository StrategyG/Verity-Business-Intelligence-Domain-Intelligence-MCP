DEFAULT_PII_COLUMNS = {
    "nama penerima", "no. telepon", "alamat pengiriman", "username (pembeli)",
    "buyer_name", "buyer_phone", "shipping_address", "recipient_name",
}


def scrub_pii_row(row: dict[str, object], extra_pii_columns: set[str] | None = None) -> dict[str, object]:
    drop_set = set(DEFAULT_PII_COLUMNS)
    if extra_pii_columns:
        drop_set.update(c.strip().lower() for c in extra_pii_columns)
    return {k: v for k, v in row.items() if k and str(k).strip().lower() not in drop_set}
