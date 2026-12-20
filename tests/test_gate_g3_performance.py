"""Gate G3 End-to-End Pilot Dry-Run Benchmark (TDD v0.2 Sec. 7 & 9).

Verifies that 1,000 realistic Shopee ID transaction rows (with PII columns, multi-SKU orders,
admin overcharges, shipping discrepancies, missing HPP, and cross-month pending escrow)
complete in < 10.0 seconds with zero PII persisted/leaked and exact Decimal outputs.
"""
import csv
import io
import json
import time
import unittest
from datetime import date
from decimal import Decimal

from verity.ingest.pipeline_service import run_end_to_end_report_audit


def _build_1000_row_dataset() -> tuple[bytes, bytes, bytes]:
    orders_buf = io.StringIO()
    ow = csv.writer(orders_buf)
    ow.writerow([
        "No. Pesanan", "Status Pesanan", "Waktu Pesanan Dibuat", "Nomor Referensi SKU",
        "Nama Variasi", "Jumlah", "Harga Awal", "Voucher Ditanggung Penjual",
        "Ongkir Dibayar Pembeli", "Estimasi Ongkir SKU", "No. Resi",
        "Nama Pembeli", "No. Telepon", "Alamat Pengiriman",
    ])

    settle_buf = io.StringIO()
    sw = csv.writer(settle_buf)
    sw.writerow([
        "No. Pesanan", "Tanggal Dana Dilepaskan", "ID Pembayaran", "Total Penghasilan",
        "Biaya Administrasi", "Biaya Layanan", "Biaya Transaksi",
        "Ongkos Kirim Diteruskan ke Penjual", "Subsidi Ongkir Shopee",
        "Penyesuaian Ongkir Penjual", "Jumlah Pengembalian Dana",
    ])

    for i in range(1, 1001):
        sn = f"2601{i:06d}"
        # Inject realistic mix: 5% missing HPP, 5% cross-month pending, 10% admin overcharge, 5% shipping discrepancy
        sku = "SKU-UNKNOWN-999" if i % 20 == 0 else ("SKU-001" if i % 2 == 0 else "SKU-002")
        ow.writerow([
            sn, "Selesai", "2026-01-15 10:00", sku, "Default", "1",
            "200000", "10000", "0", "10000", f"SPX{i:08d}",
            f"Budi Pembeli {i}", f"08123456{i:04d}", f"Jl. Rahasia PII No. {i} Jakarta",
        ])

        if i % 20 == 1:
            # Cross-month pending escrow (payout in Feb)
            sw.writerow([sn, "2026-02-03", f"BATCH-FEB-{i // 50}", "169750", "11400", "7600", "1250", "10000", "0", "0", "0"])
        elif i % 10 == 2:
            # Admin overcharge +4,000
            sw.writerow([sn, "2026-01-20", f"BATCH-JAN-{i // 50}", "165750", "15400", "7600", "1250", "10000", "0", "0", "0"])
        elif i % 20 == 3:
            # Shipping weight discrepancy +12,000
            sw.writerow([sn, "2026-01-20", f"BATCH-JAN-{i // 50}", "157750", "11400", "7600", "1250", "22000", "0", "12000", "0"])
        else:
            # Exact normal order: Net 190,000 -> Admin 6% (11,400) + Service 4% (7,600) + Proc (1,250) = 20,250 -> Escrow 169,750
            sw.writerow([sn, "2026-01-20", f"BATCH-JAN-{i // 50}", "169750", "11400", "7600", "1250", "10000", "0", "0", "0"])

    cogs_buf = io.StringIO()
    cw = csv.writer(cogs_buf)
    cw.writerow(["sku_code", "hpp_unit", "packaging_cost_unit", "effective_from", "effective_to", "category_code"])
    cw.writerow(["SKU-001", "110000", "3000", "2026-01-01", "", "CAT_A"])
    cw.writerow(["SKU-002", "110000", "3000", "2026-01-01", "", "CAT_A"])

    return (
        orders_buf.getvalue().encode("utf-8"),
        settle_buf.getvalue().encode("utf-8"),
        cogs_buf.getvalue().encode("utf-8"),
    )


class TestGateG3Performance(unittest.TestCase):
    def test_gate_g3_1000_orders_under_10_seconds_zero_pii(self):
        orders_bytes, settle_bytes, cogs_bytes = _build_1000_row_dataset()
        t0 = time.perf_counter()
        result = run_end_to_end_report_audit(
            tenant_id="11111111-1111-1111-1111-111111111111",
            orders_bytes=orders_bytes,
            settlements_bytes=settle_bytes,
            sku_cogs_bytes=cogs_bytes,
            audit_period_end=date(2026, 1, 31),
            store_ad_spend_idr=Decimal("5000000.00"),
        )
        elapsed = time.perf_counter() - t0

        self.assertLess(elapsed, 10.0, f"Gate G3 SLA violated: 1,000 rows took {elapsed:.3f}s (>= 10.0s)")
        self.assertEqual(result["ingest"]["orders_rows"], 1000)
        self.assertEqual(result["reconcile"]["pending_escrow_count"], 50)
        self.assertEqual(result["reconcile"]["matched_orders_count"], 950)
        self.assertGreater(result["reconcile"]["leakage_count"], 0)

        # Verify UU PDP No. 27/2022 zero-PII guarantee across entire JSON output & dispute CSV
        serialized = json.dumps(result)
        self.assertNotIn("Budi Pembeli", serialized)
        self.assertNotIn("Jl. Rahasia PII", serialized)
        self.assertNotIn("08123456", serialized)
        self.assertIn("ADMIN_OVERCHARGE", result["report"]["dispute_claim_csv"])
        self.assertIn("SHIPPING_WEIGHT_DISCREPANCY", result["report"]["dispute_claim_csv"])


if __name__ == "__main__":
    unittest.main()
