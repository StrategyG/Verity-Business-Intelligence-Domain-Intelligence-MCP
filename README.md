# Verity Business Intelligence — Domain Intelligence MCP Ecosystem (`v0.8.0`)

Ekosistem Tri-Pilar **Model Context Protocol (MCP)** deterministik + **Unified Executive Briefing Gateway v0.2** berbasis Python 3.11+ & PostgreSQL 16 (`PERMISSIVE` RLS + `WITH CHECK` + `NOBYPASSRLS` + `security_invoker = true`).

## Arsitektur Tri-Pilar + Executive Gateway

| Komponen | Paket | Versi | Migrasi SQL | Cakupan Utama |
| :--- | :--- | :--- | :--- | :--- |
| **MCP #1 — Marketplace** | `src/verity/` | `v0.6.1` | `0001`, `0002` | Audit profit, settlement Shopee ID, fee cap, HPP, 20 Golden Cases (`TC-01`–`TC-20`), Gate G3 1.000 order |
| **MCP #2 — Finance** | `src/verity_finance/` | `v0.2.0` | `0003` | Rekonsiliasi kas bank/QRIS/AP/AR, 4 FastMCP tools, append-only `finance_findings`, 15 FTC (`FTC-01`–`FTC-15`) |
| **MCP #3 — Inventory** | `src/verity_inventory/` | `v0.1.0` | `0004` | Kartu stok, RTO >T+3, klaim kurir, BOM explosion, UoM, In-Transit, Dead Stock & Stockout, 15 ITC (`ITC-01`–`ITC-15`) |
| **Executive Gateway** | `src/verity_gateway/` | `v0.2.0` | `0005` | Single-door read-only JSON-RPC 2.0 (`POST /mcp`), HTTP-header auth, deduplikasi lintas-domain, `v_executive_business_pulse`, 10 GTC (`GTC-01`–`GTC-10`) |

## Standar Keamanan & Deterministik
- **Zero-Float Arithmetic**: `scripts/check_zero_float.py` memverifikasi 27 berkas domain/core lintas MCP #1–#3 & Gateway v0.2 (0 pelanggaran `float`).
- **Live PostgreSQL 16 RLS**: 3 suite uji penetrasi lintas-tenant (`test_live_postgres_rls.py`, `test_live_postgres_finance_rls.py`, `test_live_postgres_inventory_and_gateway_rls.py`).
- **UU PDP No. 27/2022**: Pembersihan PII secara in-memory sebelum penyimpanan.
- **EvidenceGuardV2 & Shared Engine #5**: Kunci metrik deterministik SHA-256 anti-halusinasi + metering pay-per-call hard cap.

## Menjalankan Pengujian Lokal
```bash
python3 scripts/check_zero_float.py
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
