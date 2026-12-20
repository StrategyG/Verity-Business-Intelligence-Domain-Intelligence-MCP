# Verity Business Intelligence — Domain Intelligence MCP (`v0.6.0`)

> *"Kita tidak menjual konektor AI. Kita menjual kepastian proses bisnis."*

**Verity Business Intelligence** adalah infrastruktur **Marketplace Profit & Leakage Auditor** berbasis **Model Context Protocol (MCP)** dan mesin aturan **deterministik murni (`Decimal`, Zero-Float)** untuk penjual Shopee Indonesia. Dirancang selaras dengan **Blueprint PRD v1.2** dan **Technical Design Doc (TDD) v0.2 (Risk-Hardened)**.

## Arsitektur & Jaminan Teknis (v0.6.0)
- **Zero-Float Arithmetic (`scripts/check_zero_float.py`):** Seluruh komputasi finansial di `src/verity/domain/` wajib menggunakan `decimal.Decimal` (`prec=28, ROUND_HALF_UP`) dan lolos static AST linter.
- **Anti SQL Fan-Out & Fee Cap Shopee:** Pre-agregasi level `order_sn` sebelum rekonsiliasi escrow, mendukung aturan tarif berversi (`seller_tier`, `category_code`, `effective_from/to`) serta batas atas (*fee cap*) komisi & layanan XTRA.
- **Privasi UU PDP No. 27/2022:** Pemrosesan streaming *in-memory* tanpa menyimpan berkas mentah CSV/XLSX ke disk (`pii_scrubber.py`), deduplikasi berbasis hash SHA-256.
- **Smart Multi-Sheet `.xlsx` Detector (`csv_parser.py`):** Memindai seluruh sheet dan mendeteksi baris header aktual (hingga baris ke-25) pada ekspor asli Shopee Seller Centre.
- **Multi-Tenant PostgreSQL 16 RLS (`alembic/versions/`):** Isolasi tenant `PERMISSIVE` + `WITH CHECK` (`NOBYPASSRLS`), `audit_logs` *append-only* (`REVOKE UPDATE/DELETE`), serta `job_leases` berbasis `RETURNING fencing_token`.
- **Anti-Halusinasi AI (`EvidenceGuardV2` + `prompt_templates.py`):** LLM bersifat *strictly read-only* terhadap `executive_metrics_locked` dengan verifikasi numerik `Decimal` eksak dan *deterministic fallback* otomatis.
- **Async MCP Server (`verity-mcp`):** 4 tool MCP terautentikasi `api_key` (`ingest_marketplace_report`, `reconcile_settlement_and_fees`, `calculate_sku_profit_and_margin`, `generate_audit_leakage_report`) mendukung transport `stdio` dan `sse`.

## Status Release Gates (G0–G4)
| Gate | Cakupan | Status |
| :--- | :--- | :--- |
| **G0** | Schema & Contract Freeze (`shopee_id_v1.yaml`, `shopee_id_2026_12.yaml`, DDL RLS) | Terverifikasi |
| **G1** | 20/20 Golden Test Cases + Zero-Float AST Linter (deviasi Rp0,00) | Terverifikasi |
| **G2** | Multi-Tenant RLS Penetration Test + UU PDP Zero-PII + `EvidenceGuardV2` | Terverifikasi (CI PostgreSQL 16) |
| **G3** | Pilot Dry-Run 1.000 baris transaksi `< 10 detik` (`test_gate_g3_performance.py`) | Terverifikasi |
| **G4** | Pilot Deployment (3–5 Seller Shopee + DPA Ringkas UU PDP) | Siap Eksekusi |

## Quickstart
```bash
# 1. Instalasi lokal (Python 3.11+)
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"

# 2. Jalankan Zero-Float AST Linter & seluruh automated tests (TC-01 s.d. TC-37 + Gate G3)
python3 scripts/check_zero_float.py
PYTHONPATH=src python3 -m unittest discover -s tests -v

# 3. Jalankan PostgreSQL 16 (auto-init RLS + dev seed) + FastAPI + Web UI
docker compose up --build
# Web UI: http://localhost:8000
# API Key Demo: verity_dev_demo_key_change_in_prod

# 4. Jalankan MCP Server (stdio / sse)
verity-mcp --transport stdio
```

## Konfigurasi MCP Client (Claude Desktop / Cursor / Gemini CLI)
```json
{
  "mcpServers": {
    "verity-bi": {
      "command": "verity-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "VERITY_DEMO_API_KEY": "verity_dev_demo_key_change_in_prod",
        "VERITY_DEMO_TENANT_ID": "11111111-1111-1111-1111-111111111111"
      }
    }
  }
}
```
