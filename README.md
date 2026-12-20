# Verity Business Intelligence — Domain Intelligence MCP (v0.7.0)

Deterministic-first, risk-hardened Business Intelligence MCP ecosystem built for Indonesian UMKM, multi-branch retail, digital agencies, and B2B distributors.

## Ecosystem Modules

### 1. MCP #1 — Marketplace Profit & Leakage Auditor (`verity`, v0.6.1)
- Deterministic Shopee ID order, escrow settlement, HPP/COGS, and fee-rule reconciliation (`Decimal` Zero-Float arithmetic).
- 20 Golden Test Cases + Gate G3 1,000-order benchmark (<10s SLA, 0 PII leaks) + `EvidenceGuardV2` anti-hallucination guard.
- CLI entrypoint: `verity-mcp`

### 2. MCP #2 — Verity Finance MCP (`verity_finance`, v0.2.0)
- Downstream partner to MCP #1: reconciles Released Escrow Settlement Batches, QRIS/POS/Payment Gateway settlements, and AP/AR invoices against BCA KlikBisnis, Mandiri Kopra, and BRI CMS bank mutations.
- **6 Canonical Findings**: `DUPLICATE_SUPPLIER_PAYMENT`, `MDR_FEE_OVERCHARGE`, `UNRECONCILED_INFLOW_GAP`, `UNAUTHORIZED_OUTFLOW_SPIKE`, `RECURRING_LEAK_SUBSCRIPTION`, `OVERDUE_AR_TRAP` (plus `IN_TRANSIT_SETTLEMENT` weekend cut-off handling).
- **4 FastMCP Tools**: `ingest_finance_statement`, `reconcile_cash_and_invoices`, `analyze_cashflow_and_anomalies`, `generate_finance_audit_pack`.
- **Shared Core Engine #5**: Pay-Per-Call usage metering with 500 free calls + Rupiah hard cap (`api_usage_meters`) and multi-tenant branding (`whitelabel_configs`).
- **UU PDP No. 27/2022 Compliance**: In-memory `account_last4` masking, NIK/Phone/Email regex redaction, zero raw disk persistence, and append-only `finance_findings`.
- CLI entrypoint: `verity-finance-mcp`

### 3. Interactive Cost-of-Error & ROI Calculator
- `tools/Verity_Kalkulator_Harga_Kesalahan_ROI.html`: Standalone interactive calculator enforcing the Verity value-metric pricing rule ($P \le 10\%\text{–}15\% \times V$) for both MCP #1 and MCP #2.

## Verification & Quality Gates (CI)
```bash
# 1. Zero-Float AST Linter (MCP #1 + MCP #2)
python3 scripts/check_zero_float.py

# 2. Full Unit & Golden Test Suite (MCP #1 + MCP #2)
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
PostgreSQL 16 Gate G2 live RLS penetration tests (`tests/test_live_postgres_rls.py` & `tests/test_live_postgres_finance_rls.py`) run automatically in GitHub Actions against `postgres:16-alpine` with `0001`, `0002`, and `0003_finance_mcp_schema_and_rls.sql`.
