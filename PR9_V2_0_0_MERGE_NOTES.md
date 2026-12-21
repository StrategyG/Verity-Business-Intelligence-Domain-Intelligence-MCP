# PR #9 — Verity BI v2.0.0 Additive Enterprise OS Overlay (di atas `v0.10.0`)

Paket overlay ini dirancang **100% aditif** agar tidak menimpa peningkatan `v0.10.0` (PR #1–#8: lisensi Proprietary, *single-source versioning* `verity.__version__`, threadpool performa, kontrak P0 Finance/Inventory, dan Gateway MCP modern).

## Yang Ditambahkan
- **Compliance & Penalty Guard — pustaka domain, calon MCP #4 (Advisory-Only), belum MCP server:** `src/verity_compliance/` + migrasi `0006` + `15 CTC`
- **Lead & B2B Counterparty Risk — pustaka domain, calon MCP #5 (Advisory-Only), belum MCP server:** `src/verity_lead_risk/` + migrasi `0007` + `15 LTC`
- **Marketing Profit & Ad-Spend Auditor — pustaka domain, calon MCP #6, belum MCP server:** `src/verity_marketing/` + migrasi `0009` + `15 M6TC`
- **Swarm & Self-Healing — pustaka domain/platform (14 agen/44 tool unik katalog domain; kini MCP server nyata port 8070, katalog adalah registri allowlist bukan agen otonom):** `src/verity_swarm/` + migrasi `0008`–`0009` + `12 STC` + `8 V2TC`
- **Skrip Operasional:** `scripts/check_zero_float_v20.py`, `scripts/backup_postgres.sh`, `scripts/restore_postgres.sh`

## Checklist Final Sebelum Merge PR #9
1. Jalankan `python3 scripts/check_zero_float_v20.py` (0 pelanggaran float).
2. Jalankan `PYTHONPATH=src python3 -m unittest discover -s tests -q` (seluruh tes `v0.10.0` + 65 Golden TC `v2.0.0` lulus).
3. Opsional untuk rilis tag `v2.0.0`: ubah `__version__ = "2.0.0"` di `src/verity/__init__.py` dan tambahkan mount migrasi `0006`–`0009` pada `docker-compose.yml`.

## Catatan integrasi (audit PR #9)
- Terverifikasi aditif murni: 0 tabrakan file dengan v0.10.0.
- 65 golden test baru lulus; migrasi 0001–0009 terpasang bersih di
  PostgreSQL 16.2 lokal (49 tabel, 42 RLS+policy; ekstensi contrib
  dilewati di PG embedded, `gen_random_uuid` inti).
- `__version__` paket baru mengimpor sumber tunggal `verity.__version__`
  (tetap 0.10.0; bump 2.0.0 adalah keputusan rilis terpisah pemilik).
- Restore wajib `RESTORE_CONFIRM=yes` (menimpa database target).
