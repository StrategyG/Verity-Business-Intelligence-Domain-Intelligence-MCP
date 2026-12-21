# Changelog

Semua perubahan penting Verity Business Intelligence — Domain Intelligence MCP
dicatat di berkas ini. Versi di sini adalah versi paket terpadu, satu sumber
kebenaran di `verity.__version__` (dibaca `pyproject.toml` sebagai versi
dinamis); angka komponen historis adalah penanda rilis lama.

## Belum dirilis

- Lisensi proprietary StrategyG (file `LICENSE`); versioning satu sumber
  (`verity.__version__`); artefak deploy Docker menjalankan MCP tiga pilar
  via `VERITY_PILLAR` + healthcheck (REST lama via profile `rest`).
- Executive Gateway menjadi MCP modern setara tiga pilar (FastMCP
  streamable-http/stdio port 8030, auth header yang sama, ProductionGuard):
  briefing read-only dari audit run persisten Marketplace/Finance/Inventory
  tenant, status PARTIAL/EMPTY jujur per pilar dengan provenance; jalur
  JSON-RPC manual lama dipertahankan sebagai legacy terdokumentasi.

## v0.9.0 — 2026-12-21

Hardening P0 pilar Marketplace (PR #1, ter-merge ke `main` sebagai `10ce705`).
Finance, Inventory, dan Executive Gateway tidak berubah pada rilis ini.

### Keamanan
- Auth Marketplace MCP dari header `Authorization: Bearer <key>` atau
  `X-API-Key` (HTTP) / env `VERITY_STDIO_API_KEY` (stdio). `api_key` dan
  `file_uri` dihapus dari schema tool; fallback demo/dev dihapus — tanpa auth
  valid semua request ditolak dan server menolak start tanpa kredensial.
- CI: job bootstrap yang meng-unpack bundle base64 lalu push ke `main`
  dihapus; `permissions` dikunci `contents: read`; checkout CI menguji
  head PR (`pull_request.head.sha`), bukan `main`.

### Diubah
- Transport Marketplace resmi `streamable-http` (selain `stdio`; `sse`
  dipertahankan), bind default `127.0.0.1`.
- Ingest `file_content_base64` + `filename` (`.csv`/`.xlsx`, maks 10 MiB
  terdekode) untuk `orders`/`settlements`/`sku_cogs` dengan validasi
  report_type dan periode tercatat.
- Dependensi `mcp` dipin `>=1.30,<2`.

### Ditambah
- Persistensi lokal tenant-scoped di `VERITY_DATA_DIR` (default
  `.verity_data/`, izin 0700/0600): baris canonical terscrub PII, tahan
  restart, ingest ulang idempotent.
- Kontrak hasil yang jujur: `rows_quarantined`/`schema_warnings`
  null-unknown, ad spend terekspos, completeness gate, provenance, dan
  label definisi profit.
- Uji P0 Marketplace (`tests/test_marketplace_p0.py`).

### Verifikasi
- Lokal: pytest 79 passed, 3 skipped dari 82 collected; `unittest discover`
  82 ran OK (3 skipped); zero-float linter 0 pelanggaran pada 27 berkas.
- CI GitHub 3/3 success di head PR dan di merge commit: unit-and-gate-g1-g3
  (Python 3.11 dan 3.12) dan gate-g2-live-postgres-rls (PostgreSQL 16).

### Batasan yang diketahui
- Jalur PostgreSQL produksi dan rotasi/revokasi key serta OAuth belum ada.
- Plugin ChatGPT Verity tetap skill-only sampai tunnel/remote MCP terdaftar.

## v0.8.0 — 2026-12-21

Tri-Pilar terpadu: Marketplace, Finance MCP v0.2.0, Inventory MCP v0.1.0,
dan Unified Executive Gateway v0.2 (commit `e4a8975`).
