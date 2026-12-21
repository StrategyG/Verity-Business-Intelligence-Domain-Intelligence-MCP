# Verity Dot-OS + Reverse-MCP — Catatan Integrasi Overlay v2.1

Overlay ini diintegrasikan di atas `main` v2.0.0 (`d26aef3`, migrasi
0001–0011) pada branch `feat/dot-os-reverse-mcp`. Ini BUKAN klaim
production-ready dan tidak menaikkan versi paket; versi tunggal tetap
`verity.__version__`.

## Audit tabrakan/duplikasi (fakta dari kode)

| Komponen zip | Fakta existing | Keputusan |
|---|---|---|
| Dot gateway 3 tool (pulse/queue/what-if) | Executive Gateway 8030 sudah mengekspos pulse/queue dari audit persisten pilar; zip memakai snapshot suntikan pemanggil | Pulse/queue legacy saja; server Dot-OS hanya what-if briefing dari baseline eksplisit |
| `api/remote_mcp` handler JSON-RPC manual | Server FastMCP existing satu kontrak; draf zip membiarkan initialize/tools/list tanpa auth | Legacy terdokumentasi, dikoreksi auth 401 sebelum lifecycle; jalur utama FastMCP 8080 |
| `mcp6/marketing_engine` | Marketing MCP 8060 (3 tool, laporan persisten) | Pustaka/golden-test legacy, tidak diekspos ulang |
| `platform/self_healing` (recovery/canary/benchmark/ingest) | Swarm MCP 8070 (17 tool, state persisten) + tabel 0009 | Pustaka/golden-test legacy, tidak diekspos ulang |
| `agents/registry_v2` | 14 agen sama namanya; zip 35 nama konseptual unik/44 penugasan, katalog swarm kanonis 44 tool unik/44 penugasan | Legacy; katalog swarm yang kanonis |
| Migrasi 0012 draf | Mendefinisikan ulang 5 tabel 0009 berskema beda; gagal di PostgreSQL nyata (`column canonical_incident_key does not exist`) | Ditulis ulang: hanya tabel baru trust + registry; view membaca kolom 0009 |
| HardCapUsageMeter/TransportHeaderAuth | Metering bersama 0011 + ProductionGuard; authenticator bersama | Legacy pustaka; server memakai kontrak bersama |

## Satu server baru: Dot-OS MCP port 8080

`verity-dot-os-mcp` / `python -m verity_dot_os.mcp_server.server`
(`VERITY_PILLAR=dot_os`, `VERITY_DOT_OS_MCP_PORT`, default 8080,
bind 127.0.0.1, streamable-http+stdio+sse, auth header authenticator
bersama, 401 sebelum initialize, ProductionGuard, threadpool).
9 tool kemampuan baru: `get_dot_os_capability_map`,
`run_dot_what_if_briefing`, `evaluate_reverse_mcp_trigger`,
`approve_reverse_mcp_hitl`, `list_reverse_mcp_alerts`,
`verify_reverse_mcp_webhook_signature`,
`verify_b2b_counterparty_trust`, `evaluate_mcp_registry_certification`,
`list_mcp_registry_certifications`. Schema tanpa PII/rahasia; nilai
uang/rasio string desimal presisi (float ditolak).

State trigger/HITL/trust/sertifikasi persisten tenant-scoped (berkas
namespace `dot_os`, atau PostgreSQL RLS bila `DATABASE_URL` terisi
dengan baris ternormalisasi ke tabel 0012+0013 dalam transaksi sama).
Fencing token acak 62-bit sekali pakai; trigger idempotent per
`idempotency_key`; cooldown + batas alert per tenant.

## Batas jujur

- Reverse-MCP hanya menghasilkan trigger/alert persisten + tiket HITL.
  Pengiriman keluar email/WhatsApp/webhook TIDAK dilakukan server;
  payload bertanda tangan HMAC-SHA256 (anti-replay 300 detik, bila
  `VERITY_REVERSE_MCP_WEBHOOK_SECRET` dikonfigurasi) diserahkan ke
  pemanggil. `APP_ENV=production` fail-closed: secret wajib dan API
  key demo/dev ditolak.
- Sertifikasi registry 5 gerbang adalah atestasi mandiri boolean
  pengirim, bukan audit independen; bagi hasil 70/30 adalah konstanta
  terkunci, bukan bukti pembayaran.
- Skor trust B2B adalah heuristik deterministik dari rasio pemanggil
  atas `counterparty_hash`; bukan verifikasi silang antar-tenant nyata
  dan pajak/kredit tetap advisory-only.
- What-if memakai baseline pemanggil; tidak ada snapshot bisnis tenant
  yang dikarang.
