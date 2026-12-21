# Verity Reverse-MCP — Spesifikasi Terintegrasi (Dot-OS 8080)

Reverse-MCP mengevaluasi pemicu deterministik dan menghasilkan
trigger/alert persisten + tiket HITL. **Tidak ada pengiriman keluar**
(email/WhatsApp/webhook) yang dilakukan server; itu batas eksplisit,
bukan pekerjaan yang tertunda diam-diam.

## Alur

1. `evaluate_reverse_mcp_trigger` — 5 kode pemicu
   (`TRIG_STOCKOUT_AD_BURN`, `TRIG_ESCROW_SLA_CRITICAL`,
   `TRIG_DUPLICATE_INVOICE`, `TRIG_RTO_SLA_BREACH`,
   `TRIG_SCHEMA_DRIFT_CANARY`), ambang dampak/SLA Decimal string,
   deduplikasi `canonical_incident_key`, cooldown anti-spam, batas
   alert per tenant (`VERITY_DOT_OS_MAX_ALERTS_PER_TENANT`, default 20),
   EvidenceGuardV2 atas pesan (deviasi Rp0, PII ditolak/fallback),
   disclaimer advisory-only untuk domain pajak/kredit/compliance.
   Hasil: `delivery_status=NOT_SENT_PERSISTENT_ONLY`, payload +
   header tanda tangan HMAC-SHA256 bila
   `VERITY_REVERSE_MCP_WEBHOOK_SECRET` dikonfigurasi.
2. `approve_reverse_mcp_hitl` — keputusan APPROVED/REJECTED dengan
   `fencing_token` acak 62-bit sekali pakai; token bekas/salah tenant
   ditolak. State tahan restart (berkas/PostgreSQL tenant-scoped).
3. `list_reverse_mcp_alerts` — alert persisten tenant pemanggil saja.
4. `verify_reverse_mcp_webhook_signature` — verifikasi HMAC atas byte
   payload persis + anti-replay 300 detik.

Idempotency: `idempotency_key` yang sama mengembalikan hasil dispatch
yang sama tanpa alert baru. Argumen berisi kunci rahasia
(api_key/password/secret/dll, rekursif) ditolak.

## Persistensi PostgreSQL (migrasi 0013)

`reverse_mcp_trigger_rules` (RLS tenant) dan
`reverse_mcp_dispatch_logs` append-only: transisi HITL adalah baris
baru, UPDATE/DELETE dicabut dari `verity_app_user`, status kini =
baris terakhir per insiden (`v_reverse_mcp_active_alerts`,
security_invoker + filter tenant). Sinkronisasi state server ke tabel
ini idempotent dalam transaksi state yang sama bila `DATABASE_URL`
terisi dan tenant UUID terdaftar; migrasi 0012+0013 harus sudah
diterapkan operator.

## Keamanan

Auth header authenticator bersama (401 sebelum initialize),
ProductionGuard (rate limit/konkurensi/log tanpa PII), origin/body
limit pada handler legacy, secret-arg block, dan fail-closed produksi
(`APP_ENV=production`: secret webhook wajib, key demo/dev ditolak).
Tidak ada kredensial hardcode; secret hanya dari env operator.
