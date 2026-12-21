# Bukti kesiapan pilot — 22 Des 2026 (v2.1.0, main 42595d5)

Dijalankan di branch `feat/pilot-production-readiness`, port uji terisolasi
18900–18980, tenant sintetis, server 8791 tidak disentuh (healthz tetap
`marketplace 2.1.0` sesudahnya). Ulangi: `python scripts/pilot_readiness_check.py`.

## 1. Pilot deploy lokal 9 server — PASS
Konfigurasi production-like (`APP_ENV=production`, webhook secret sintetis
wajib fail-closed Dot-OS). Tiap server: healthz ok versi 2.1.0,
initialize tanpa auth 401, key salah 401, auth benar 200, tools/list
marketplace 4, finance 4, inventory 4, gateway 3, compliance 3,
lead_risk 3, marketing 3, swarm 17, dot_os 9. Semua dimatikan bersih.

## 2. Validasi ekspor sintetis end-to-end — PASS
- Marketplace 2.000 orders + 2.000 settlements + cogs: ingest INGESTED,
  reconcile matched 2.000, leakage Rp320.000,00 (= 20 order pola golden
  ORD-002 × Rp16.000 hitung independen), omzet Rp380.000.000,00,
  net profit Rp113.420.000,00 (= 2.000×Rp56.750 − 20×Rp4.000), report
  evidence hash 64 hex. Tenant B ditolak membaca run A.
- Finance + Inventory ingest/reconcile pola golden; Gateway pulse
  COMPLETE: marketplace Rp320.000 + finance Rp3.500.000 + inventory
  Rp500.000 = Rp4.320.000,00.
- Overlay: Compliance exposure Rp2.800.000,00 advisory-only; Lead Risk
  APPROVE_ADVISORY; Marketing kosong waste Rp0,00 jujur; Swarm 14 agen /
  44 tool unik; Dot-OS trigger `NOT_SENT_PERSISTENT_ONLY`.

## 3. Drill backup/restore PostgreSQL — PASS
Cluster sementara PostgreSQL 16 port terisolasi: migrasi 0001–0013
berurutan bersih, 60 tabel, 101 baris tenant (1 seed + 100 penanda).
`scripts/backup_postgres.sh` jalur langsung `DATABASE_URL` (pg_dump+gzip+
sha256). Restore tanpa `RESTORE_CONFIRM=yes` exit 2; dengan konfirmasi
ke database baru: checksum OK, sesudah restore 101 baris + 60 tabel.
Cluster dimatikan dan dihapus.

## 4. Runbook — `docs/PRODUCTION_RUNBOOK.md`
Deploy compose/env wajib, migrasi, backup/restore, rotasi key,
monitoring, insiden, checklist go-live jujur.

## 5. Jalur key tunnel satu perintah — uji kering PASS (gagal jelas)
`run-verity-tunnel.sh` tanpa `control-plane.key`: server 8791 terdeteksi
sudah jalan (tidak dimatikan), lalu
`BLOCKED: ~/.config/verity-tunnel/control-plane.key belum ada/kosong`,
exit 1. Tidak ada API key dibuat/disalin. Sesudah key dipasang pemilik
akun lewat jalur aman, satu perintah yang sama menjalankan tunnel-client
(health 127.0.0.1:18081).

## Sisa persis menuju production-ready
Restricted API key + tunnel + konektor ChatGPT terbukti (pemilik akun);
build image Docker di mesin ber-daemon; deploy infrastruktur produksi;
pilot tenant nyata berbayar + ekspor nyata; tools/call klien login model.
