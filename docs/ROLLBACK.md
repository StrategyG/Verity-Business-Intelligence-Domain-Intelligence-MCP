# Rollback — Verity Business Intelligence

Melengkapi `docs/PRODUCTION_RUNBOOK.md` (backup/restore + insiden).
Runbook itu belum memuat prosedur rollback versi aplikasi/migrasi;
dokumen ini menutup celah tersebut. Status tetap pilot-ready, belum
production-ready.

## Prinsip

- Rollback aplikasi dan rollback data adalah dua hal berbeda. Kembalikan
  versi aplikasi dulu; sentuh data hanya bila terbukti rusak/tercemar.
- Jangan pernah mengaktifkan fallback auth/demo saat insiden.
- Catat: versi dari/ke, waktu, pemicu, siapa menyetujui, hasil verifikasi.

## Pemicu rollback

- `GET /healthz` gagal berulang sesudah deploy, lonjakan 5xx, atau
  initialize/tools-list menyimpang dari kontrak (5/5/5/3/4/4/4/17/9).
- Migrasi gagal di tengah, RLS/policy tidak terverifikasi, atau isolasi
  tenant diragukan.
- Dugaan kebocoran key/data (ikuti juga rotasi key di runbook).

## Rollback aplikasi (tanpa menyentuh data)

1. Hentikan penerimaan trafik baru di reverse proxy/tunnel bila ada.
2. Kembalikan image/tag compose ke versi terakhir yang terverifikasi
   (simpan tag versi sebelumnya sebelum setiap deploy; jangan menimpa
   tag yang sedang berjalan).
3. `docker compose --profile postgres up -d` dengan konfigurasi versi
   lama; env rahasia tetap dari secret store operator, tidak diubah
   kecuali memang sumber insiden.
4. Verifikasi: `GET /healthz` tiap pilar, initialize tanpa auth = 401,
   dengan auth = 200, tools/list sesuai kontrak, log JSON tanpa
   key/PII.
5. Buka kembali trafik; pantau 5xx/401/429 minimal satu siklus monitoring.

## Rollback migrasi / data

- Migrasi SQL `alembic/versions/0*.sql` bersifat idempoten dan maju;
  **tidak ada downgrade otomatis yang terverifikasi**. Jangan mengarang
  SQL penurunan di tengah insiden.
- Bila skema/data harus kembali: restore backup terakhir yang checksum-nya
  terverifikasi ke database **baru** (`RESTORE_CONFIRM=yes`, lihat
  runbook), verifikasi jumlah tabel/baris + RLS FORCE, baru alihkan
  `DATABASE_URL`. Database lama dipertahankan untuk forensik sampai
  pemilik memutuskan penghapusan.
- Data yang masuk sesudah titik backup akan hilang pada restore;
  keputusan itu milik pemilik/operator tercatat, bukan otomatis.

## Sesudah rollback

- Tulis catatan insiden: akar masalah, bukti, versi yang dipulihkan,
  data terdampak, tindak lanjut.
- Perbaikan maju hanya lewat branch + PR + gate CI penuh; jangan
  deploy ulang versi gagal dengan tag yang sama.
