# Perjanjian Pemrosesan Data (DPA) Pilot — Verity Business Intelligence

> **DRAF — wajib ditinjau penasihat hukum sebelum ditandatangani.**
> Dokumen ini bukan nasihat hukum dan bukan klaim kepatuhan UU PDP yang
> sudah tersertifikasi. Isi [dalam kurung] dilengkapi para pihak.

## 1. Para pihak dan peran

- **Pengendali Data Pribadi**: [nama seller/badan usaha], pemilik data
  ekspor toko yang diserahkan untuk audit.
- **Prosesor Data Pribadi**: [nama operator Verity], yang memproses data
  semata-mata atas instruksi Pengendali untuk tujuan pada Pasal 2.
- Acuan: UU No. 27 Tahun 2022 tentang Pelindungan Data Pribadi (UU PDP).

## 2. Tujuan dan ruang lingkup pemrosesan

Audit satu kali (pilot Gelombang 0): rekonsiliasi dana dilepaskan platform
per pesanan terhadap aturan fee/ongkir, perhitungan laba per SKU, dan
penyusunan berkas bukti sengketa. Prosesor tidak mengajukan klaim ke
platform, tidak mengambil keputusan otomatis berdampak hukum bagi subjek
data, dan tidak memakai data untuk tujuan lain — termasuk tidak untuk
benchmark lintas seller, pelatihan model, atau pemasaran.

## 3. Kategori data dan minimisasi

Data yang diminta hanya: ekspor pesanan, laporan penghasilan/settlement,
dan HPP per SKU periode [30 hari]. Menghapus kolom data pembeli (nama,
telepon, alamat, username) adalah **prasyarat penyerahan berkas**, bukan
anjuran: untuk pilot data nyata operator wajib menjalankan mode ketat
`VERITY_STRICT_PII=1`, yang menolak ingest dataset yang masih memuat
kolom PII pembeli (pesan penolakan menyebut nama kolom saja, tanpa nilai;
dataset ditolak tidak disimpan). Di luar mode ketat (mis. dataset
sintetis/uji), sistem membuang kolom tersebut saat parsing, mencatat
`pii_columns_dropped`/`pii_warning`, dan mengosongkan nomor resi sebelum
penyimpanan; yang disimpan adalah baris canonical hasil parse,
bukan berkas mentah. Nomor rekening/NPWP/izin penuh tidak diterima — hanya
4 digit terakhir bila relevan. Data bisnis canonical (nomor pesanan, SKU,
nominal) tetap diperlakukan sebagai data sensitif.

## 4. Keamanan pemrosesan

- Autentikasi header per tenant; kredensial tidak masuk konteks LLM dan
  tidak disimpan di disk data.
- Isolasi tenant: direktori bernama hash SHA-256 tenant (izin 0700/0600)
  pada store berkas; Row Level Security pada PostgreSQL.
- Log operasional tanpa PII (tenant ter-hash); rate limit dan metering
  per tenant.
- Akses operator terbatas pada kebutuhan audit pilot.

## 5. Subprosesor (dinyatakan jujur)

Audit pilot dapat dijalankan lewat antarmuka ChatGPT dengan Secure MCP
Tunnel: dataset yang diunggah Pengendali/operator melalui percakapan
ChatGPT melewati layanan OpenAI sebagai subprosesor, dan perintah tool
melewati tunnel OpenAI menuju server Verity. Isi dataset tidak dikirim ke
pihak lain. Pengendali dapat meminta jalur tanpa ChatGPT (klien MCP lokal:
Gemini CLI/OpenCode/stdio) sebelum dataset diserahkan; pilihan dicatat
tertulis. Daftar subprosesor lain: [hosting/penyimpanan, bila ada].

## 6. Retensi dan penghapusan (kontrol sistem)

- Retensi maksimum **90 hari** sejak ingest/audit run, atau lebih pendek
  bila disepakati: [__ hari]. Plafon 90 hari ditegakkan kode
  (`VERITY_RETENTION_DAYS`, nilai >90 ditolak).
- Penghapusan dijalankan operator dengan `scripts/retention_purge.py`
  (dry-run lebih dulu, purge nyata wajib konfirmasi eksplisit), bersifat
  tenant-scoped dan idempotent; hash idempotency dataset terhapus ikut
  dilepas.
- Setiap purge dicatat di `purge_log.jsonl` (hash tenant, jumlah berkas,
  waktu — tanpa PII). Prosesor mengonfirmasi penghapusan tertulis kepada
  Pengendali paling lambat [7] hari sesudah purge.
- Pengendali dapat meminta penghapusan lebih awal kapan pun; permintaan
  dipenuhi dengan mekanisme yang sama.
- Jalur PostgreSQL memakai fungsi purge tenant-scoped di database
  (migrasi 0015, plafon 90 hari ditegakkan database) dengan audit purge
  append-only tanpa PII. Backup mengikuti retensi yang sama: rotasi
  otomatis menghapus backup lebih tua dari retensi (plafon 90 hari).
- Batas jujur: purge terjadwal di dalam aplikasi belum berjalan —
  selama pilot, purge adalah tindakan operator terjadwal (cron) yang
  dicatat, bukan proses latar otomatis.

## 7. Hak subjek data

Pengendali adalah titik kontak subjek data. Prosesor membantu Pengendali
memenuhi hak akses, perbaikan, penghapusan, dan penarikan persetujuan
sejauh data berada di sistem Verity, dalam [14] hari sejak permintaan
tertulis Pengendali.

## 8. Insiden keamanan

Prosesor memberitahu Pengendali tanpa penundaan tidak wajar, paling lambat
[72 jam] sejak mengetahui dugaan kebocoran/akses tidak sah atas data
Pengendali, beserta langkah mitigasi (termasuk rotasi key tenant).
Kewajiban pemberitahuan kepada lembaga/subjek data mengikuti UU PDP dan
menjadi tanggung jawab Pengendali dengan bantuan Prosesor.

## 9. Akhir perjanjian

Sesudah audit selesai dan retensi berakhir (atau atas permintaan
Pengendali), seluruh dataset dan audit run Pengendali dihapus sesuai
Pasal 6 dan dikonfirmasi tertulis. Laporan audit yang sudah diserahkan
menjadi milik Pengendali.

| | Pengendali | Prosesor |
|---|---|---|
| Nama | [ ] | [ ] |
| Jabatan | [ ] | [ ] |
| Tanda tangan & tanggal | [ ] | [ ] |
