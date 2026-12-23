# Kontribusi — Verity Business Intelligence

Perangkat lunak ini **proprietary** (lihat `LICENSE`, Copyright (c) 2026
StrategyG, semua hak dilindungi). Ketersediaan repositori tidak
memberikan lisensi, hak, atau izin penggunaan, penyalinan, modifikasi,
atau distribusi apa pun. Ini **bukan** proyek open source.

## Siapa yang boleh berkontribusi

Hanya pihak yang memiliki izin tertulis sebelumnya dari StrategyG
(misalnya dalam perjanjian lisensi/pilot/kontrak kerja). Kontribusi
tanpa izin tersebut tidak diterima dan tidak menimbulkan hak apa pun.

## Aturan bagi kontributor berizin

1. Kerja lewat branch + pull request; jangan push langsung ke `main`,
   jangan merge/deploy tanpa persetujuan eksplisit pemilik.
2. Jangan commit rahasia: `.env`, API key, token, password, data tenant,
   atau PII. Gunakan `.env.example` (placeholder saja) sebagai acuan nama
   variabel.
3. Loloskan gate CI yang berlaku (`.github/workflows/ci.yml`): zero-float,
   secret scan, unit test, migrasi/RLS PostgreSQL, matriks MCP, Docker.
   Perintah lokal dasar ada di `README.md`.
4. Jangan mengubah lisensi, klaim status (pilot-ready vs
   production-ready), atau batas keamanan (auth fail-closed, isolasi
   tenant/RLS, scrub PII, retensi ≤90 hari) tanpa keputusan tertulis
   pemilik.
5. Laporkan kerentanan secara privat sesuai `SECURITY.md`, bukan issue
   publik.
