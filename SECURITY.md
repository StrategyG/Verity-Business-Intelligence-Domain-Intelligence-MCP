# Keamanan — Verity Business Intelligence

Lisensi: proprietary (lihat `LICENSE`). Dokumen ini tidak memberikan hak
penggunaan apa pun atas perangkat lunak.

## Melaporkan kerentanan

- Laporkan secara privat ke pemilik repositori (StrategyG) melalui kanal
  kontak yang disepakati dalam perjanjian lisensi/pilot. Jangan membuka
  issue publik berisi detail eksploitasi, kredensial, atau data tenant.
- Sertakan: komponen/versi terdampak, langkah reproduksi tanpa data nyata,
  dampak yang diamati, dan saran mitigasi bila ada.
- Jangan menguji terhadap sistem/data tenant lain, jangan mengakses data
  di luar tenant sendiri, dan jangan melakukan pengujian yang mengganggu
  layanan (DoS, spam, brute-force) tanpa izin tertulis sebelumnya.

## Praktik operator (ringkas)

- API key tenant entropi tinggi hanya lewat env/secret store operator;
  jangan commit `.env`, jangan menempel key di chat/log/tiket.
- Server bind `127.0.0.1` secara default; ekspos keluar hanya lewat
  reverse proxy TLS atau Secure MCP Tunnel yang terautentikasi.
- Rotasi key dan webhook secret mengikuti `docs/PRODUCTION_RUNBOOK.md`
  (bagian "Rotasi key"); dugaan kebocoran key = rotasi segera.
- Mode ketat PII (`VERITY_STRICT_PII=1`) wajib untuk pilot data nyata;
  retensi maksimum 90 hari (lihat `docs/DPA-PILOT.md`).
- Backup terenkripsi/terbatas akses + drill restore berkala; restore
  menimpa database wajib konfirmasi eksplisit (`RESTORE_CONFIRM=yes`).

## Status

Pilot-ready, belum production-ready. Checklist go-live dan batas yang
belum terverifikasi ada di `docs/PRODUCTION_RUNBOOK.md`.
