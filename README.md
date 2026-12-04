# BiruMart — Secure E-Commerce Application (Kelompok 8)

Aplikasi toko online sederhana untuk tugas mata kuliah keamanan siber/cloud (**Judul 4: Secure E-Commerce Application**), dirancang dengan pendekatan *defense-in-depth* dan *DevSecOps* di Microsoft Azure.

- **Domain Produksi:** `https://birumart-kelompok8.indonesiacentral.cloudapp.azure.com`
- **Repositori:** `https://github.com/IKII-syphon/secure-ecommerce`
- **Region & Resource Group:** Indonesia Central (`rg-ecommerce-prod`)

---

## 1. Arsitektur Azure & Penjelasan Penyimpangan (*Azure for Students*)



Karena keterbatasan kredit **Azure for Students**, arsitektur referensi PaaS penuh (App Service, Azure SQL Database, Azure Front Door/App Gateway WAF, Private Endpoint) disesuaikan menjadi arsitektur **3-Tier VNet dengan 3 VM Ubuntu (`vnet-ecommerce-prod`, `10.10.0.0/16`)** dengan kontrol keamanan setara:

| Komponen Referensi | Implementasi Aktual BiruMart | Alasan & Kontrol Setara |
|---|---|---|
| Azure Front Door / App Gateway WAF | `vm-web-prod` (`snet-web`) — Nginx + **ModSecurity 3 + OWASP CRS 3.3.5** | Hemat biaya; menyediakan TLS 1.2/1.3 (Let's Encrypt), blokir SQLi/XSS/scanner, dan rate limiting per-IP. |
| Azure App Service | `vm-app-prod` (`snet-app`, `10.10.2.4:5000`) — Flask + Gunicorn | Tanpa Public IP; memakai System-Assigned Managed Identity dan diakses hanya dari `snet-web` port 5000. |
| Azure SQL Database | `vm-db-prod` (`snet-database`, `10.10.3.4:5432`) — PostgreSQL 16 | Tanpa Public IP; pemisahan user *least-privilege* `birumart_app` vs `ecom_owner` + cron `pg_dump` harian & uji restore. |
| Key Vault Private Endpoint | Azure Key Vault `kv-ecommerce` + **Service Endpoint `snet-app`** | Hemat biaya; firewall `Selected networks` hanya mengizinkan akses dari `snet-app` dengan role `Key Vault Secrets User`. |
| Penyimpanan Objek | Azure Blob Storage `tbirumartkel8` | Container `product-images` (Blob publik) & `internal-docs` (Privat + User Delegation SAS 5 menit). |
| Monitoring & Alert | `appi-birumart-prod` + `law-birumart-prod` + Defender for Cloud | Pengiriman `AppTraces` & `AppRequests` via HTTPS, Alert Rule login gagal berulang, dan pemantauan Secure Score. |

---

## 2. Data Flow Diagram (DFD) & Trust Boundary

```mermaid
flowchart LR
    U[Pelanggan / Admin<br/>Browser HTTPS] -->|TB1: Internet -> Web Tier<br/>TLS 1.2/1.3| WEB[vm-web-prod<br/>Nginx + ModSecurity WAF<br/>snet-web 10.10.1.0/24]
    MT[Midtrans Sandbox<br/>API & Webhook] -->|TB1: Webhook HTTPS<br/>SHA-512 Signature| WEB
    WEB -->|TB2: Web -> App Tier<br/>HTTP :5000 via NSG| APP[vm-app-prod<br/>Flask + Gunicorn<br/>snet-app 10.10.2.0/24]
    APP -->|TB1: Snap API HTTPS<br/>Basic Auth Server Key| MT
    APP -->|TB3: App -> DB Tier<br/>PostgreSQL :5432 via NSG| DB[(vm-db-prod<br/>PostgreSQL 16<br/>snet-database 10.10.3.0/24)]
    APP -->|TB4: App -> Azure PaaS<br/>IMDS + Service Endpoint| KV[Azure Key Vault<br/>kv-ecommerce]
    APP -->|TB4: Managed Identity<br/>User Delegation SAS| BLOB[Azure Blob Storage<br/>tbirumartkel8]
    APP -->|TB4: Telemetry HTTPS<br/>AppTraces & AppRequests| APPI[Application Insights<br/>appi-birumart-prod]
```

| ID | Batas Kepercayaan (*Trust Boundary*) | Kontrol Keamanan |
|---|---|---|
| **TB1** | Internet Publik ↔ `snet-web` | TLS 1.2/1.3, HSTS, ModSecurity CRS 3.3.5, rate limit IP (20r/s umum, 30r/m login/MFA), verifikasi signature SHA-512 webhook Midtrans. |
| **TB2** | `snet-web` ↔ `snet-app` | NSG hanya mengizinkan TCP `5000` dari `snet-web` ke `10.10.2.4`; `vm-app-prod` tanpa Public IP. |
| **TB3** | `snet-app` ↔ `snet-database` | NSG hanya mengizinkan TCP `5432` dari `snet-app` ke `10.10.3.4`; user `birumart_app` tanpa hak `DROP`/`ALTER`/`DELETE` pada tabel kritis. |
| **TB4** | `snet-app` ↔ Azure PaaS | Autentikasi tanpa password via Managed Identity (IMDS); Key Vault read-only (`Key Vault Secrets User`); container `internal-docs` privat memakai SAS 5 menit. |

---

## 3. Threat Model STRIDE

| Kategori | Ancaman Utama | Mitigasi di BiruMart |
|---|---|---|
| **Spoofing** | Tebak password, pembajakan sesi setelah ganti password, webhook pembayaran palsu. | Password min. 12 karakter (`bcrypt` cost 12); MFA TOTP wajib untuk admin (anti-replay `totp_last_step`); pencabutan sesi via `pw_fingerprint` (PBKDF2); rate limit per-IP & per-email; verifikasi `SHA-512` (`hmac.compare_digest`) di `/webhooks/midtrans`. |
| **Tampering** | Manipulasi harga/kuantitas dari klien, SQL injection, penghapusan log audit. | Total harga dihitung ulang di server (`FOR UPDATE`); validasi `gross_amount` pada webhook; seluruh query SQL *parameterized* (`%s`); `birumart_app` hanya punya `SELECT, INSERT` pada `activity_logs`. |
| **Repudiation** | Penolakan atas perubahan harga produk, status pesanan, atau percobaan login gagal. | Seluruh aksi sensitif dicatat ke `activity_logs` (*append-only*) dan dikirim real-time ke Application Insights (`AppTraces`). |
| **Information Disclosure** | Kebocoran secret di repo/server, akses laporan privat tanpa izin, kebocoran cache browser. | Secret disimpan di Azure Key Vault (tanpa secret di `.env`/repo); rahasia TOTP terenkripsi `Fernet`; `gitleaks` memindai seluruh riwayat git; `internal-docs` memakai SAS 5 menit; `Cache-Control: no-store`; validasi *magic bytes* upload gambar. |
| **Denial of Service** | Brute-force login/MFA, flood permintaan, atau ReDoS pada validasi email. | Rate limit Nginx + aplikasi (HTTP 429); `MAX_CONTENT_LENGTH` 3 MB & gambar maks. 2 MB; regex `EMAIL_RE` linear time. |
| **Elevation of Privilege** | Pelanggan mengakses `/admin`, admin tanpa MFA, penyalahgunaan hak pemilik DB. | `@admin_required` memeriksa `role == 'admin'` dan `mfa_ok is True`; pemisahan `birumart_app` vs `ecom_owner`; Azure RBAC *least privilege*. |

---

## 4. Matriks Peran & Hak Akses

| Subjek / Peran | Akses yang Diizinkan | Pembatasan |
|---|---|---|
| **Pengunjung (Anonim)** | Katalog & detail produk (`/`, `/products`), `/register`, `/login` | Ditolak ke keranjang, checkout, pesanan, profil, dan `/admin/*`. |
| **Pelanggan (`customer`)** | Keranjang, checkout Midtrans/COD, riwayat pesanan milik sendiri, profil | Hanya melihat data milik `user_id` sendiri; akses `/admin/*` ditolak `403`. |
| **Admin (`admin` + MFA)** | Seluruh fitur manajemen produk, kategori, pelanggan, pesanan, laporan, SAS ekspor, log | Wajib lolos password **dan** kode TOTP 6 digit (`mfa_ok=True`). |
| **DB User `birumart_app`** | `SELECT, INSERT, UPDATE, DELETE` (`products, categories, cart_items`); `SELECT, INSERT, UPDATE` (`users, orders, payments`); `SELECT, INSERT` (`order_items, activity_logs`) | Tidak dapat `DROP`/`ALTER` tabel maupun mengubah/menghapus `activity_logs`, `orders`, `users`, dan `payments`. |
| **Managed Identity `vm-app-prod`** | `Key Vault Secrets User` (`kv-ecommerce`); `Storage Blob Data Contributor` (`tbirumartkel8`) | Tidak dapat menulis/mengubah secret Key Vault (`403 Forbidden`). |

---

## 5. Pipeline DevSecOps (`.github/workflows/devsecops.yml`)

Pipeline bersifat *fail-closed* dengan seluruh action dipatok ke **SHA commit penuh** (bukan tag):

| Tahap | Alat | Hasil & Perbaikan yang Dilakukan |
|---|---|---|
| **1. Secret Scanning** | `gitleaks` v8.30.1 | Memindai seluruh riwayat commit (`fetch-depth: 0`); sempat mendeteksi UUID dummy di `tests/test_telemetry.py` dan langsung dibersihkan dari riwayat. **0 temuan.** |
| **2a. SAST Python** | `Bandit` 1.9.4 (`-ll`) | Validasi skema URL `http`/`https` dan anotasi B105 di `config.py`. **0 temuan.** |
| **2b. SAST CodeQL** | CodeQL (`security-extended`) | Menutup 7 temuan awal di `app.py` (`EMAIL_RE` ReDoS, `pw_fingerprint` PBKDF2, `safe_next` via `url_map`, log injection, dan clear-text logging). **0 temuan High.** |
| **3. Dependency Scan** | `pip-audit` 2.10.1 | Menutup 12 CVE awal dengan menaikkan `Flask==3.1.3` dan `cryptography==50.0.2`. **0 CVE.** |
| **4. Uji Unit** | `pytest` + PostgreSQL 16 | Menjalankan `test_smoke.py`, `test_payment.py` (8 skenario Midtrans/webhook), `test_blob.py` (4 skenario validasi gambar & SAS), dan `test_telemetry.py` (3 skenario). **100% Lolos.** |
| **5. DAST** | OWASP ZAP Baseline | Memindai aplikasi aktif di runner (`bash ./ci/start_app_ci.sh`). **0 peringatan High.** |
| **6. Gerbang (`gate`)** | GitHub Actions | Gagal otomatis jika ada satu pun tahap gagal, dibatalkan, atau dilewati. **Hijau.** |

---

## 6. Ringkasan Pengujian Keamanan

| Skenario Uji | Hasil yang Diverifikasi |
|---|---|
| SQL Injection & XSS via browser/URL | Diblokir **HTTP 403** oleh ModSecurity CRS 3.3.5 (`942100`, `941100`/`941110`/`941160`) + tercatat di `modsec_audit.log`. |
| User-Agent pemindai (`sqlmap`) | Diblokir **HTTP 403** di Nginx. |
| Brute-force login & pencabutan sesi | Diblokir **HTTP 429** setelah 5x gagal/15 menit; ganti password otomatis mengeluarkan sesi browser lain. |
| MFA TOTP & anti-replay | Secret terenkripsi Fernet (`gAAAAA...`), kode yang sama ditolak pada pemakaian kedua, 5x salah diblokir 429. |
| DB *least privilege* (`birumart_app`) | 6 perintah destruktif (`DELETE activity_logs`, `DELETE orders`, `DROP TABLE`, dll.) ditolak *permission denied*. |
| Webhook Midtrans palsu & transaksi | Signature palsu ditolak **HTTP 403** (`webhook_invalid_signature`); `settlement` → `lunas-sandbox`; `expire` → `dibatalkan` + stok kembali. |
| Blob Storage privat vs SAS token | Unduh CSV via SAS 5 menit **200 OK**; akses langsung URL privat tanpa SAS ditolak (`ResourceNotFound`); upload `.png` berisi `<svg>` ditolak *magic bytes*. |
| Monitoring, Alert, & Backup/Restore DB | `AppTraces` & `AppRequests` masuk ke `appi-birumart-prod`; Alert Rule aktif untuk `>= 5` login gagal; `pg_dump` & `pg_restore` ke DB uji menghasilkan jumlah baris identik (`users=3, products=7, orders=11, payments=9`). |

---

## 7. Kepatuhan UU PDP No. 27/2022, PCI DSS, & SDG

- **UU PDP No. 27/2022:** Password di-hash `bcrypt`, rahasia TOTP dienkripsi `Fernet`, komunikasi HTTPS/TLS 1.2+, kontrol akses per-`user_id`, log audit *append-only*, `Cache-Control: no-store`, dan dokumen privat dilindungi SAS berumur 5 menit.
- **PCI DSS (Cakupan SAQ-A):** Data kartu tidak pernah menyentuh server BiruMart karena input pembayaran didelegasikan ke **Midtrans Snap**, disertai verifikasi webhook `SHA-512` dan pengamanan perimeter WAF.
- **Kaitan SDG:** **SDG 9** (infrastruktur digital aman untuk UMKM), **SDG 16** (perlindungan data pribadi selaras UU PDP), dan **SDG 4** (penguatan kompetensi *secure coding* dan DevSecOps).

---

## 8. Menjalankan Pengujian Lokal & Struktur Repo

```bash
# Struktur utama
├── app.py                  # Aplikasi utama Flask + webhook Midtrans + Blob + Telemetri
├── config.py               # Konfigurasi Key Vault (IMDS) & fallback env lokal
├── blob_storage.py         # Validasi magic bytes & Azure Blob REST + User Delegation SAS
├── telemetry.py            # Pengirim AppTraces & AppRequests ke Application Insights
├── db.py / schema.sql      # Helper koneksi PostgreSQL & skema tabel
├── ci/                     # Skrip pendukung gerbang CI (check_sarif.py, check_zap.py, dll.)
├── tests/                  # Uji otomatis (smoke, payment, blob, telemetry)
└── .github/workflows/      # Pipeline DevSecOps 7 tahap
```

Untuk menjalankan uji unit secara lokal:
```bash
python -m pip install -r requirements.txt pytest
pytest -q
```
