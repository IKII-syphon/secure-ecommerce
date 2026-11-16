# BiruMart: Secure E-Commerce (proyek kuliah Azure)

Flask + PostgreSQL + Bootstrap (di-vendor lokal, tanpa CDN). Pembayaran hanya simulasi, tidak ada data kartu.

## Struktur
- `app.py` semua route (customer, admin, REST API), `db.py` akses database (query berparameter)
- `schema.sql` skema tabel, `seed.py` membuat tabel + admin + contoh produk
- `templates/`, `static/` tampilan; `tests/smoke_test.py` uji lokal
- `.env.example` daftar environment variable (isi nilai asli di `.env`, jangan di-commit)

## Jalankan lokal (opsional, butuh PostgreSQL)
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export SECRET_KEY=$(python -c "import secrets; print(secrets.token_hex(32))")
export DATABASE_URL=postgresql://USER:PASSWORD@localhost:5432/ecommerce
export COOKIE_SECURE=0            # hanya untuk uji lokal tanpa HTTPS
export ADMIN_EMAIL=admin@example.com ADMIN_PASSWORD='minimal-12-karakter'
python seed.py
python app.py                     # http://127.0.0.1:5000
```

## Uji
Pakai database kosong khusus uji, lalu `python tests/smoke_test.py` (variabel environment sama seperti di atas).

## Catatan keamanan
bcrypt, query berparameter, CSRF token, autoescape Jinja + CSP ketat, cookie HttpOnly/Secure/SameSite,
RBAC (`admin_required`), batas percobaan login (5 gagal per IP / 15 menit), log aktivitas di tabel `activity_logs`.
Batas login per IP bisa mengunci banyak pengguna di balik satu NAT (misalnya Wi-Fi kampus).
