"""Uji asap lokal (bukan uji di Azure).

Jalankan dari folder proyek, dengan database KOSONG khusus uji:
  SECRET_KEY=uji DATABASE_URL=postgresql://... COOKIE_SECURE=0 \
  ADMIN_EMAIL=admin@test.local ADMIN_PASSWORD=AdminTest12345 python tests/smoke_test.py
"""
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
subprocess.run([sys.executable, "seed.py"], check=True,
               cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import db  # noqa: E402
from app import app  # noqa: E402

results = []


def check(name, cond, extra=""):
    results.append((name, bool(cond)))
    print(("PASS" if cond else "FAIL"), "-", name, extra if not cond else "")


def token(html):
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return m.group(1) if m else ""


def post(client, url, data, page=None):
    page = page or url
    tok = token(client.get(page).get_data(as_text=True))
    data = dict(data, csrf_token=tok)
    return client.post(url, data=data)


ADMIN_EMAIL = os.environ["ADMIN_EMAIL"]
ADMIN_PW = os.environ["ADMIN_PASSWORD"]
EMAIL, PW = "pelanggan@test.local", "Belanja123"

c = app.test_client()

# 4. Menampilkan produk
check("GET / 200", c.get("/").status_code == 200)
r = c.get("/products")
check("GET /products 200 dan ada produk seed", r.status_code == 200 and "Headset Nirkabel Biru" in r.get_data(as_text=True))
check("Header keamanan ada", "Content-Security-Policy" in r.headers and r.headers.get("X-Frame-Options") == "DENY")

# 1. Registrasi
r = post(c, "/register", {"name": "Budi Test", "email": EMAIL, "password": PW, "confirm": PW})
check("Registrasi sukses (redirect ke login)", r.status_code == 302 and "/login" in r.headers["Location"])
r = post(c, "/register", {"name": "Budi Test", "email": EMAIL, "password": PW, "confirm": PW})
check("Registrasi email duplikat ditolak", r.status_code == 200 and "sudah terdaftar" in r.get_data(as_text=True))
r = post(c, "/register", {"name": "X", "email": "salah", "password": "abc", "confirm": "abd"})
check("Validasi input registrasi menolak data buruk", r.status_code == 200 and "tidak valid" in r.get_data(as_text=True))

with app.app_context():
    row = db.query("SELECT password_hash FROM users WHERE email = %s", (EMAIL,), one=True)
check("Password tersimpan sebagai hash bcrypt", row["password_hash"].startswith("$2b$") and PW not in row["password_hash"])

# 2. Login
r = post(c, "/login", {"email": EMAIL, "password": "salahsalah1"})
check("Login password salah ditolak", r.status_code == 200 and "salah" in r.get_data(as_text=True))
r = post(c, "/login", {"email": EMAIL, "password": PW})
check("Login pelanggan sukses", r.status_code == 302)

# 5/6/7. Keranjang, checkout, transaksi
with app.app_context():
    p = db.query("SELECT id, stock FROM products WHERE name = 'Mouse Ergonomis'", one=True)
pid, stock_before = p["id"], p["stock"]
r = post(c, "/cart/add/%d" % pid, {"quantity": "2"}, page="/products/%d" % pid)
check("Tambah ke keranjang", r.status_code == 302)
check("Keranjang menampilkan produk", "Mouse Ergonomis" in c.get("/cart").get_data(as_text=True))
r = post(c, "/checkout", {"address": "Jl. Contoh No. 1, Kabanjahe", "payment_method": "transfer"}, page="/checkout")
check("Checkout sukses", r.status_code == 302 and "/orders" in r.headers["Location"])
with app.app_context():
    order = db.query("SELECT * FROM orders ORDER BY id DESC LIMIT 1", one=True)
    stock_after = db.query("SELECT stock FROM products WHERE id = %s", (pid,), one=True)["stock"]
    cart_left = db.query("SELECT COUNT(*) AS n FROM cart_items", one=True)["n"]
check("Transaksi tersimpan (total benar, status simulasi)", float(order["total"]) == 378000.0 and order["payment_status"] == "lunas-simulasi")
check("Stok berkurang dan keranjang kosong", stock_after == stock_before - 2 and cart_left == 0)
check("Riwayat pesanan tampil", "Mouse Ergonomis" in c.get("/orders").get_data(as_text=True))
check("Profil tampil", EMAIL in c.get("/profile").get_data(as_text=True))

# Keamanan
check("Pelanggan ke /admin ditolak 403", c.get("/admin").status_code == 403)
check("Pelanggan ke /admin/products ditolak 403", c.get("/admin/products").status_code == 403)
c2 = app.test_client()
r = c2.post("/login", data={"email": EMAIL, "password": PW})
check("POST tanpa token CSRF ditolak 400", r.status_code == 400)
r = c2.get("/admin")
check("Anonim ke /admin diarahkan ke login", r.status_code == 302 and "/login" in r.headers["Location"])
r = c.get("/products?q=" + "%27%20OR%201%3D1%20--")
body = r.get_data(as_text=True)
check("Payload SQL injection di pencarian tidak mengembalikan semua produk",
      r.status_code == 200 and "Headset Nirkabel Biru" not in body and "Tidak ada produk" in body)

# 3. Login admin + fitur admin
ca = app.test_client()
r = post(ca, "/login", {"email": ADMIN_EMAIL, "password": ADMIN_PW})
check("Login administrator sukses (ke dashboard)", r.status_code == 302 and "/admin" in r.headers["Location"])
for path in ["/admin", "/admin/products", "/admin/products/new", "/admin/categories",
             "/admin/customers", "/admin/orders", "/admin/report", "/admin/logs"]:
    check("Admin GET %s 200" % path, ca.get(path).status_code == 200)

xss = "<script>alert(1)</script>"
r = post(ca, "/admin/products/new", {"name": xss, "category_id": "", "price": "15000", "stock": "5",
                                    "image_url": "", "description": "uji"}, page="/admin/products/new")
check("Admin tambah produk", r.status_code == 302)
with app.app_context():
    newp = db.query("SELECT id FROM products WHERE name = %s", (xss,), one=True)
page = c.get("/products").get_data(as_text=True)
check("XSS di nama produk di-escape", "&lt;script&gt;" in page and xss not in page)
r = post(ca, "/admin/products/%d/edit" % newp["id"], {"name": "Produk Uji Edit", "category_id": "", "price": "20000",
                                                       "stock": "3", "image_url": "", "description": "x"},
         page="/admin/products/%d/edit" % newp["id"])
check("Admin edit produk", r.status_code == 302)
r = post(ca, "/admin/products/new", {"name": "Bad", "category_id": "", "price": "abc", "stock": "-1",
                                    "image_url": "javascript:alert(1)", "description": ""}, page="/admin/products/new")
check("Validasi produk menolak harga/stok/URL buruk", r.status_code == 200 and "URL gambar" in r.get_data(as_text=True))
r = post(ca, "/admin/products/%d/delete" % newp["id"], {}, page="/admin/products")
check("Admin hapus produk", r.status_code == 302)
r = post(ca, "/admin/categories", {"name": "Kategori Uji"}, page="/admin/categories")
check("Admin tambah kategori", r.status_code == 302)
r = post(ca, "/admin/orders/%d/status" % order["id"], {"status": "dikirim"}, page="/admin/orders")
check("Admin ubah status pesanan", r.status_code == 302)
r = post(ca, "/admin/orders/%d/status" % order["id"], {"status": "dibatalkan"}, page="/admin/orders")
with app.app_context():
    stock_restored = db.query("SELECT stock FROM products WHERE id = %s", (pid,), one=True)["stock"]
check("Pembatalan pesanan mengembalikan stok", stock_restored == stock_before)
with app.app_context():
    cid = db.query("SELECT id FROM users WHERE email = %s", (EMAIL,), one=True)["id"]
r = post(ca, "/admin/customers/%d/toggle" % cid, {}, page="/admin/customers")
check("Admin nonaktifkan pelanggan", r.status_code == 302)
r = c.get("/profile")
check("Pelanggan nonaktif langsung kehilangan sesi", r.status_code == 302)

# Log aktivitas
with app.app_context():
    actions = {x["action"] for x in db.query("SELECT DISTINCT action FROM activity_logs")}
for a in ["register", "login_success", "login_failed", "checkout", "unauthorized_admin_access", "csrf_failed"]:
    check("Log aktivitas mencatat '%s'" % a, a in actions)

# REST API
import json  # noqa: E402
r = c.get("/api/products")
check("API /api/products mengembalikan JSON", r.status_code == 200 and isinstance(json.loads(r.data), list))
r = c.get("/api/health")
check("API /api/health ok", r.status_code == 200 and json.loads(r.data)["status"] == "ok")
check("API produk tidak ada -> 404", c.get("/api/products/999999").status_code == 404)

# Blokir brute force
cb = app.test_client()
for _ in range(5):
    post(cb, "/login", {"email": "tidak.ada@test.local", "password": "salahsalah1"})
r = post(cb, "/login", {"email": "tidak.ada@test.local", "password": "salahsalah1"})
check("Brute force diblokir setelah 5 gagal (429)", r.status_code == 429)

failed = [n for n, ok in results if not ok]
print("\nTOTAL: %d uji, %d lulus, %d gagal" % (len(results), len(results) - len(failed), len(failed)))
sys.exit(1 if failed else 0)
