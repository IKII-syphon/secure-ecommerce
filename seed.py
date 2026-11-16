"""Membuat tabel, akun admin, dan contoh produk.

Pakai: python seed.py  (butuh DATABASE_URL, ADMIN_EMAIL, ADMIN_PASSWORD di environment)
Password admin tidak pernah ditulis di source code.
"""
import os
import sys

import bcrypt
import psycopg2

SAMPLE = {
    "Elektronik": [
        ("Headset Nirkabel Biru", "Headset Bluetooth dengan baterai tahan 20 jam.", 349000, 25),
        ("Keyboard Mekanik Mini", "Keyboard 75% dengan switch linear.", 529000, 15),
        ("Mouse Ergonomis", "Mouse nirkabel dengan sensor presisi.", 189000, 40),
    ],
    "Fashion": [
        ("Kaos Katun Premium", "Kaos katun combed 30s, nyaman dipakai harian.", 99000, 60),
        ("Jaket Windbreaker", "Jaket ringan tahan angin dan gerimis.", 275000, 20),
    ],
    "Rumah Tangga": [
        ("Botol Minum Stainless", "Botol 750 ml, tahan panas dan dingin.", 85000, 50),
        ("Lampu Meja LED", "Lampu belajar dengan tiga tingkat kecerahan.", 129000, 30),
    ],
}


def main():
    url = os.environ["DATABASE_URL"]
    email = os.environ["ADMIN_EMAIL"].strip().lower()
    password = os.environ["ADMIN_PASSWORD"]
    if len(password) < 12:
        sys.exit("ADMIN_PASSWORD minimal 12 karakter.")

    conn = psycopg2.connect(url)
    cur = conn.cursor()
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "schema.sql"), encoding="utf-8") as f:
        cur.execute(f.read())

    pw_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()
    cur.execute(
        "INSERT INTO users (name, email, password_hash, role) VALUES (%s, %s, %s, 'admin') "
        "ON CONFLICT (email) DO NOTHING",
        ("Administrator", email, pw_hash),
    )

    cur.execute("SELECT COUNT(*) FROM products")
    if cur.fetchone()[0] == 0:
        for cat, items in SAMPLE.items():
            cur.execute("INSERT INTO categories (name) VALUES (%s) ON CONFLICT (name) DO NOTHING", (cat,))
            cur.execute("SELECT id FROM categories WHERE name = %s", (cat,))
            cat_id = cur.fetchone()[0]
            for name, desc, price, stock in items:
                cur.execute(
                    "INSERT INTO products (category_id, name, description, price, stock) "
                    "VALUES (%s, %s, %s, %s, %s)",
                    (cat_id, name, desc, price, stock),
                )
    conn.commit()
    cur.close()
    conn.close()
    print("Seed selesai.")


if __name__ == "__main__":
    main()
