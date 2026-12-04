import base64
import csv
import datetime
import hashlib
import hmac
import io
import json
import logging
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from decimal import Decimal, InvalidOperation
from functools import wraps

import bcrypt
import psycopg2
import psycopg2.errors
import pyotp
import qrcode
import qrcode.image.svg
from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, Response, abort, flash, g, jsonify, redirect,
                   render_template, request, session, url_for)
from flask_wtf.csrf import CSRFError, CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix

import blob_storage
import db
import telemetry
from config import Config

app = Flask(__name__)
app.config.from_object(Config)
# Aplikasi ini hanya menerima lalu lintas dari Nginx di web tier (diatur NSG),
# jadi satu hop X-Forwarded-* boleh dipercaya.
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
csrf = CSRFProtect(app)
# Kunci enkripsi rahasia TOTP (Fernet). Salah format = aplikasi gagal start (fail fast).
fernet = Fernet(app.config["MFA_ENC_KEY"].encode())
app.teardown_appcontext(db.close_db)
logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(levelname)s %(name)s %(message)s")

EMAIL_RE = re.compile(r"^[^@\s]+@(?:[^@\s.]+\.)+[^@\s.]+$")
ORDER_STATUSES = ["baru", "diproses", "dikirim", "selesai", "dibatalkan"]
PAYMENT_METHODS = {
    "midtrans": "Pembayaran Online (Midtrans Sandbox)",
    "cod": "Bayar di tempat (simulasi)",
}
DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt(rounds=12))
MAX_FAILED_LOGINS = 5
MAX_FAILED_PER_EMAIL = 10
MFA_PENDING_SECONDS = 300
MFA_MAX_FAILED_PER_EMAIL = 5


# ---------------------------------------------------------------- helpers
@app.template_filter("rp")
def rupiah(value):
    try:
        return "Rp " + f"{Decimal(value):,.0f}".replace(",", ".")
    except (InvalidOperation, TypeError):
        return "Rp 0"


@app.template_filter("tgl")
def tanggal(value):
    return value.strftime("%d-%m-%Y %H:%M") if value else "-"


def log_activity(action, detail="", user_id=None):
    raw_uid = user_id if user_id is not None else (g.user["id"] if g.get("user") else None)
    uid = int(raw_uid) if raw_uid is not None else None
    clean_action = str(action).replace("\n", " ").replace("\r", " ")[:100]
    clean_ip = str(request.remote_addr or "").replace("\n", " ").replace("\r", " ")[:64]
    clean_detail = str(detail).replace("\n", " ").replace("\r", " ")[:500]
    app.logger.info("activity action=%s ip=%s", clean_action, clean_ip)
    conn_str = app.config.get("APPINSIGHTS_CONNECTION_STRING", "")
    if conn_str:
        sev = 2 if clean_action in ("login_failed", "login_blocked", "mfa_failed", "mfa_blocked",
                                     "webhook_invalid_signature", "unauthorized_admin_access", "csrf_failed") else 1
        telemetry.send_trace(conn_str, f"activity action={clean_action} ip={clean_ip}",
                             severity_level=sev, properties={"action": clean_action, "ip": clean_ip})
    try:
        db.execute(
            "INSERT INTO activity_logs (user_id, action, detail, ip) VALUES (%s, %s, %s, %s)",
            (uid, clean_action, clean_detail, request.remote_addr),
        )
    except Exception:
        app.logger.exception("gagal menulis activity_logs")


def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()


def check_password(password, stored_hash):
    """Selalu menjalankan bcrypt agar waktu respons tidak membocorkan keberadaan akun."""
    if len(password) > 200:
        return False
    if stored_hash is None:
        bcrypt.checkpw(password.encode(), DUMMY_HASH)
        return False
    try:
        return bcrypt.checkpw(password.encode(), stored_hash.encode())
    except ValueError:
        return False


def pw_fingerprint(stored_hash):
    """Sidik jari hash password; dipakai untuk mencabut sesi lama saat password diganti."""
    salt = app.config["SECRET_KEY"].encode()
    return hashlib.pbkdf2_hmac("sha256", stored_hash.encode(), salt, 1000, dklen=8).hex()


def password_errors(password):
    errors = []
    if len(password) < 12:
        errors.append("Password minimal 12 karakter.")
    if len(password.encode()) > 72:
        errors.append("Password maksimal 72 byte.")
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        errors.append("Password harus mengandung huruf dan angka.")
    return errors


# ------------------------------------------------------------ MFA (TOTP)
def encrypt_secret(secret):
    return fernet.encrypt(secret.encode()).decode()


def decrypt_secret(token):
    return fernet.decrypt(token.encode()).decode()


def check_totp(secret, code, last_step):
    """Kembalikan nomor langkah TOTP yang valid dan belum pernah dipakai, atau None.

    Toleransi satu langkah (30 detik) ke belakang dan ke depan untuk selisih jam.
    Langkah yang sudah dipakai ditolak (anti replay)."""
    code = re.sub(r"\s", "", code or "")
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // 30
    for step in (now_step - 1, now_step, now_step + 1):
        if step > last_step and hmac.compare_digest(totp.generate_otp(step), code):
            return step
    return None


def mfa_blocked(email):
    c = db.query(
        "SELECT COUNT(*) FILTER (WHERE ip = %s) AS by_ip, "
        "COUNT(*) FILTER (WHERE detail = %s) AS by_email "
        "FROM activity_logs WHERE action = 'mfa_failed' "
        "AND created_at > now() - interval '15 minutes'",
        (request.remote_addr, email), one=True)
    return c["by_ip"] >= MAX_FAILED_LOGINS or c["by_email"] >= MFA_MAX_FAILED_PER_EMAIL


def mfa_pending_user():
    """Admin yang sudah lolos password tapi belum lolos kode MFA (berlaku 5 menit)."""
    uid, started = session.get("mfa_uid"), session.get("mfa_ts")
    if not uid or not started or time.time() - started > MFA_PENDING_SECONDS:
        return None
    user = db.query(
        "SELECT id, name, email, role, is_active, totp_enabled, totp_last_step FROM users "
        "WHERE id = %s AND role = 'admin' AND is_active", (uid,), one=True)
    auth_row = db.query("SELECT password_hash FROM users WHERE id = %s", (uid,), one=True)
    if user and auth_row and session.get("mfa_pwv") == pw_fingerprint(auth_row["password_hash"]):
        return user
    return None


def complete_login(user):
    """Buat sesi penuh setelah password dan kode MFA sama-sama benar."""
    next_url = session.get("mfa_next")
    pwv = session.get("mfa_pwv")
    session.clear()
    session["user_id"] = int(user["id"])
    session["pwv"] = pwv
    session["mfa_ok"] = True
    session.permanent = True
    return next_url


def parse_int(value, lo, hi, default=None):
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return n if lo <= n <= hi else default


def parse_price(value):
    try:
        d = Decimal((value or "").strip())
    except InvalidOperation:
        return None
    if not d.is_finite() or d < 0 or d > Decimal("1000000000"):
        return None
    return d.quantize(Decimal("0.01"))


def escape_like(text):
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def safe_next(target):
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return None
    try:
        endpoint, values = app.url_map.bind("").match(target, method="GET")
        return url_for(endpoint, **values)
    except HTTPException:
        return None


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            log_activity("unauthorized_admin_access", request.path)
            return redirect(url_for("login", next=request.path))
        if g.user["role"] != "admin":
            log_activity("unauthorized_admin_access", request.path)
            abort(403)
        if session.get("mfa_ok") is not True:
            log_activity("admin_without_mfa", request.path)
            session.clear()
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def search_products(q="", category_id=None, limit=60):
    sql = ("SELECT p.*, c.name AS category_name FROM products p "
           "LEFT JOIN categories c ON c.id = p.category_id WHERE 1=1")
    params = []
    if q:
        like = "%" + escape_like(q) + "%"
        sql += " AND (p.name ILIKE %s OR p.description ILIKE %s)"
        params += [like, like]
    if category_id:
        sql += " AND p.category_id = %s"
        params.append(category_id)
    sql += " ORDER BY p.created_at DESC, p.id DESC LIMIT %s"
    params.append(limit)
    return db.query(sql, params)


def cart_rows(uid):
    return db.query(
        "SELECT c.product_id, c.quantity, p.name, p.price, p.stock, p.image_url, "
        "(p.price * c.quantity) AS subtotal "
        "FROM cart_items c JOIN products p ON p.id = c.product_id "
        "WHERE c.user_id = %s ORDER BY p.name", (uid,))


# ------------------------------------------------------- request lifecycle
@app.before_request
def load_user():
    g._req_start = time.monotonic()
    g.user = None
    if request.endpoint == "static":
        return
    uid = session.get("user_id")
    if uid:
        user = db.query(
            "SELECT id, name, email, role, is_active FROM users WHERE id = %s",
            (uid,), one=True)
        auth_row = db.query("SELECT password_hash FROM users WHERE id = %s", (uid,), one=True)
        if (user and auth_row and user["is_active"]
                and session.get("pwv") == pw_fingerprint(auth_row["password_hash"])
                and (user["role"] != "admin" or session.get("mfa_ok") is True)):
            g.user = dict(user)
        else:
            session.clear()


@app.context_processor
def inject_globals():
    count = 0
    if g.get("user"):
        try:
            row = db.query("SELECT COALESCE(SUM(quantity), 0) AS n FROM cart_items WHERE user_id = %s",
                           (g.user["id"],), one=True)
            count = row["n"]
        except Exception:
            count = 0
    return {"cart_count": count}


@app.after_request
def security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' https: data:; style-src 'self'; "
        "script-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
    if app.config["SESSION_COOKIE_SECURE"]:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
        conn_str = app.config.get("APPINSIGHTS_CONNECTION_STRING", "")
        if conn_str:
            started = getattr(g, "_req_start", None)
            dur_ms = (time.monotonic() - started) * 1000 if started else 0.0
            telemetry.send_request(
                conn_str,
                f"{request.method} {request.path}",
                request.base_url,
                dur_ms,
                resp.status_code,
                resp.status_code < 500,
            )
    return resp


@app.errorhandler(CSRFError)
def csrf_error(e):
    log_activity("csrf_failed", request.path)
    return render_template("error.html", code=400,
                           message="Sesi formulir tidak valid atau kedaluwarsa. Muat ulang halaman lalu coba lagi."), 400


@app.errorhandler(HTTPException)
def http_error(e):
    messages = {403: "Anda tidak punya izin untuk membuka halaman ini.",
                404: "Halaman tidak ditemukan.",
                405: "Metode tidak diizinkan.",
                413: "Data yang dikirim terlalu besar."}
    return render_template("error.html", code=e.code,
                           message=messages.get(e.code, "Terjadi kesalahan pada permintaan.")), e.code


@app.errorhandler(Exception)
def unhandled_error(e):
    app.logger.exception("Unhandled error")
    return render_template("error.html", code=500,
                           message="Terjadi kesalahan di server. Silakan coba lagi nanti."), 500


# ------------------------------------------------------------ public pages
@app.get("/")
def index():
    return render_template("index.html", featured=search_products(limit=8))


@app.get("/products")
def products():
    q = request.args.get("q", "").strip()[:100]
    category_id = request.args.get("category", type=int)
    categories = db.query("SELECT id, name FROM categories ORDER BY name")
    items = search_products(q, category_id)
    return render_template("products.html", items=items, categories=categories,
                           q=q, category_id=category_id)


@app.get("/products/<int:pid>")
def product_detail(pid):
    p = db.query("SELECT p.*, c.name AS category_name FROM products p "
                 "LEFT JOIN categories c ON c.id = p.category_id WHERE p.id = %s", (pid,), one=True)
    if not p:
        abort(404)
    return render_template("product.html", p=p)


# ----------------------------------------------------------------- account
@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("index"))
    errors, form = [], {"name": "", "email": ""}
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        form = {"name": name, "email": email}
        if not 2 <= len(name) <= 100:
            errors.append("Nama harus 2-100 karakter.")
        if len(email) > 255 or not EMAIL_RE.match(email):
            errors.append("Format email tidak valid.")
        errors += password_errors(password)
        if password != confirm:
            errors.append("Konfirmasi password tidak sama.")
        if not errors:
            try:
                row = db.execute(
                    "INSERT INTO users (name, email, password_hash) VALUES (%s, %s, %s) RETURNING id",
                    (name, email, hash_password(password)), returning=True)
            except psycopg2.errors.UniqueViolation:
                errors.append("Email sudah terdaftar.")
            else:
                log_activity("register", email, user_id=row["id"])
                flash("Registrasi berhasil. Silakan masuk.", "success")
                return redirect(url_for("login"))
    return render_template("register.html", errors=errors, form=form)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("index"))
    error = None
    email = ""
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()[:255]
        password = request.form.get("password", "")
        counts = db.query(
            "SELECT COUNT(*) FILTER (WHERE ip = %s) AS by_ip, "
            "COUNT(*) FILTER (WHERE detail = %s) AS by_email "
            "FROM activity_logs WHERE action = 'login_failed' "
            "AND created_at > now() - interval '15 minutes'",
            (request.remote_addr, email), one=True)
        if counts["by_ip"] >= MAX_FAILED_LOGINS or counts["by_email"] >= MAX_FAILED_PER_EMAIL:
            log_activity("login_blocked", email)
            return render_template("login.html", error="Terlalu banyak percobaan gagal. Coba lagi dalam 15 menit.",
                                   email=email), 429
        user = db.query("SELECT id, role, is_active FROM users WHERE email = %s",
                        (email,), one=True)
        auth_row = db.query("SELECT password_hash FROM users WHERE email = %s",
                            (email,), one=True) if user else None
        pw_hash = auth_row["password_hash"] if auth_row else None
        ok = check_password(password, pw_hash)
        if ok and user and user["is_active"]:
            uid = int(user["id"])
            next_url = safe_next(request.args.get("next"))
            if user["role"] == "admin":
                # Admin wajib lolos MFA; sesi penuh baru dibuat setelah kode benar.
                session.clear()
                session["mfa_uid"] = uid
                session["mfa_ts"] = time.time()
                session["mfa_pwv"] = pw_fingerprint(pw_hash)
                session["mfa_next"] = next_url
                session.permanent = True
                log_activity("login_password_ok", email, user_id=uid)
                return redirect(url_for("mfa_verify"))
            session.clear()
            session["user_id"] = uid
            session["pwv"] = pw_fingerprint(pw_hash)
            session.permanent = True
            log_activity("login_success", email, user_id=uid)
            return redirect(next_url or url_for("index"))
        log_activity("login_failed", email)
        error = "Email atau password salah."
    return render_template("login.html", error=error, email=email)


@app.post("/logout")
def logout():
    if g.user:
        log_activity("logout", g.user["email"])
    session.clear()
    flash("Anda sudah keluar.", "info")
    return redirect(url_for("index"))


def mfa_expired():
    # Hanya buang status verifikasi; jangan sentuh sesi login penuh (kalau ada).
    for key in ("mfa_uid", "mfa_ts", "mfa_pwv", "mfa_next"):
        session.pop(key, None)
    flash("Sesi verifikasi berakhir. Silakan masuk lagi.", "warning")
    return redirect(url_for("login"))


@app.route("/mfa", methods=["GET", "POST"])
def mfa_verify():
    if g.user:
        return redirect(url_for("admin_dashboard" if g.user["role"] == "admin" else "index"))
    user = mfa_pending_user()
    if user is None:
        return mfa_expired()
    if not user["totp_enabled"]:
        return redirect(url_for("mfa_setup"))
    error = None
    if request.method == "POST":
        if mfa_blocked(user["email"]):
            log_activity("mfa_blocked", user["email"], user_id=user["id"])
            return render_template(
                "mfa_verify.html",
                error="Terlalu banyak percobaan gagal. Coba lagi dalam 15 menit."), 429
        secret_row = db.query("SELECT totp_secret FROM users WHERE id = %s", (int(user["id"]),), one=True)
        try:
            secret = decrypt_secret(secret_row["totp_secret"])
        except (InvalidToken, AttributeError, TypeError):
            app.logger.error("rahasia MFA tidak bisa dibaca untuk user %s", int(user["id"]))
            abort(500)
        step = check_totp(secret, request.form.get("code"), user["totp_last_step"])
        used = None
        if step:
            # Pembaruan atomik: satu kode hanya bisa dipakai sekali (anti replay).
            used = db.execute(
                "UPDATE users SET totp_last_step = %s "
                "WHERE id = %s AND totp_last_step < %s RETURNING id",
                (step, user["id"], step), returning=True)
        if used:
            next_url = complete_login(user)
            log_activity("mfa_success", user["email"], user_id=user["id"])
            log_activity("login_success", user["email"], user_id=user["id"])
            return redirect(safe_next(next_url) or url_for("admin_dashboard"))
        log_activity("mfa_failed", user["email"], user_id=user["id"])
        error = "Kode salah atau sudah kedaluwarsa."
    return render_template("mfa_verify.html", error=error)


@app.route("/mfa/setup", methods=["GET", "POST"])
def mfa_setup():
    if g.user:
        return redirect(url_for("admin_dashboard" if g.user["role"] == "admin" else "index"))
    user = mfa_pending_user()
    if user is None:
        return mfa_expired()
    if user["totp_enabled"]:
        return redirect(url_for("mfa_verify"))
    secret_row = db.query("SELECT totp_secret FROM users WHERE id = %s", (int(user["id"]),), one=True)
    if not secret_row or not secret_row["totp_secret"]:
        db.execute(
            "UPDATE users SET totp_secret = %s "
            "WHERE id = %s AND totp_secret IS NULL AND NOT totp_enabled",
            (encrypt_secret(pyotp.random_base32()), int(user["id"])))
        log_activity("mfa_setup_started", user["email"], user_id=int(user["id"]))
        secret_row = db.query("SELECT totp_secret FROM users WHERE id = %s", (int(user["id"]),), one=True)
    secret = decrypt_secret(secret_row["totp_secret"])
    spaced = " ".join(secret[i:i + 4] for i in range(0, len(secret), 4))
    error = None
    if request.method == "POST":
        if mfa_blocked(user["email"]):
            log_activity("mfa_blocked", user["email"], user_id=user["id"])
            return render_template(
                "mfa_setup.html", secret=spaced,
                error="Terlalu banyak percobaan gagal. Coba lagi dalam 15 menit."), 429
        step = check_totp(secret, request.form.get("code"), user["totp_last_step"])
        enabled = None
        if step:
            enabled = db.execute(
                "UPDATE users SET totp_enabled = TRUE, totp_last_step = %s "
                "WHERE id = %s AND NOT totp_enabled RETURNING id",
                (step, user["id"]), returning=True)
        if enabled:
            next_url = complete_login(user)
            log_activity("mfa_enabled", user["email"], user_id=user["id"])
            log_activity("login_success", user["email"], user_id=user["id"])
            flash("Verifikasi dua langkah sudah aktif.", "success")
            return redirect(safe_next(next_url) or url_for("admin_dashboard"))
        log_activity("mfa_failed", user["email"], user_id=user["id"])
        error = "Kode salah. Pastikan jam HP Anda otomatis, lalu masukkan kode terbaru."
    return render_template("mfa_setup.html", secret=spaced, error=error)


@app.get("/mfa/qr.svg")
def mfa_qr():
    user = mfa_pending_user()
    if user is None or user["totp_enabled"]:
        abort(404)
    secret_row = db.query("SELECT totp_secret FROM users WHERE id = %s", (int(user["id"]),), one=True)
    if not secret_row or not secret_row["totp_secret"]:
        abort(404)
    uri = pyotp.TOTP(decrypt_secret(secret_row["totp_secret"])).provisioning_uri(
        name=user["email"], issuer_name="BiruMart")
    buf = io.BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage, box_size=10).save(buf)
    return Response(buf.getvalue(), mimetype="image/svg+xml")


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    errors = []
    user = db.query("SELECT id, name, email, created_at FROM users WHERE id = %s",
                    (g.user["id"],), one=True)
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        current = request.form.get("current_password", "")
        new = request.form.get("new_password", "")
        if not 2 <= len(name) <= 100:
            errors.append("Nama harus 2-100 karakter.")
        if new:
            row = db.query("SELECT password_hash FROM users WHERE id = %s", (g.user["id"],), one=True)
            if not check_password(current, row["password_hash"]):
                errors.append("Password saat ini salah.")
            errors += password_errors(new)
        if not errors:
            if new:
                new_hash = hash_password(new)
                db.execute("UPDATE users SET name = %s, password_hash = %s WHERE id = %s",
                           (name, new_hash, g.user["id"]))
                session["pwv"] = pw_fingerprint(new_hash)
                log_activity("password_changed", g.user["email"])
            else:
                db.execute("UPDATE users SET name = %s WHERE id = %s", (name, g.user["id"]))
            flash("Profil diperbarui.", "success")
            return redirect(url_for("profile"))
    return render_template("profile.html", user=user, errors=errors)


# -------------------------------------------------------------------- cart
@app.get("/cart")
@login_required
def cart_view():
    rows = cart_rows(g.user["id"])
    total = sum(r["subtotal"] for r in rows)
    return render_template("cart.html", rows=rows, total=total)


@app.post("/cart/add/<int:pid>")
@login_required
def cart_add(pid):
    qty = parse_int(request.form.get("quantity"), 1, 99, 1)
    prod = db.query("SELECT id, stock FROM products WHERE id = %s", (pid,), one=True)
    if not prod:
        abort(404)
    if prod["stock"] < 1:
        flash("Stok produk habis.", "warning")
        return redirect(url_for("product_detail", pid=pid))
    db.execute(
        "INSERT INTO cart_items (user_id, product_id, quantity) VALUES (%s, %s, %s) "
        "ON CONFLICT (user_id, product_id) DO UPDATE "
        "SET quantity = LEAST(cart_items.quantity + EXCLUDED.quantity, %s)",
        (g.user["id"], pid, min(qty, prod["stock"]), prod["stock"]))
    flash("Produk ditambahkan ke keranjang.", "success")
    return redirect(url_for("cart_view"))


@app.post("/cart/update/<int:pid>")
@login_required
def cart_update(pid):
    qty = parse_int(request.form.get("quantity"), 1, 99, None)
    if qty is None:
        flash("Jumlah harus angka 1-99.", "warning")
        return redirect(url_for("cart_view"))
    prod = db.query("SELECT stock FROM products WHERE id = %s", (pid,), one=True)
    if not prod or prod["stock"] < 1:
        db.execute("DELETE FROM cart_items WHERE user_id = %s AND product_id = %s", (g.user["id"], pid))
        flash("Produk tidak tersedia dan dihapus dari keranjang.", "warning")
    else:
        db.execute("UPDATE cart_items SET quantity = %s WHERE user_id = %s AND product_id = %s",
                   (min(qty, prod["stock"]), g.user["id"], pid))
    return redirect(url_for("cart_view"))


@app.post("/cart/remove/<int:pid>")
@login_required
def cart_remove(pid):
    db.execute("DELETE FROM cart_items WHERE user_id = %s AND product_id = %s", (g.user["id"], pid))
    return redirect(url_for("cart_view"))


# ---------------------------------------------------------------- checkout

def create_midtrans_snap(gateway_order_id, gross_amount, customer):
    """Buat transaksi Midtrans Snap Sandbox tanpa menyentuh data kartu di server toko."""
    cred = app.config.get("MIDTRANS_SERVER_KEY", "")
    snap_url = app.config.get("MIDTRANS_SNAP_URL", "")
    if not cred or urllib.parse.urlparse(snap_url).scheme != "https":
        return None, None
    auth = base64.b64encode((cred + ":").encode()).decode()
    payload = {
        "transaction_details": {
            "order_id": gateway_order_id,
            "gross_amount": int(gross_amount),
        },
        "customer_details": {
            "first_name": customer["name"][:50],
            "email": customer["email"][:255],
        },
        "callbacks": {
            "finish": url_for("orders", _external=True),
        },
    }
    req = urllib.request.Request(
        snap_url,
        data=json.dumps(payload).encode(),
        headers={
            "Authorization": "Basic " + auth,
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "BiruMart/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - skema https sudah divalidasi di atas
            body = json.load(resp)
    except (urllib.error.URLError, TimeoutError, ValueError):
        app.logger.exception("gagal menghubungi Midtrans Snap")
        return None, None
    redirect_url = str(body.get("redirect_url", ""))
    parsed = urllib.parse.urlparse(redirect_url)
    if parsed.scheme != "https" or not parsed.netloc.endswith(".midtrans.com"):
        redirect_url = ""
    return str(body.get("token", "")), redirect_url


def verify_midtrans_signature(gateway_order_id, status_code, gross_amount, signature_key):
    cred = app.config.get("MIDTRANS_SIGNATURE_KEY") or app.config.get("MIDTRANS_SERVER_KEY", "")
    if not cred or not signature_key:
        return False
    raw = f"{gateway_order_id}{status_code}{gross_amount}{cred}".encode()
    expected = hashlib.sha512(raw).hexdigest()
    return hmac.compare_digest(expected.lower(), str(signature_key).lower())


@app.route("/checkout", methods=["GET", "POST"])
@login_required
def checkout():
    uid = g.user["id"]
    if request.method == "GET":
        rows = cart_rows(uid)
        if not rows:
            flash("Keranjang masih kosong.", "info")
            return redirect(url_for("cart_view"))
        return render_template("checkout.html", rows=rows, total=sum(r["subtotal"] for r in rows),
                               methods=PAYMENT_METHODS, errors=[], address="")

    address = request.form.get("address", "").strip()
    method = request.form.get("payment_method", "")
    errors = []
    if not 10 <= len(address) <= 500:
        errors.append("Alamat pengiriman harus 10-500 karakter.")
    if method not in PAYMENT_METHODS:
        errors.append("Metode pembayaran tidak valid.")
    if errors:
        rows = cart_rows(uid)
        return render_template("checkout.html", rows=rows, total=sum(r["subtotal"] for r in rows),
                               methods=PAYMENT_METHODS, errors=errors, address=address), 400

    conn = db.get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT c.product_id, c.quantity, p.name, p.price, p.stock "
            "FROM cart_items c JOIN products p ON p.id = c.product_id "
            "WHERE c.user_id = %s ORDER BY p.id FOR UPDATE OF p", (uid,))
        items = cur.fetchall()
        if not items:
            conn.rollback()
            flash("Keranjang masih kosong.", "info")
            return redirect(url_for("cart_view"))
        for it in items:
            if it["quantity"] > it["stock"]:
                conn.rollback()
                flash("Stok tidak cukup untuk: %s. Perbarui keranjang Anda." % it["name"], "warning")
                return redirect(url_for("cart_view"))
        total = sum(it["price"] * it["quantity"] for it in items)
        pay_status = "bayar-di-tempat" if method == "cod" else "menunggu-pembayaran"
        cur.execute(
            "INSERT INTO orders (user_id, total, payment_method, payment_status, shipping_address) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING id",
            (uid, total, method, pay_status, address))
        order_id = cur.fetchone()["id"]
        for it in items:
            cur.execute(
                "INSERT INTO order_items (order_id, product_id, product_name, unit_price, quantity) "
                "VALUES (%s, %s, %s, %s, %s)",
                (order_id, it["product_id"], it["name"], it["price"], it["quantity"]))
            cur.execute("UPDATE products SET stock = stock - %s WHERE id = %s",
                        (it["quantity"], it["product_id"]))
        gateway_order_id = None
        if method == "midtrans":
            gateway_order_id = "BM-%s-%s" % (order_id, secrets.token_hex(4))
            cur.execute(
                "INSERT INTO payments (order_id, provider, gateway_order_id, gross_amount, transaction_status) "
                "VALUES (%s, 'midtrans', %s, %s, 'pending')",
                (order_id, gateway_order_id, total))
        cur.execute("DELETE FROM cart_items WHERE user_id = %s", (uid,))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
    if method == "midtrans" and gateway_order_id:
        snap_token, redirect_url = create_midtrans_snap(gateway_order_id, total, g.user)
        if snap_token or redirect_url:
            db.execute(
                "UPDATE payments SET snap_token = %s, redirect_url = %s, updated_at = now() "
                "WHERE gateway_order_id = %s",
                (snap_token or "", redirect_url or "", gateway_order_id))
            flash("Pesanan #%s dibuat. Klik 'Bayar Sekarang' untuk melanjutkan ke Midtrans Sandbox." % order_id, "success")
        else:
            flash("Pesanan #%s dibuat, namun tautan Midtrans belum tersedia (periksa konfigurasi sandbox)." % order_id, "warning")
    else:
        flash("Pesanan #%s berhasil dibuat (bayar di tempat)." % order_id, "success")
    log_activity("checkout", "order_id=%s method=%s total=%s" % (order_id, method, total))
    return redirect(url_for("orders"))


@app.get("/orders")
@login_required
def orders():
    uid = g.user["id"]
    order_list = db.query("SELECT * FROM orders WHERE user_id = %s ORDER BY created_at DESC, id DESC", (uid,))
    items = db.query("SELECT oi.* FROM order_items oi JOIN orders o ON o.id = oi.order_id "
                     "WHERE o.user_id = %s ORDER BY oi.id", (uid,))
    payments = db.query(
        "SELECT p.* FROM payments p JOIN orders o ON o.id = p.order_id "
        "WHERE o.user_id = %s ORDER BY p.id DESC", (uid,))
    by_order = {}
    for it in items:
        by_order.setdefault(it["order_id"], []).append(it)
    pay_by_order = {}
    for pay in payments:
        pay_by_order.setdefault(pay["order_id"], pay)
    return render_template("orders.html", orders=order_list, by_order=by_order,
                           pay_by_order=pay_by_order, methods=PAYMENT_METHODS)


@app.post("/webhooks/midtrans")
@csrf.exempt
def midtrans_webhook():
    if not app.config.get("MIDTRANS_SERVER_KEY"):
        return jsonify(error="gateway not configured"), 503
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="invalid payload"), 400
    gateway_order_id = str(data.get("order_id", "")).strip()[:100]
    status_code = str(data.get("status_code", "")).strip()[:10]
    gross_amount = str(data.get("gross_amount", "")).strip()[:30]
    signature_key = str(data.get("signature_key", "")).strip()
    tx_status = str(data.get("transaction_status", "")).strip()[:40]
    fraud_status = str(data.get("fraud_status", "")).strip()[:30]
    payment_type = str(data.get("payment_type", "")).strip()[:40]
    if not all((gateway_order_id, status_code, gross_amount, signature_key, tx_status)):
        return jsonify(error="missing fields"), 400
    if not verify_midtrans_signature(gateway_order_id, status_code, gross_amount, signature_key):
        log_activity("webhook_invalid_signature", "gateway_order_id=%s" % gateway_order_id)
        return jsonify(error="invalid signature"), 403
    if gateway_order_id.startswith("payment_notif_test_"):
        log_activity("webhook_midtrans_test", gateway_order_id)
        return jsonify(status="ok"), 200
    try:
        paid_amount = Decimal(gross_amount)
    except InvalidOperation:
        return jsonify(error="invalid amount"), 400

    conn = db.get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT p.id, p.order_id, p.gross_amount, o.status AS order_status "
            "FROM payments p JOIN orders o ON o.id = p.order_id "
            "WHERE p.gateway_order_id = %s FOR UPDATE OF p, o",
            (gateway_order_id,))
        row = cur.fetchone()
        if not row:
            conn.rollback()
            return jsonify(error="not found"), 404
        if paid_amount != row["gross_amount"]:
            conn.rollback()
            log_activity("webhook_amount_mismatch",
                         "order_id=%s expected=%s got=%s" % (row["order_id"], row["gross_amount"], paid_amount))
            return jsonify(error="amount mismatch"), 400
        if tx_status == "settlement" or (tx_status == "capture" and fraud_status in ("", "accept")):
            new_pay_status = "lunas-sandbox"
            new_order_status = row["order_status"]
        elif tx_status == "pending":
            new_pay_status = "menunggu-pembayaran"
            new_order_status = row["order_status"]
        elif tx_status in ("deny", "cancel", "expire"):
            new_pay_status = "gagal-atau-kadaluarsa"
            new_order_status = "dibatalkan"
            if row["order_status"] != "dibatalkan":
                cur.execute(
                    "UPDATE products p SET stock = p.stock + oi.quantity "
                    "FROM order_items oi WHERE oi.order_id = %s AND oi.product_id = p.id",
                    (row["order_id"],))
        else:
            new_pay_status = "menunggu-pembayaran"
            new_order_status = row["order_status"]

        cur.execute(
            "UPDATE payments SET transaction_status = %s, fraud_status = %s, "
            "payment_type = %s, raw_notification = %s, updated_at = now() WHERE id = %s",
            (tx_status, fraud_status, payment_type, json.dumps(data)[:2000], row["id"]))
        cur.execute(
            "UPDATE orders SET payment_status = %s, status = %s WHERE id = %s",
            (new_pay_status, new_order_status, row["order_id"]))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
    log_activity("webhook_midtrans_ok", "order_id=%s tx=%s" % (row["order_id"], tx_status))
    return jsonify(status="ok"), 200


# ------------------------------------------------------------------- admin
@app.get("/admin")
@admin_required
def admin_dashboard():
    one = lambda sql: db.query(sql, one=True)["n"]  # noqa: E731
    stats = {
        "customers": one("SELECT COUNT(*) AS n FROM users WHERE role = 'customer'"),
        "products": one("SELECT COUNT(*) AS n FROM products"),
        "orders": one("SELECT COUNT(*) AS n FROM orders"),
        "revenue": one("SELECT COALESCE(SUM(total), 0) AS n FROM orders WHERE status <> 'dibatalkan'"),
        "low_stock": one("SELECT COUNT(*) AS n FROM products WHERE stock <= 5"),
    }
    recent_orders = db.query(
        "SELECT o.id, o.total, o.status, o.created_at, u.name AS customer FROM orders o "
        "JOIN users u ON u.id = o.user_id ORDER BY o.created_at DESC, o.id DESC LIMIT 5")
    alerts = db.query(
        "SELECT action, detail, ip, created_at FROM activity_logs "
        "WHERE action IN ('login_failed', 'login_blocked', 'unauthorized_admin_access', 'csrf_failed', "
        "'mfa_failed', 'mfa_blocked', 'admin_without_mfa') "
        "ORDER BY created_at DESC, id DESC LIMIT 5")
    return render_template("admin/dashboard.html", stats=stats, recent_orders=recent_orders, alerts=alerts)


def parse_product_form(form):
    errors = []
    name = form.get("name", "").strip()
    description = form.get("description", "").strip()
    image_url = form.get("image_url", "").strip()
    category_id = parse_int(form.get("category_id"), 1, 2 ** 31 - 1, None)
    price = parse_price(form.get("price"))
    stock = parse_int(form.get("stock"), 0, 1_000_000, None)
    if not 2 <= len(name) <= 200:
        errors.append("Nama produk harus 2-200 karakter.")
    if len(description) > 5000:
        errors.append("Deskripsi maksimal 5000 karakter.")
    if image_url and not (image_url.startswith("https://") and len(image_url) <= 500):
        errors.append("URL gambar harus diawali https:// dan maksimal 500 karakter.")
    if price is None:
        errors.append("Harga harus angka 0 sampai 1.000.000.000.")
    if stock is None:
        errors.append("Stok harus bilangan bulat 0 sampai 1.000.000.")
    if category_id and not db.query("SELECT 1 AS x FROM categories WHERE id = %s", (category_id,), one=True):
        errors.append("Kategori tidak ditemukan.")
    data = {"name": name, "description": description, "image_url": image_url,
            "category_id": category_id, "price": price, "stock": stock}
    return data, errors


@app.get("/admin/products")
@admin_required
def admin_products():
    rows = db.query("SELECT p.*, c.name AS category_name FROM products p "
                    "LEFT JOIN categories c ON c.id = p.category_id ORDER BY p.id DESC")
    return render_template("admin/products.html", rows=rows)



def _handle_product_image_upload(image_url_fallback):
    file_obj = request.files.get("image_file")
    if not file_obj or not file_obj.filename:
        return image_url_fallback, None
    account = app.config.get("STORAGE_ACCOUNT_NAME", "")
    if not account:
        return image_url_fallback, "Penyimpanan Azure Blob belum dikonfigurasi."
    try:
        data, ext, ctype = blob_storage.validate_image_upload(file_obj)
        blob_name = blob_storage.new_product_blob_name(ext)
        uploaded_url = blob_storage.upload_blob(
            account, app.config["STORAGE_PUBLIC_CONTAINER"], blob_name, data, ctype)
        return uploaded_url, None
    except ValueError as exc:
        return image_url_fallback, str(exc)
    except Exception:
        app.logger.exception("gagal mengunggah gambar produk ke Blob")
        return image_url_fallback, "Gagal mengunggah gambar ke Azure Blob Storage."


@app.route("/admin/products/new", methods=["GET", "POST"])
@admin_required
def admin_product_new():
    categories = db.query("SELECT id, name FROM categories ORDER BY name")
    errors, data = [], {}
    if request.method == "POST":
        data, errors = parse_product_form(request.form)
        uploaded_url, up_err = _handle_product_image_upload(data["image_url"])
        if up_err:
            errors.append(up_err)
        else:
            data["image_url"] = uploaded_url
        if not errors:
            row = db.execute(
                "INSERT INTO products (category_id, name, description, price, stock, image_url) "
                "VALUES (%s, %s, %s, %s, %s, %s) RETURNING id",
                (data["category_id"], data["name"], data["description"], data["price"],
                 data["stock"], data["image_url"]), returning=True)
            log_activity("product_created", "id=%s nama=%s harga=%s stok=%s"
                         % (row["id"], data["name"], data["price"], data["stock"]))
            flash("Produk ditambahkan.", "success")
            return redirect(url_for("admin_products"))
        data = dict(request.form)
    return render_template("admin/product_form.html", product=data, categories=categories,
                           errors=errors, is_new=True)


@app.route("/admin/products/<int:pid>/edit", methods=["GET", "POST"])
@admin_required
def admin_product_edit(pid):
    product = db.query("SELECT * FROM products WHERE id = %s", (pid,), one=True)
    if not product:
        abort(404)
    categories = db.query("SELECT id, name FROM categories ORDER BY name")
    errors = []
    if request.method == "POST":
        data, errors = parse_product_form(request.form)
        uploaded_url, up_err = _handle_product_image_upload(data["image_url"])
        if up_err:
            errors.append(up_err)
        else:
            data["image_url"] = uploaded_url
        if not errors:
            db.execute(
                "UPDATE products SET category_id = %s, name = %s, description = %s, price = %s, "
                "stock = %s, image_url = %s WHERE id = %s",
                (data["category_id"], data["name"], data["description"], data["price"],
                 data["stock"], data["image_url"], pid))
            changes = ["%s %s->%s" % (label, product[col], data[col])
                       for col, label in (("name", "nama"), ("price", "harga"), ("stock", "stok"))
                       if str(product[col]) != str(data[col])]
            log_activity("product_updated", ("id=%s %s" % (pid, "; ".join(changes))).strip())
            flash("Produk diperbarui.", "success")
            return redirect(url_for("admin_products"))
        product = dict(request.form)
    return render_template("admin/product_form.html", product=product, categories=categories,
                           errors=errors, is_new=False)


@app.post("/admin/products/<int:pid>/delete")
@admin_required
def admin_product_delete(pid):
    old = db.query("SELECT name FROM products WHERE id = %s", (pid,), one=True)
    db.execute("DELETE FROM products WHERE id = %s", (pid,))
    log_activity("product_deleted", "id=%s nama=%s" % (pid, old["name"] if old else "-"))
    flash("Produk dihapus.", "info")
    return redirect(url_for("admin_products"))


@app.get("/admin/categories")
@admin_required
def admin_categories():
    rows = db.query("SELECT c.id, c.name, COUNT(p.id) AS product_count FROM categories c "
                    "LEFT JOIN products p ON p.category_id = c.id GROUP BY c.id ORDER BY c.name")
    return render_template("admin/categories.html", rows=rows)


def clean_category_name(raw):
    name = (raw or "").strip()
    return name if 1 <= len(name) <= 100 else None


@app.post("/admin/categories")
@admin_required
def admin_category_add():
    name = clean_category_name(request.form.get("name"))
    if not name:
        flash("Nama kategori harus 1-100 karakter.", "warning")
        return redirect(url_for("admin_categories"))
    try:
        db.execute("INSERT INTO categories (name) VALUES (%s)", (name,))
        log_activity("category_created", name)
        flash("Kategori ditambahkan.", "success")
    except psycopg2.errors.UniqueViolation:
        flash("Nama kategori sudah ada.", "warning")
    return redirect(url_for("admin_categories"))


@app.post("/admin/categories/<int:cid>/edit")
@admin_required
def admin_category_edit(cid):
    name = clean_category_name(request.form.get("name"))
    if not name:
        flash("Nama kategori harus 1-100 karakter.", "warning")
        return redirect(url_for("admin_categories"))
    try:
        db.execute("UPDATE categories SET name = %s WHERE id = %s", (name, cid))
        log_activity("category_updated", "id=%s" % cid)
        flash("Kategori diperbarui.", "success")
    except psycopg2.errors.UniqueViolation:
        flash("Nama kategori sudah ada.", "warning")
    return redirect(url_for("admin_categories"))


@app.post("/admin/categories/<int:cid>/delete")
@admin_required
def admin_category_delete(cid):
    db.execute("DELETE FROM categories WHERE id = %s", (cid,))
    log_activity("category_deleted", "id=%s" % cid)
    flash("Kategori dihapus. Produknya menjadi tanpa kategori.", "info")
    return redirect(url_for("admin_categories"))


@app.get("/admin/customers")
@admin_required
def admin_customers():
    rows = db.query(
        "SELECT u.id, u.name, u.email, u.is_active, u.created_at, COUNT(o.id) AS order_count, "
        "COALESCE(SUM(o.total) FILTER (WHERE o.status <> 'dibatalkan'), 0) AS spent "
        "FROM users u LEFT JOIN orders o ON o.user_id = u.id WHERE u.role = 'customer' "
        "GROUP BY u.id ORDER BY u.created_at DESC")
    return render_template("admin/customers.html", rows=rows)


@app.post("/admin/customers/<int:uid>/toggle")
@admin_required
def admin_customer_toggle(uid):
    row = db.execute("UPDATE users SET is_active = NOT is_active WHERE id = %s AND role = 'customer' "
                     "RETURNING is_active", (uid,), returning=True)
    if not row:
        abort(404)
    log_activity("customer_active_changed", "id=%s active=%s" % (uid, row["is_active"]))
    flash("Status pelanggan diperbarui.", "success")
    return redirect(url_for("admin_customers"))


@app.get("/admin/orders")
@admin_required
def admin_orders():
    status = request.args.get("status", "")
    sql = ("SELECT o.*, u.name AS customer, u.email FROM orders o JOIN users u ON u.id = o.user_id")
    params = []
    if status in ORDER_STATUSES:
        sql += " WHERE o.status = %s"
        params.append(status)
    sql += " ORDER BY o.created_at DESC, o.id DESC LIMIT 200"
    rows = db.query(sql, params)
    return render_template("admin/orders.html", rows=rows, statuses=ORDER_STATUSES,
                           current=status, methods=PAYMENT_METHODS)


@app.post("/admin/orders/<int:oid>/status")
@admin_required
def admin_order_status(oid):
    new_status = request.form.get("status", "")
    if new_status not in ORDER_STATUSES:
        abort(400)
    conn = db.get_db()
    cur = conn.cursor()
    try:
        cur.execute("SELECT status FROM orders WHERE id = %s FOR UPDATE", (oid,))
        order = cur.fetchone()
        if not order:
            conn.rollback()
            abort(404)
        old = order["status"]
        if old == "dibatalkan" and new_status != "dibatalkan":
            conn.rollback()
            flash("Pesanan yang sudah dibatalkan tidak bisa diaktifkan lagi.", "warning")
            return redirect(url_for("admin_orders"))
        if new_status == "dibatalkan" and old != "dibatalkan":
            cur.execute("UPDATE products p SET stock = p.stock + oi.quantity FROM order_items oi "
                        "WHERE oi.order_id = %s AND oi.product_id = p.id", (oid,))
        cur.execute("UPDATE orders SET status = %s WHERE id = %s", (new_status, oid))
        conn.commit()
    except HTTPException:
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()
    log_activity("order_status_changed", "id=%s %s->%s" % (oid, old, new_status))
    flash("Status pesanan diperbarui.", "success")
    return redirect(url_for("admin_orders"))


def _report_queries():
    daily = db.query(
        "SELECT to_char(created_at::date, 'YYYY-MM-DD') AS day, COUNT(*) AS orders, SUM(total) AS revenue "
        "FROM orders WHERE status <> 'dibatalkan' AND created_at >= now() - interval '30 days' "
        "GROUP BY created_at::date ORDER BY created_at::date DESC")
    top = db.query(
        "SELECT oi.product_name, SUM(oi.quantity) AS qty, SUM(oi.quantity * oi.unit_price) AS revenue "
        "FROM order_items oi JOIN orders o ON o.id = oi.order_id WHERE o.status <> 'dibatalkan' "
        "GROUP BY oi.product_name ORDER BY revenue DESC LIMIT 10")
    totals = db.query(
        "SELECT COUNT(*) AS orders, COALESCE(SUM(total), 0) AS revenue FROM orders "
        "WHERE status <> 'dibatalkan'", one=True)
    return daily, top, totals


def _csv_safe(val):
    s = str(val)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@app.get("/admin/report")
@admin_required
def admin_report():
    daily, top, totals = _report_queries()
    return render_template("admin/report.html", daily=daily, top=top, totals=totals,
                           sas_url=None, raw_blob_url=None)


@app.post("/admin/report/export")
@admin_required
def admin_report_export():
    daily, top, totals = _report_queries()
    account = app.config.get("STORAGE_ACCOUNT_NAME", "")
    if not account:
        flash("Azure Blob Storage belum dikonfigurasi.", "warning")
        return render_template("admin/report.html", daily=daily, top=top, totals=totals,
                               sas_url=None, raw_blob_url=None), 503
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Tanggal", "Pesanan", "Pendapatan"])
    for d in daily:
        writer.writerow([_csv_safe(d["day"]), d["orders"], d["revenue"]])
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%d-%H%M%S")
    blob_name = f"reports/laporan-{ts}-{secrets.token_hex(4)}.csv"
    try:
        raw_url = blob_storage.upload_blob(
            account, app.config["STORAGE_PRIVATE_CONTAINER"], blob_name,
            buf.getvalue().encode("utf-8"), "text/csv; charset=utf-8")
        sas_url = blob_storage.generate_blob_sas_url(
            account, app.config["STORAGE_PRIVATE_CONTAINER"], blob_name, ttl_minutes=5)
    except Exception:
        app.logger.exception("gagal mengarsipkan laporan ke Blob privat")
        flash("Gagal mengarsipkan laporan ke Blob privat.", "danger")
        return render_template("admin/report.html", daily=daily, top=top, totals=totals,
                               sas_url=None, raw_blob_url=None), 502
    log_activity("report_exported_sas", blob_name)
    flash("Laporan diarsipkan ke container privat. Tautan SAS berlaku 5 menit.", "success")
    return render_template("admin/report.html", daily=daily, top=top, totals=totals,
                           sas_url=sas_url, raw_blob_url=raw_url)


@app.get("/admin/logs")
@admin_required
def admin_logs():
    action = request.args.get("action", "")
    sql = ("SELECT l.*, u.email AS user_email FROM activity_logs l "
           "LEFT JOIN users u ON u.id = l.user_id")
    params = []
    if re.fullmatch(r"[a-z_]{1,50}", action):
        sql += " WHERE l.action = %s"
        params.append(action)
    sql += " ORDER BY l.created_at DESC, l.id DESC LIMIT 200"
    rows = db.query(sql, params)
    actions = [r["action"] for r in db.query("SELECT DISTINCT action FROM activity_logs ORDER BY action")]
    return render_template("admin/logs.html", rows=rows, actions=actions, current=action)


# ---------------------------------------------------------------- REST API
def product_json(p):
    return {"id": p["id"], "name": p["name"], "description": p["description"],
            "price": float(p["price"]), "stock": p["stock"],
            "category": p["category_name"], "image_url": p["image_url"]}


@app.get("/api/health")
def api_health():
    try:
        db.query("SELECT 1 AS ok", one=True)
        return jsonify(status="ok"), 200
    except Exception:
        app.logger.exception("health check gagal")
        return jsonify(status="error"), 503


@app.get("/api/products")
def api_products():
    q = request.args.get("q", "").strip()[:100]
    items = search_products(q, request.args.get("category", type=int))
    return jsonify([product_json(p) for p in items])


@app.get("/api/products/<int:pid>")
def api_product(pid):
    p = db.query("SELECT p.*, c.name AS category_name FROM products p "
                 "LEFT JOIN categories c ON c.id = p.category_id WHERE p.id = %s", (pid,), one=True)
    if not p:
        return jsonify(error="not found"), 404
    return jsonify(product_json(p))


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)