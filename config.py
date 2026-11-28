import os


class Config:
    # Semua rahasia dibaca dari environment variable, tidak ada di source code.
    SECRET_KEY = os.environ["SECRET_KEY"]
    if len(SECRET_KEY) < 32:
        raise RuntimeError("SECRET_KEY minimal 32 karakter")
    # Kunci Fernet untuk mengenkripsi rahasia TOTP di database (terpisah dari SECRET_KEY).
    MFA_ENC_KEY = os.environ["MFA_ENC_KEY"]
    DATABASE_URL = os.environ["DATABASE_URL"]

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Set COOKIE_SECURE=0 hanya untuk uji lokal tanpa HTTPS.
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"
    PERMANENT_SESSION_LIFETIME = 1800  # detik (30 menit)
    MAX_CONTENT_LENGTH = 1_000_000
    WTF_CSRF_TIME_LIMIT = 3600
