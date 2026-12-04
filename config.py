import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

# Nama rahasia di Azure Key Vault (hanya huruf, angka, dan strip).
# Ini hanya NAMA rahasia di Key Vault, bukan nilainya.
KV_SECRET_NAMES = {
    "SECRET_KEY": "secret-key",  # nosec B105
    "MFA_ENC_KEY": "mfa-enc-key",
    "DATABASE_URL": "database-url",
}
OPTIONAL_KV_SECRET_NAMES = {
    "MIDTRANS_SERVER_KEY": "midtrans-server-key",  # nosec B105
    "MIDTRANS_SIGNATURE_KEY": "midtrans-signature-key",  # nosec B105
}


def _http_json(req, tries=3):
    # Hanya http/https (IMDS memakai http di alamat tautan-lokal); skema lain ditolak.
    if urllib.parse.urlparse(req.full_url).scheme not in ("http", "https"):
        raise RuntimeError("Alamat layanan rahasia tidak valid")
    last = "tidak diketahui"
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310 - skema sudah dibatasi di atas
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            last = "HTTP %s" % exc.code
            if exc.code in (400, 401, 403, 404):  # salah izin atau nama: mengulang tidak membantu
                break
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            last = type(exc).__name__
        time.sleep(1 + attempt)
    # Pesan sengaja tidak memuat isi respons agar tidak ada rahasia yang bocor ke log.
    raise RuntimeError("Gagal mengambil rahasia dari Key Vault (%s)" % last)


def _keyvault_secrets(vault, names):
    """Ambil rahasia memakai Managed Identity VM (tanpa password tersimpan di server)."""
    imds = os.environ.get("IMDS_TOKEN_URL", "http://169.254.169.254/metadata/identity/oauth2/token")
    query = urllib.parse.urlencode({"api-version": "2018-02-01", "resource": "https://vault.azure.net"})
    token = _http_json(urllib.request.Request(imds + "?" + query, headers={"Metadata": "true"}))["access_token"]
    base = os.environ.get("KEYVAULT_URL") or "https://%s.vault.azure.net" % vault
    found = {}
    for name in names:
        req = urllib.request.Request(
            "%s/secrets/%s?api-version=7.4" % (base, name),
            headers={"Authorization": "Bearer " + token})
        found[name] = _http_json(req)["value"]
    return found


# Jika KEYVAULT_NAME diisi, semua rahasia dibaca dari Key Vault dan nilai di environment diabaikan.
# Jika kosong (uji lokal), rahasia dibaca dari environment variable seperti sebelumnya.
_VAULT = os.environ.get("KEYVAULT_NAME", "").strip()
if _VAULT:
    if not re.fullmatch(r"[0-9A-Za-z-]{3,24}", _VAULT):
        raise RuntimeError("KEYVAULT_NAME tidak valid")
    _fetched = _keyvault_secrets(_VAULT, KV_SECRET_NAMES.values())
    _values = {env: _fetched[kv] for env, kv in KV_SECRET_NAMES.items()}
    for env, kv in OPTIONAL_KV_SECRET_NAMES.items():
        try:
            _values[env] = _keyvault_secrets(_VAULT, [kv])[kv]
        except RuntimeError as exc:
            if "HTTP 404" in str(exc):
                _values[env] = ""
            else:
                raise
else:
    _values = {env: os.environ[env] for env in KV_SECRET_NAMES}
    for env in OPTIONAL_KV_SECRET_NAMES:
        _values[env] = os.environ.get(env, "")


class Config:
    SECRET_KEY = _values["SECRET_KEY"]
    if len(SECRET_KEY) < 32:
        raise RuntimeError("SECRET_KEY minimal 32 karakter")
    # Kunci Fernet untuk mengenkripsi rahasia TOTP di database (terpisah dari SECRET_KEY).
    MFA_ENC_KEY = _values["MFA_ENC_KEY"]
    DATABASE_URL = _values["DATABASE_URL"]
    MIDTRANS_SERVER_KEY = _values["MIDTRANS_SERVER_KEY"]
    MIDTRANS_SIGNATURE_KEY = _values["MIDTRANS_SIGNATURE_KEY"]
    MIDTRANS_SNAP_URL = os.environ.get(
        "MIDTRANS_SNAP_URL",
        "https://app.sandbox.midtrans.com/snap/v1/transactions",
    )

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    # Set COOKIE_SECURE=0 hanya untuk uji lokal tanpa HTTPS.
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") == "1"
    PERMANENT_SESSION_LIFETIME = 1800  # detik (30 menit)
    MAX_CONTENT_LENGTH = 3_000_000
    STORAGE_ACCOUNT_NAME = os.environ.get("STORAGE_ACCOUNT_NAME", "").strip()
    STORAGE_PUBLIC_CONTAINER = os.environ.get("STORAGE_PUBLIC_CONTAINER", "product-images")
    STORAGE_PRIVATE_CONTAINER = os.environ.get("STORAGE_PRIVATE_CONTAINER", "internal-docs")
    WTF_CSRF_TIME_LIMIT = 3600
    APPINSIGHTS_CONNECTION_STRING = os.environ.get("APPINSIGHTS_CONNECTION_STRING", "").strip()