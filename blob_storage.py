"""Helper Azure Blob Storage via Managed Identity (IMDS) & User Delegation SAS."""
import base64
import datetime
import hashlib
import hmac
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid

API_VERSION = "2023-11-03"
MAX_IMAGE_BYTES = 2 * 1024 * 1024


def validate_image_upload(file_storage):
    """Validasi gambar berdasarkan magic bytes (bukan ekstensi/Content-Type) dan ukuran."""
    if not file_storage or not getattr(file_storage, "filename", ""):
        return None, None, None
    data = file_storage.read(MAX_IMAGE_BYTES + 1)
    if not data:
        return None, None, None
    if len(data) > MAX_IMAGE_BYTES:
        raise ValueError("Ukuran gambar maksimal 2 MB.")
    if data[:3] == b"\xff\xd8\xff":
        return data, "jpg", "image/jpeg"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return data, "png", "image/png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return data, "webp", "image/webp"
    raise ValueError("Format gambar harus JPG, PNG, atau WebP yang valid.")


def _imds_storage_token():
    imds = os.environ.get("IMDS_TOKEN_URL", "http://169.254.169.254/metadata/identity/oauth2/token")
    if urllib.parse.urlparse(imds).scheme not in ("http", "https"):
        raise RuntimeError("Alamat IMDS tidak valid")
    query = urllib.parse.urlencode({"api-version": "2018-02-01", "resource": "https://storage.azure.com/"})
    req = urllib.request.Request(imds + "?" + query, headers={"Metadata": "true"})
    with urllib.request.urlopen(req, timeout=5) as resp:  # nosec B310 - skema divalidasi di atas
        return json.load(resp)["access_token"]


def _validate_account_and_blob(account, container, blob_name):
    if not re.fullmatch(r"[a-z0-9]{3,24}", account or ""):
        raise ValueError("Nama Storage Account tidak valid")
    if not re.fullmatch(r"[a-z0-9-]{3,63}", container or ""):
        raise ValueError("Nama container tidak valid")
    if not blob_name or ".." in blob_name or blob_name.startswith("/"):
        raise ValueError("Nama blob tidak valid")


def upload_blob(account, container, blob_name, data, content_type="application/octet-stream"):
    _validate_account_and_blob(account, container, blob_name)
    token = _imds_storage_token()
    url = f"https://{account}.blob.core.windows.net/{container}/{blob_name}"
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": "Bearer " + token,
            "x-ms-version": API_VERSION,
            "x-ms-blob-type": "BlockBlob",
            "Content-Type": content_type,
        },
        method="PUT",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310 - URL https dibangun dari nama tervalidasi
        if resp.status not in (200, 201):
            raise RuntimeError("Gagal mengunggah ke Blob Storage")
    return url


def _xml_tag(xml_text, tag):
    m = re.search(rf"<{tag}>([^<]+)</{tag}>", xml_text)
    if not m:
        raise RuntimeError(f"Tag {tag} tidak ditemukan pada User Delegation Key")
    return m.group(1).strip()


def _get_user_delegation_key(account, token, start_iso, expiry_iso):
    url = f"https://{account}.blob.core.windows.net/?restype=service&comp=userdelegationkey"
    body = f"<KeyInfo><Start>{start_iso}</Start><Expiry>{expiry_iso}</Expiry></KeyInfo>".encode()
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Authorization": "Bearer " + token,
            "x-ms-version": API_VERSION,
            "Content-Type": "application/xml",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:  # nosec B310 - URL https dibangun dari nama tervalidasi
        xml_text = resp.read().decode("utf-8")
    return {
        "oid": _xml_tag(xml_text, "SignedOid"),
        "tid": _xml_tag(xml_text, "SignedTid"),
        "start": _xml_tag(xml_text, "SignedStart"),
        "expiry": _xml_tag(xml_text, "SignedExpiry"),
        "service": _xml_tag(xml_text, "SignedService"),
        "version": _xml_tag(xml_text, "SignedVersion"),
        "value": _xml_tag(xml_text, "Value"),
    }


def build_user_delegation_sas(account, container, blob_name, key_info, start_iso, expiry_iso, perms="r"):
    """Bangun URL User Delegation SAS (HTTPS-only) dari delegation key Azure AD."""
    _validate_account_and_blob(account, container, blob_name)
    canonical_resource = f"/blob/{account}/{container}/{blob_name}"
    string_to_sign = "\n".join([
        perms,                   # signedPermissions
        start_iso,               # signedStart
        expiry_iso,              # signedExpiry
        canonical_resource,      # canonicalizedResource
        key_info["oid"],         # signedKeyObjectId
        key_info["tid"],         # signedKeyTenantId
        key_info["start"],       # signedKeyStart
        key_info["expiry"],      # signedKeyExpiry
        key_info["service"],     # signedKeyService
        key_info["version"],     # signedKeyVersion
        "",                      # signedAuthorizedUserObjectId
        "",                      # signedUnauthorizedUserObjectId
        "",                      # signedCorrelationId
        "",                      # signedEncryptionScope
        "",                      # signedIP
        "https",                 # signedProtocol
        API_VERSION,             # signedVersion
        "b",                     # signedResource
        "",                      # signedSnapshotTime
        "",                      # rscc
        "",                      # rscd
        "",                      # rsce
        "",                      # rscl
        "",                      # rsct
    ])
    sig = base64.b64encode(
        hmac.new(base64.b64decode(key_info["value"]), string_to_sign.encode("utf-8"), hashlib.sha256).digest()
    ).decode("utf-8")
    params = urllib.parse.urlencode({
        "sv": API_VERSION,
        "sr": "b",
        "sp": perms,
        "st": start_iso,
        "se": expiry_iso,
        "spr": "https",
        "skoid": key_info["oid"],
        "sktid": key_info["tid"],
        "skt": key_info["start"],
        "ske": key_info["expiry"],
        "sks": key_info["service"],
        "skv": key_info["version"],
        "sig": sig,
    })
    return f"https://{account}.blob.core.windows.net/{container}/{blob_name}?{params}"


def generate_blob_sas_url(account, container, blob_name, ttl_minutes=5):
    _validate_account_and_blob(account, container, blob_name)
    now = datetime.datetime.now(datetime.timezone.utc)
    start_iso = (now - datetime.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    expiry_iso = (now + datetime.timedelta(minutes=ttl_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    token = _imds_storage_token()
    key_info = _get_user_delegation_key(account, token, start_iso, expiry_iso)
    return build_user_delegation_sas(account, container, blob_name, key_info, start_iso, expiry_iso, perms="r")


def new_product_blob_name(ext):
    return f"products/{uuid.uuid4().hex}.{ext}"