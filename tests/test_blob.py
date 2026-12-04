"""Uji otomatis untuk validasi upload Blob Storage dan User Delegation SAS."""
import io
import os
import pathlib
import sys
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("SECRET_KEY", "ci-test-secret-key-minimum-32-characters-long")
os.environ.setdefault("MFA_ENC_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
os.environ.setdefault("DATABASE_URL", "postgresql://ci@localhost:5432/ecommerce_ci")
os.environ.setdefault("COOKIE_SECURE", "0")

import blob_storage  # noqa: E402


class _FakeFile:
    def __init__(self, filename, payload):
        self.filename = filename
        self._buf = io.BytesIO(payload)

    def read(self, n=-1):
        return self._buf.read(n)


def test_validate_image_accepts_png_and_jpeg():
    png = b"\x89PNG\r\n\x1a\n" + b"0" * 32
    data, ext, ctype = blob_storage.validate_image_upload(_FakeFile("foto.png", png))
    assert ext == "png" and ctype == "image/png" and len(data) == len(png)

    jpg = b"\xff\xd8\xff\xe0" + b"0" * 32
    _, ext2, ctype2 = blob_storage.validate_image_upload(_FakeFile("foto.jpg", jpg))
    assert ext2 == "jpg" and ctype2 == "image/jpeg"


def test_validate_image_rejects_svg_or_fake_extension():
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    try:
        blob_storage.validate_image_upload(_FakeFile("jahat.png", svg))
        assert False, "Harusnya ditolak"
    except ValueError as exc:
        assert "JPG, PNG, atau WebP" in str(exc)


def test_validate_image_rejects_oversized():
    big = b"\x89PNG\r\n\x1a\n" + b"A" * (blob_storage.MAX_IMAGE_BYTES + 10)
    try:
        blob_storage.validate_image_upload(_FakeFile("besar.png", big))
        assert False, "Harusnya ditolak"
    except ValueError as exc:
        assert "2 MB" in str(exc)


def test_user_delegation_sas_https_readonly():
    key_info = {
        "oid": "11111111-1111-1111-1111-111111111111",
        "tid": "22222222-2222-2222-2222-222222222222",
        "start": "2026-12-04T00:00:00Z",
        "expiry": "2026-12-04T01:00:00Z",
        "service": "b",
        "version": "2023-11-03",
        "value": "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=",
    }
    sas_url = blob_storage.build_user_delegation_sas(
        "tbirumartkel8", "internal-docs", "reports/test.csv",
        key_info, "2026-12-04T00:00:00Z", "2026-12-04T00:05:00Z", perms="r")
    parsed = urllib.parse.urlparse(sas_url)
    qs = urllib.parse.parse_qs(parsed.query)
    assert parsed.scheme == "https"
    assert qs["sp"] == ["r"]
    assert qs["spr"] == ["https"]
    assert qs["sr"] == ["b"]
    assert "sig" in qs and len(qs["sig"][0]) > 10