#!/usr/bin/env python3
"""Membuat rahasia sementara khusus CI dan menuliskannya ke berkas env GitHub Actions.

Tidak ada rahasia sungguhan di sini: semua nilai acak dan hanya hidup selama satu job.
Pemakaian: python ci/make_ci_env.py "$GITHUB_ENV"
"""
import base64
import os
import secrets
import sys

target = sys.argv[1]
values = {
    "SECRET_KEY": secrets.token_urlsafe(48),
    "MFA_ENC_KEY": base64.urlsafe_b64encode(os.urandom(32)).decode(),
    "ADMIN_EMAIL": "admin@ci.invalid",
    "ADMIN_PASSWORD": secrets.token_urlsafe(18),
    "DATABASE_URL": os.environ.get("CI_DATABASE_URL", "postgresql://ci@127.0.0.1:5432/ecommerce_ci"),
    "COOKIE_SECURE": "0",
}
with open(target, "a", encoding="utf-8") as fh:
    for key, value in values.items():
        fh.write("%s=%s\n" % (key, value))
for key in ("SECRET_KEY", "MFA_ENC_KEY", "ADMIN_PASSWORD"):
    print("::add-mask::" + values[key])
