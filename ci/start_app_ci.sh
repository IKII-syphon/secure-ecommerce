#!/usr/bin/env bash
# Menyiapkan database CI, mengisi data awal, lalu menjalankan aplikasi untuk uji DAST.
set -euo pipefail

python seed.py
nohup gunicorn --workers 2 --bind 127.0.0.1:5000 app:app > gunicorn-ci.log 2>&1 &

for _ in $(seq 1 30); do
  if curl -fsS -o /dev/null http://127.0.0.1:5000/; then
    echo "aplikasi siap di http://127.0.0.1:5000"
    exit 0
  fi
  sleep 1
done
echo "aplikasi gagal start"
tail -n 50 gunicorn-ci.log
exit 1
