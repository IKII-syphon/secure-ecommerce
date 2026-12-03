#!/usr/bin/env python3
"""Gagalkan pipeline jika laporan OWASP ZAP (JSON) memuat peringatan risiko High.

Pemakaian: python ci/check_zap.py zap/zap-report.json
"""
import json
import sys

NAMES = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}


def main(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    alerts = [a for site in data.get("site", []) for a in site.get("alerts", [])]
    counts = {}
    print("Peringatan OWASP ZAP: %d jenis" % len(alerts))
    for a in sorted(alerts, key=lambda a: -int(a.get("riskcode", 0))):
        code = str(a.get("riskcode", "0"))
        counts[code] = counts.get(code, 0) + 1
        print("  [%s] %s (%s lokasi)" % (NAMES.get(code, code), a.get("name", "?"), a.get("count", "?")))
    print("Ringkasan:", ", ".join("%s=%d" % (NAMES[c], counts.get(c, 0)) for c in ("3", "2", "1", "0")))
    if counts.get("3"):
        print("GAGAL: ada peringatan risiko High.")
        return 1
    print("LOLOS: tidak ada peringatan risiko High.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
