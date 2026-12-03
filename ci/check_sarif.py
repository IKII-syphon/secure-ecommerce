#!/usr/bin/env python3
"""Gagalkan pipeline jika ada temuan tingkat tinggi di berkas SARIF (hasil CodeQL).

Tingkat tinggi = skor security-severity >= 7.0 (High dan Critical di GitHub), atau,
jika aturan tidak punya skor, level "error".
Pemakaian: python ci/check_sarif.py <folder-atau-berkas.sarif>
"""
import glob
import json
import os
import sys

HIGH = 7.0


def severity_map(run):
    scores = {}
    tool = run.get("tool", {})
    for comp in [tool.get("driver", {})] + (tool.get("extensions") or []):
        for rule in comp.get("rules") or []:
            raw = (rule.get("properties") or {}).get("security-severity")
            if raw is None:
                continue
            try:
                scores[rule["id"]] = float(raw)
            except (ValueError, KeyError):
                pass
    return scores


def label(score):
    if score is None:
        return "-"
    if score >= 9.0:
        return "Critical"
    if score >= HIGH:
        return "High"
    if score >= 4.0:
        return "Medium"
    return "Low"


def main(path):
    if os.path.isdir(path):
        files = sorted(glob.glob(os.path.join(path, "**", "*.sarif"), recursive=True))
    else:
        files = [path]
    if not files:
        print("GAGAL: tidak ada berkas SARIF di %s" % path)
        return 2

    rows = []
    for name in files:
        with open(name, encoding="utf-8") as fh:
            data = json.load(fh)
        for run in data.get("runs", []):
            scores = severity_map(run)
            for res in run.get("results") or []:
                if res.get("suppressions"):
                    continue
                rule_id = res.get("ruleId", "?")
                score = scores.get(rule_id)
                level = res.get("level", "warning")
                is_high = (score is not None and score >= HIGH) or (score is None and level == "error")
                loc = ""
                locs = res.get("locations") or []
                if locs:
                    phys = locs[0].get("physicalLocation", {})
                    loc = "%s:%s" % (phys.get("artifactLocation", {}).get("uri", "?"),
                                     phys.get("region", {}).get("startLine", "?"))
                rows.append((is_high, label(score), score, rule_id, loc, (res.get("message") or {}).get("text", "")[:100]))

    high = [r for r in rows if r[0]]
    print("Temuan CodeQL: %d total, %d tingkat tinggi" % (len(rows), len(high)))
    for is_high, lab, score, rule_id, loc, msg in sorted(rows, key=lambda r: (not r[0], -(r[2] or 0))):
        print("  [%s%s] %s  %s  %s" % ("GAGAL " if is_high else "", lab, rule_id, loc, msg))
    if high:
        print("GAGAL: ada temuan tingkat tinggi. Perbaiki kode, jangan menurunkan ambang.")
        return 1
    print("LOLOS: tidak ada temuan tingkat tinggi.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
