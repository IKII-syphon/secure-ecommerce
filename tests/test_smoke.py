"""Uji asap minimal: memastikan skrip pendukung CI bisa diimpor dan berperilaku benar.
Berkas uji fungsional yang lebih lengkap (login, checkout, dst.) menyusul di PR berikutnya.
"""
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "ci"))


def test_check_sarif_fails_closed_on_missing_file(tmp_path):
    import check_sarif
    assert check_sarif.main(str(tmp_path)) != 0  # folder kosong = dianggap gagal, bukan lolos diam-diam


def test_check_zap_detects_high_risk(tmp_path):
    import json
    import check_zap

    report = {"site": [{"alerts": [{"name": "SQL Injection", "riskcode": "3", "count": "1"}]}]}
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(report))
    assert check_zap.main(str(p)) == 1


def test_check_zap_passes_without_high_risk(tmp_path):
    import json
    import check_zap

    report = {"site": [{"alerts": [{"name": "Info header", "riskcode": "1", "count": "1"}]}]}
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(report))
    assert check_zap.main(str(p)) == 0
