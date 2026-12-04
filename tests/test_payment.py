"""8 skenario uji otomatis untuk verifikasi webhook dan pembayaran sandbox Midtrans."""
import hashlib
import os
import pathlib
import sys
from decimal import Decimal

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

os.environ.setdefault("SECRET_KEY", "ci-test-secret-key-minimum-32-characters-long")
os.environ.setdefault("MFA_ENC_KEY", "MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=")
os.environ.setdefault("DATABASE_URL", "postgresql://ci@localhost:5432/ecommerce_ci")
os.environ.setdefault("COOKIE_SECURE", "0")
os.environ["MIDTRANS_SERVER_KEY"] = "SB-Mid-server-TESTKEY123456"

import app as app_mod  # noqa: E402


def _sign(order_id, status_code, gross_amount, server_key="SB-Mid-server-TESTKEY123456"):
    raw = f"{order_id}{status_code}{gross_amount}{server_key}".encode()
    return hashlib.sha512(raw).hexdigest()


class _FakeCursor:
    def __init__(self, state):
        self.state = state
        self._row = None

    def execute(self, sql, params=()):
        s = " ".join(sql.split())
        if s.startswith("SELECT p.id, p.order_id, p.gross_amount"):
            gid = params[0]
            p = self.state["payments"].get(gid)
            if p:
                o = self.state["orders"][p["order_id"]]
                self._row = {
                    "id": p["id"],
                    "order_id": p["order_id"],
                    "gross_amount": p["gross_amount"],
                    "order_status": o["status"],
                }
            else:
                self._row = None
        elif s.startswith("UPDATE products p SET stock = p.stock + oi.quantity"):
            oid = params[0]
            for it in self.state["order_items"]:
                if it["order_id"] == oid:
                    self.state["products"][it["product_id"]] += it["quantity"]
        elif s.startswith("UPDATE payments SET"):
            tx, fraud, ptype, _raw, pid = params
            for p in self.state["payments"].values():
                if p["id"] == pid:
                    p["transaction_status"] = tx
                    p["fraud_status"] = fraud
                    p["payment_type"] = ptype
        elif s.startswith("UPDATE orders SET payment_status"):
            pstat, ostat, oid = params
            self.state["orders"][oid]["payment_status"] = pstat
            self.state["orders"][oid]["status"] = ostat

    def fetchone(self):
        return self._row

    def close(self):
        pass


class _FakeConn:
    def __init__(self, state):
        self.state = state
        self.committed = False
        self.rolled_back = False

    def cursor(self):
        return _FakeCursor(self.state)

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


def _setup_state(monkeypatch):
    state = {
        "payments": {
            "BM-1-abcd1234": {
                "id": 10,
                "order_id": 1,
                "gross_amount": Decimal("50000.00"),
                "transaction_status": "pending",
                "fraud_status": "",
                "payment_type": "",
            }
        },
        "orders": {1: {"status": "baru", "payment_status": "menunggu-pembayaran"}},
        "order_items": [{"order_id": 1, "product_id": 7, "quantity": 2}],
        "products": {7: 8},
        "logs": [],
    }
    conn = _FakeConn(state)
    monkeypatch.setattr(app_mod.db, "get_db", lambda: conn)
    monkeypatch.setattr(
        app_mod,
        "log_activity",
        lambda action, detail="", user_id=None: state["logs"].append((action, detail)),
    )
    app_mod.app.config["MIDTRANS_SERVER_KEY"] = "SB-Mid-server-TESTKEY123456"
    app_mod.app.config["TESTING"] = True
    return state, app_mod.app.test_client()


def test_1_verify_signature_valid():
    sig = _sign("BM-1-abcd1234", "200", "50000.00")
    assert app_mod.verify_midtrans_signature("BM-1-abcd1234", "200", "50000.00", sig) is True


def test_2_fake_webhook_rejected_403(monkeypatch):
    state, client = _setup_state(monkeypatch)
    resp = client.post("/webhooks/midtrans", json={
        "order_id": "BM-1-abcd1234",
        "status_code": "200",
        "gross_amount": "50000.00",
        "transaction_status": "settlement",
        "signature_key": "0" * 128,
    })
    assert resp.status_code == 403
    assert state["orders"][1]["payment_status"] == "menunggu-pembayaran"
    assert ("webhook_invalid_signature", "gateway_order_id=BM-1-abcd1234") in state["logs"]


def test_3_missing_fields_rejected_400(monkeypatch):
    _, client = _setup_state(monkeypatch)
    resp = client.post("/webhooks/midtrans", json={"order_id": "BM-1-abcd1234"})
    assert resp.status_code == 400


def test_4_amount_mismatch_rejected_400(monkeypatch):
    state, client = _setup_state(monkeypatch)
    sig = _sign("BM-1-abcd1234", "200", "100.00")
    resp = client.post("/webhooks/midtrans", json={
        "order_id": "BM-1-abcd1234",
        "status_code": "200",
        "gross_amount": "100.00",
        "transaction_status": "settlement",
        "signature_key": sig,
    })
    assert resp.status_code == 400
    assert state["orders"][1]["payment_status"] == "menunggu-pembayaran"
    assert any(a == "webhook_amount_mismatch" for a, _ in state["logs"])


def test_5_settlement_marks_paid(monkeypatch):
    state, client = _setup_state(monkeypatch)
    sig = _sign("BM-1-abcd1234", "200", "50000.00")
    resp = client.post("/webhooks/midtrans", json={
        "order_id": "BM-1-abcd1234",
        "status_code": "200",
        "gross_amount": "50000.00",
        "transaction_status": "settlement",
        "payment_type": "qris",
        "signature_key": sig,
    })
    assert resp.status_code == 200
    assert state["orders"][1]["payment_status"] == "lunas-sandbox"
    assert state["payments"]["BM-1-abcd1234"]["payment_type"] == "qris"


def test_6_capture_accept_marks_paid(monkeypatch):
    state, client = _setup_state(monkeypatch)
    sig = _sign("BM-1-abcd1234", "200", "50000.00")
    resp = client.post("/webhooks/midtrans", json={
        "order_id": "BM-1-abcd1234",
        "status_code": "200",
        "gross_amount": "50000.00",
        "transaction_status": "capture",
        "fraud_status": "accept",
        "payment_type": "credit_card",
        "signature_key": sig,
    })
    assert resp.status_code == 200
    assert state["orders"][1]["payment_status"] == "lunas-sandbox"


def test_7_expire_cancels_order_and_restores_stock(monkeypatch):
    state, client = _setup_state(monkeypatch)
    sig = _sign("BM-1-abcd1234", "202", "50000.00")
    resp = client.post("/webhooks/midtrans", json={
        "order_id": "BM-1-abcd1234",
        "status_code": "202",
        "gross_amount": "50000.00",
        "transaction_status": "expire",
        "signature_key": sig,
    })
    assert resp.status_code == 200
    assert state["orders"][1]["status"] == "dibatalkan"
    assert state["orders"][1]["payment_status"] == "gagal-atau-kadaluarsa"
    assert state["products"][7] == 10


def test_8_replay_expire_does_not_double_restore_stock(monkeypatch):
    state, client = _setup_state(monkeypatch)
    sig = _sign("BM-1-abcd1234", "202", "50000.00")
    payload = {
        "order_id": "BM-1-abcd1234",
        "status_code": "202",
        "gross_amount": "50000.00",
        "transaction_status": "expire",
        "signature_key": sig,
    }
    assert client.post("/webhooks/midtrans", json=payload).status_code == 200
    assert client.post("/webhooks/midtrans", json=payload).status_code == 200
    assert state["products"][7] == 10