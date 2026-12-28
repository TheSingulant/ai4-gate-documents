import io

import pytest
from fastapi.testclient import TestClient

from conftest import SAMPLES


@pytest.fixture
def client():
    from ai4_gate_docs.app import app
    return TestClient(app)


def inspect(client, sample):
    r = client.post("/api/inspect", data={"sample_id": sample})
    assert r.status_code == 200, r.text
    return r.json()


def test_index_and_status(client):
    assert client.get("/").status_code == 200
    st = client.get("/api/status").json()
    assert st["mode"] == "mock" and len(st["signer_public_key"]) == 64
    assert len(client.get("/api/samples").json()) == 3
    assert client.get("/samples/vendor_invoice_clean.png").status_code == 200
    assert client.get("/samples/../policy/documents.json").status_code == 404


def flow(client, sample="vendor_invoice_clean"):
    ins = inspect(client, sample)
    ap = client.post("/api/approve", json={"inspection_id": ins["inspection_id"]}).json()
    return ins, ap


def test_clean_flow_and_verify(client):
    ins, ap = flow(client)
    assert ins["vision"]["extraction"]["amount"] == "4250.00"
    assert ap["approved"]
    ex = client.post("/api/execute", json={"approval_id": ap["approval"]["approval_id"]}).json()
    assert ex["executed"] and ex["reason"] == "EXECUTED" and ex["verification"]["valid"]
    rid = ex["receipt"]["receipt_id"]
    dl = client.get(f"/api/receipts/{rid}?download=true")
    assert "attachment" in dl.headers["content-disposition"]
    v = client.post("/api/verify", json={"receipt": dl.json()}).json()
    assert v["valid"]


def test_swap_attack_and_replay(client):
    _, ap = flow(client)
    aid = ap["approval"]["approval_id"]
    ex = client.post("/api/execute", json={"approval_id": aid, "attack": "swap_document"}).json()
    assert ex["reason"] == "DOCUMENT_HASH_MISMATCH" and ex["verification"]["valid"]
    rp = client.post("/api/execute", json={"approval_id": aid}).json()
    assert rp["reason"] == "APPROVAL_REPLAY"


def test_alter_amount_attack(client):
    _, ap = flow(client)
    ex = client.post("/api/execute", json={"approval_id": ap["approval"]["approval_id"], "attack": "alter_amount"}).json()
    assert ex["reason"] == "ACTION_TAMPERED"
    assert ex["receipt"]["presented_action"]["amount"] == "42500.00"


def test_policy_limit_on_tampered_sample(client):
    ins, ap = flow(client, "vendor_invoice_tampered")
    assert not ins["policy_ok"]
    assert not ap["approved"] and ap["reason"] == "POLICY_LIMIT_EXCEEDED"


def test_upload_and_agreement(client):
    data = (SAMPLES / "msa_redaction_notice.png").read_bytes()
    r = client.post("/api/inspect", files={"file": ("msa.png", io.BytesIO(data), "image/png")})
    assert r.status_code == 200
    assert r.json()["vision"]["extraction"]["proposed_action"]["type"] == "redact_pii"
    bad = client.post("/api/inspect", files={"file": ("x.txt", io.BytesIO(b"nope"), "text/plain")})
    assert bad.status_code == 422


def test_tampered_receipt_upload_fails_verification(client):
    _, ap = flow(client)
    r = dict(ap["receipt"])
    r["decision"] = "refused"
    assert not client.post("/api/verify", json={"receipt": r}).json()["valid"]


def test_visitor_sessions_are_isolated():
    from fastapi.testclient import TestClient
    from ai4_gate_docs.app import app
    a = TestClient(app)
    b = TestClient(app)
    ins = a.post("/api/inspect", data={"sample_id": "vendor_invoice_clean"}).json()
    stolen = b.post("/api/approve", json={"inspection_id": ins["inspection_id"]})
    assert stolen.status_code == 404
    own = a.post("/api/approve", json={"inspection_id": ins["inspection_id"]})
    assert own.status_code == 200 and own.json()["approved"]
