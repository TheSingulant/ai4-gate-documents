"""Regression tests for the adversarial review fixes."""
import json
import os
import stat

import pytest

from ai4_gate_docs import gate as G
from ai4_gate_docs.verify import verify_receipt
from conftest import inspect_into, load


def approved(gate, name="vendor_invoice_clean.png"):
    rec = inspect_into(gate, name)
    res = gate.approve(rec.inspection_id, rec.approval_digest)
    assert res["approved"], res
    return rec, res["approval"]["approval_id"], res


def test_reviewed_digest_must_match(gate):
    rec = inspect_into(gate, "vendor_invoice_clean.png")
    res = gate.approve(rec.inspection_id, "0" * 64)
    assert not res["approved"] and res["reason"] == G.APPROVAL_DIGEST_MISMATCH
    assert res["receipt"]["approval_id"] is None
    assert verify_receipt(res["receipt"], gate.signer.public_key_hex).valid
    assert gate.approve(rec.inspection_id, rec.approval_digest)["approved"]


def test_unsupported_model_action_refused(gate):
    from ai4_gate_docs.vision import Inspection, inspect_document
    data = load("vendor_invoice_clean.png")
    base = inspect_document(data, "mock")
    extraction = {**base.extraction, "proposed_action": {**base.extraction["proposed_action"],
                                                        "type": "unsupported_action:wire_everything"}}
    ins = Inspection(base.document_sha256, base.media_type, base.page_png_sha256, extraction, "mock",
                     base.model_id, 0, base.provider)
    rec = gate.register_inspection(ins, data)
    res = gate.approve(rec.inspection_id)
    assert not res["approved"] and res["reason"] == G.POLICY_LIMIT_EXCEEDED


def _with_action(gate, **changes):
    from ai4_gate_docs.vision import Inspection, inspect_document
    data = load("vendor_invoice_clean.png")
    base = inspect_document(data, "mock")
    extraction = {**base.extraction, "proposed_action": {**base.extraction["proposed_action"], **changes}}
    ins = Inspection(base.document_sha256, base.media_type, base.page_png_sha256, extraction, "mock",
                     base.model_id, 0, base.provider)
    return gate.register_inspection(ins, data)


def test_payment_must_match_invoice_amount(gate):
    rec = _with_action(gate, amount="4200.00")
    res = gate.approve(rec.inspection_id)
    assert not res["approved"] and res["reason"] == G.PROPOSAL_INCONSISTENT
    assert verify_receipt(res["receipt"], gate.signer.public_key_hex).valid


def test_payment_recipient_must_match_vendor(gate):
    rec = _with_action(gate, recipient="Northline Records Services")
    res = gate.approve(rec.inspection_id)
    assert not res["approved"] and res["reason"] == G.PROPOSAL_INCONSISTENT


def test_caller_mutation_does_not_change_stored_inspection(gate):
    from ai4_gate_docs.vision import inspect_document
    data = load("vendor_invoice_clean.png")
    ins = inspect_document(data, "mock")
    rec = gate.register_inspection(ins, data)
    before = rec.approval_digest
    ins.extraction["amount"] = "1.00"
    ins.extraction["proposed_action"]["amount"] = "1.00"
    assert rec.extracted_fields["amount"] == "4250.00"
    assert rec.proposed_action["amount"] == "4250.00"
    assert rec.approval_digest == before


def test_receipt_reconstructs_binding(gate):
    _, aid, res = approved(gate)
    out = gate.execute(aid)
    key = gate.signer.public_key_hex
    for receipt in (res["receipt"], out["receipt"]):
        v = verify_receipt(receipt, key)
        assert v.valid, v.errors
        assert any("reconstructed" in n for n in v.notes)


def _resign(gate, receipt):
    from ai4_gate_docs.canonical import canonical_bytes
    from ai4_gate_docs.keys import sign_b64
    body = {k: v for k, v in receipt.items() if k != "signature"}
    return {**body, "signature": sign_b64(gate.signer._key, canonical_bytes(body))}


def test_resigned_receipt_with_inconsistent_digest_fails(gate):
    _, aid, _ = approved(gate)
    r = gate.execute(aid)["receipt"]
    forged = _resign(gate, {**r, "approved_digest": "f" * 64, "presented_digest": "f" * 64})
    v = verify_receipt(forged, gate.signer.public_key_hex)
    assert not v.valid and any("reconstructed" in e for e in v.errors)


def test_resigned_receipt_with_edited_fields_fails(gate):
    _, aid, res = approved(gate)
    r = res["receipt"]
    forged = _resign(gate, {**r, "extracted_fields": {**r["extracted_fields"], "amount": "42500.00"}})
    assert not verify_receipt(forged, gate.signer.public_key_hex).valid


def test_schema_rejects_malformed_receipt_id(gate):
    _, aid, _ = approved(gate)
    r = gate.execute(aid)["receipt"]
    forged = _resign(gate, {**r, "receipt_id": "not-hex"})
    assert not verify_receipt(forged, gate.signer.public_key_hex).valid


def test_refusal_receipts_reconstruct(gate):
    _, aid, _ = approved(gate)
    swap = gate.execute(aid, presented_document=load("vendor_invoice_tampered.png"))
    replay = gate.execute(aid)
    _, aid2, _ = approved(gate)
    tamper = gate.execute(aid2, presented_action={"type": "approve_payment", "recipient": "Meridian Cloud Labs",
                                                  "amount": "42500.00", "currency": "USD"})
    for out, reason in ((swap, G.DOCUMENT_HASH_MISMATCH), (replay, G.APPROVAL_REPLAY), (tamper, G.ACTION_TAMPERED)):
        assert out["reason"] == reason
        v = verify_receipt(out["receipt"], gate.signer.public_key_hex)
        assert v.valid, v.errors


def test_cli_requires_trust_choice(gate, tmp_path):
    import subprocess
    import sys
    _, aid, _ = approved(gate)
    path = tmp_path / "r.json"
    path.write_text(json.dumps(gate.execute(aid)["receipt"]))
    none = subprocess.run([sys.executable, "-m", "ai4_gate_docs.verify", str(path)], capture_output=True, text=True)
    assert none.returncode == 2
    embedded = subprocess.run([sys.executable, "-m", "ai4_gate_docs.verify", str(path), "--allow-embedded-key"],
                              capture_output=True, text=True)
    assert embedded.returncode == 0 and "embedded key" in embedded.stdout


def test_key_file_created_private(tmp_path):
    from ai4_gate_docs.keys import load_or_create, public_hex
    path = tmp_path / "k" / "gate.pem"
    a = load_or_create(path)
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert public_hex(load_or_create(path).public_key()) == public_hex(a.public_key())


def test_api_expected_digest():
    from fastapi.testclient import TestClient
    from ai4_gate_docs.app import app
    client = TestClient(app)
    ins = client.post("/api/inspect", data={"sample_id": "vendor_invoice_clean"}).json()
    bad = client.post("/api/approve", json={"inspection_id": ins["inspection_id"],
                                           "expected_approval_digest": "0" * 64}).json()
    assert not bad["approved"] and bad["reason"] == "APPROVAL_DIGEST_MISMATCH"
    good = client.post("/api/approve", json={"inspection_id": ins["inspection_id"],
                                            "expected_approval_digest": ins["binding"]["approval_digest"]})
    assert good.json()["approved"]
    assert good.headers["cache-control"] == "no-store"
    assert len(ins["binding"]["policy_sha256"]) == 64
