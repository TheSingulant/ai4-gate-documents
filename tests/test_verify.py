import json
import subprocess
import sys

from ai4_gate_docs.verify import verify_receipt
from conftest import inspect_into


def receipt(gate):
    rec = inspect_into(gate, "vendor_invoice_clean.png")
    aid = gate.approve(rec.inspection_id)["approval"]["approval_id"]
    return gate.execute(aid)["receipt"]


def test_valid_signature(gate):
    assert verify_receipt(receipt(gate), gate.signer.public_key_hex).valid


def test_modified_receipt_fails(gate):
    r = dict(receipt(gate))
    r["reason"] = "EXECUTED "
    assert not verify_receipt(r, gate.signer.public_key_hex).valid
    r2 = dict(receipt(gate))
    r2["presented_action"] = {**r2["presented_action"], "amount": "1.00"}
    assert not verify_receipt(r2, gate.signer.public_key_hex).valid


def test_wrong_trusted_key_fails(gate):
    from ai4_gate_docs.keys import load_or_create, public_hex
    other = public_hex(load_or_create(None).public_key())
    res = verify_receipt(receipt(gate), other)
    assert not res.valid


def test_unknown_approval_receipt_verifies(gate):
    receipt = gate.execute("apr_missing")["receipt"]
    assert receipt["reason"] == "UNKNOWN_APPROVAL"
    assert receipt["extracted_fields"] is None
    result = verify_receipt(receipt, gate.signer.public_key_hex)
    assert result.valid, result.errors
    assert "Ed25519 signature valid" in result.notes


def test_cli(gate, tmp_path):
    r = receipt(gate)
    good = tmp_path / "good.json"
    good.write_text(json.dumps(r))
    key = gate.signer.public_key_hex
    ok = subprocess.run([sys.executable, "-m", "ai4_gate_docs.verify", str(good), "--trusted-key", key],
                        capture_output=True, text=True)
    assert ok.returncode == 0 and ok.stdout.startswith("VALID")
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**r, "decision": "refused"}))
    no = subprocess.run([sys.executable, "-m", "ai4_gate_docs.verify", str(bad), "--trusted-key", key],
                        capture_output=True, text=True)
    assert no.returncode == 1 and no.stdout.startswith("INVALID")
