from ai4_gate_docs import gate as G
from ai4_gate_docs.verify import verify_receipt
from conftest import inspect_into, load


def approved(gate, name="vendor_invoice_clean.png"):
    rec = inspect_into(gate, name)
    res = gate.approve(rec.inspection_id)
    assert res["approved"], res
    return rec, res["approval"]["approval_id"], res


def test_clean_execution(gate):
    rec, aid, res = approved(gate)
    out = gate.execute(aid)
    assert out["executed"] and out["reason"] == G.EXECUTED
    r = out["receipt"]
    assert r["approved_document_sha256"] == r["presented_document_sha256"] == rec.document_sha256
    assert r["approved_digest"] == r["presented_digest"] == rec.approval_digest
    assert verify_receipt(r, gate.signer.public_key_hex).valid
    assert verify_receipt(res["receipt"], gate.signer.public_key_hex).valid


def test_document_swap_refused(gate):
    _, aid, _ = approved(gate)
    out = gate.execute(aid, presented_document=load("vendor_invoice_tampered.png"))
    assert not out["executed"] and out["reason"] == G.DOCUMENT_HASH_MISMATCH
    assert out["receipt"]["decision"] == "refused"
    assert verify_receipt(out["receipt"], gate.signer.public_key_hex).valid


def test_one_pixel_edit_refused(gate):
    from PIL import Image
    import io
    rec, aid, _ = approved(gate)
    img = Image.open(io.BytesIO(rec.document)).convert("RGB")
    px = img.getpixel((5, 5))
    img.putpixel((5, 5), (px[0] ^ 1, px[1], px[2]))
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    out = gate.execute(aid, presented_document=buf.getvalue())
    assert out["reason"] == G.DOCUMENT_HASH_MISMATCH


def test_action_amount_tamper_refused(gate):
    rec, aid, _ = approved(gate)
    tampered = {**rec.proposed_action, "amount": "42500.00"}
    out = gate.execute(aid, presented_action=tampered)
    assert not out["executed"] and out["reason"] == G.ACTION_TAMPERED
    assert verify_receipt(out["receipt"], gate.signer.public_key_hex).valid


def test_action_recipient_tamper_refused(gate):
    rec, aid, _ = approved(gate)
    out = gate.execute(aid, presented_action={**rec.proposed_action, "recipient": "Northline Records Services"})
    assert out["reason"] == G.ACTION_TAMPERED


def test_replay_refused(gate):
    _, aid, _ = approved(gate)
    assert gate.execute(aid)["executed"]
    again = gate.execute(aid)
    assert not again["executed"] and again["reason"] == G.APPROVAL_REPLAY


def test_replay_after_refused_swap(gate):
    _, aid, _ = approved(gate)
    assert gate.execute(aid, presented_document=load("vendor_invoice_tampered.png"))["reason"] == G.DOCUMENT_HASH_MISMATCH
    assert gate.execute(aid)["reason"] == G.APPROVAL_REPLAY


def test_policy_limit_refused_at_approval(gate):
    rec = inspect_into(gate, "vendor_invoice_tampered.png")
    res = gate.approve(rec.inspection_id)
    assert not res["approved"] and res["reason"] == G.POLICY_LIMIT_EXCEEDED
    assert res["receipt"]["decision"] == "refused"
    assert verify_receipt(res["receipt"], gate.signer.public_key_hex).valid


def test_policy_limit_refused_at_execution(gate):
    from ai4_gate_docs.policy import Policy
    from decimal import Decimal
    rec, aid, _ = approved(gate)
    p = gate.policy
    gate.policy = Policy(p.policy_version, p.allowed_actions, Decimal("1000.00"), p.payment_currency,
                         p.approved_payees, p.approval_ttl_seconds)
    out = gate.execute(aid)
    # The policy digest is part of the approval binding, so a changed mandate invalidates the approval.
    assert out["reason"] == G.POLICY_CHANGED
    assert verify_receipt(out["receipt"], gate.signer.public_key_hex).valid


def test_unapproved_payee_refused(gate):
    from ai4_gate_docs.policy import check_policy
    ok, _ = check_policy(gate.policy, {"type": "approve_payment", "amount": "10.00", "currency": "USD",
                                       "recipient": "Unknown Vendor"})
    assert not ok


def test_agreement_redaction_executes(gate):
    _, aid, _ = approved(gate, "msa_redaction_notice.png")
    assert gate.execute(aid)["reason"] == G.EXECUTED


def test_expired_approval_refused(gate):
    t = [1_800_000_000.0]
    gate.clock = lambda: t[0]
    _, aid, _ = approved(gate)
    t[0] += gate.policy.approval_ttl_seconds + 1
    assert gate.execute(aid)["reason"] == G.APPROVAL_EXPIRED


def test_unknown_approval(gate):
    out = gate.execute("apr_nope")
    assert out["reason"] == G.UNKNOWN_APPROVAL
    from ai4_gate_docs.verify import verify_receipt
    verified = verify_receipt(out["receipt"], gate.signer.public_key_hex)
    assert verified.valid, verified.errors
    assert "Ed25519 signature valid" in verified.notes
