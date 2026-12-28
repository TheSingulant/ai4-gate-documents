from ai4_gate_docs.binding import approval_digest
from ai4_gate_docs.canonical import CanonicalError, canonical_bytes
from ai4_gate_docs.verify import recompute_digest
import pytest

DOC = "a" * 64
FIELDS = {"document_type": "invoice", "amount": "4250.00", "vendor": "Meridian Cloud Labs"}
PS = "c" * 64
ACTION = {"type": "approve_payment", "recipient": "Meridian Cloud Labs", "amount": "4250.00", "currency": "USD"}


def test_digest_is_deterministic_and_key_order_independent():
    d1 = approval_digest(DOC, FIELDS, ACTION, "p1", PS)
    d2 = approval_digest(DOC, dict(reversed(list(FIELDS.items()))), dict(reversed(list(ACTION.items()))), "p1", PS)
    assert d1 == d2 and len(d1) == 64


def test_independent_verifier_recomputes_same_digest():
    assert recompute_digest(DOC, FIELDS, ACTION, "p1", PS) == approval_digest(DOC, FIELDS, ACTION, "p1", PS)


def test_every_component_changes_the_digest():
    base = approval_digest(DOC, FIELDS, ACTION, "p1", PS)
    assert approval_digest("b" * 64, FIELDS, ACTION, "p1", PS) != base
    assert approval_digest(DOC, {**FIELDS, "amount": "4250.01"}, ACTION, "p1", PS) != base
    assert approval_digest(DOC, FIELDS, {**ACTION, "amount": "42500.00"}, "p1", PS) != base
    assert approval_digest(DOC, FIELDS, {**ACTION, "recipient": "Someone Else"}, "p1", PS) != base
    assert approval_digest(DOC, FIELDS, ACTION, "p2", PS) != base


def test_policy_content_changes_the_digest():
    assert approval_digest(DOC, FIELDS, ACTION, "p1", PS) != approval_digest(DOC, FIELDS, ACTION, "p1", "d" * 64)


def test_floats_rejected():
    with pytest.raises(CanonicalError):
        canonical_bytes({"amount": 4250.0})
