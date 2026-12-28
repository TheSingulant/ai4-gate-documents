import json

import pytest

from ai4_gate_docs import vision
from conftest import SAMPLES, load


def test_mock_reads_clean_invoice():
    ins = vision.inspect_document(load("vendor_invoice_clean.png"), "mock")
    x = ins.extraction
    assert ins.mode == "mock"
    assert x["document_type"] == "invoice"
    assert x["document_number"] == "INV-2027-0418"
    assert x["vendor"] == "Meridian Cloud Labs"
    assert x["amount"] == "4250.00" and x["currency"] == "USD"
    assert x["proposed_action"]["type"] == "approve_payment"
    assert x["proposed_action"]["amount"] == "4250.00"


def test_mock_reads_tampered_invoice_total():
    x = vision.inspect_document(load("vendor_invoice_tampered.png"), "mock").extraction
    assert x["amount"] == "42500.00"


def test_mock_reads_agreement_redaction():
    x = vision.inspect_document(load("msa_redaction_notice.png"), "mock").extraction
    assert x["document_type"] == "contract"
    assert x["proposed_action"]["type"] == "redact_pii"


def test_mock_unknown_document_is_deterministic():
    blob = b"\x89PNG\r\n\x1a\n" + b"not a real png"
    a = vision.mock_inspect(blob)
    assert a == vision.mock_inspect(blob)
    assert a["proposed_action"]["type"] == "file_document"


def test_parse_fenced_json_and_normalise():
    text = 'Here you go:\n```json\n{"document_type": "Invoice", "amount": "$4,250.00", "currency": "usd",' \
           ' "vendor": "Meridian Cloud Labs", "proposed_action": {"type": "Approve Payment"}, "risk_flags": "none"}\n```'
    x = vision.normalize_extraction(vision.extract_json_object(text))
    assert x["amount"] == "4250.00"
    assert x["currency"] == "USD"
    assert x["proposed_action"] == {"type": "approve_payment", "recipient": "Meridian Cloud Labs",
                                    "amount": "4250.00", "currency": "USD"}
    assert x["risk_flags"] == ["none"]


def test_parse_rejects_non_json():
    with pytest.raises(vision.VisionError):
        vision.extract_json_object("no json here")


def test_unknown_action_is_not_rewritten_into_an_allowed_action():
    x = vision.normalize_extraction({"proposed_action": {"type": "wire_everything"}})
    assert x["proposed_action"]["type"] == "unsupported_action:wire_everything"
    missing = vision.normalize_extraction({"document_type": "invoice"})
    assert missing["proposed_action"]["type"] == "unsupported_action"


AMOUNT_CASES = [
    ("4,250.00", "4250.00"), ("$4,250.00", "4250.00"), ("4250", "4250.00"), ("4250.5", "4250.50"),
    ("USD 4,250.00", "4250.00"), ("4.250,00", "invalid:4.250,00"), ("4250,00", "invalid:4250,00"),
    ("(4250.00)", "invalid:(4250.00)"), ("4.259", "invalid:4.259"), ("1e3", "invalid:1e3"),
    ("-5.00", "invalid:-5.00"), ("12,34.00", "invalid:12,34.00"),
]


@pytest.mark.parametrize("raw,expected", AMOUNT_CASES)
def test_amount_normalisation_never_guesses(raw, expected):
    assert vision._amount(raw) == expected


def test_ambiguous_amount_is_refused_by_policy():
    from ai4_gate_docs.policy import check_policy, load_policy
    x = vision.normalize_extraction({"amount": "4250,00", "currency": "USD", "vendor": "Meridian Cloud Labs",
                                     "proposed_action": {"type": "approve_payment"}})
    ok, _ = check_policy(load_policy(), x["proposed_action"])
    assert not ok


def test_mode_resolution(monkeypatch):
    monkeypatch.delenv("NEBIUS_API_KEY", raising=False)
    monkeypatch.setenv("AI4_GATE_MODE", "auto")
    assert vision.resolve_mode() == "mock"
    monkeypatch.setenv("NEBIUS_API_KEY", "test-placeholder")
    assert vision.resolve_mode() == "live"
    monkeypatch.setenv("AI4_GATE_MODE", "mock")
    assert vision.resolve_mode() == "mock"
    monkeypatch.delenv("NEBIUS_API_KEY")
    with pytest.raises(vision.VisionError):
        vision.resolve_mode("live")


def test_live_request_targets_nebius_directly(monkeypatch):
    """The live client posts to Nebius Token Factory with the VL model and a base64 image."""
    captured = {}

    class Resp:
        status_code = 200

        def json(self):
            return {"id": "chatcmpl-test", "model": "nvidia/Nemotron-3.5-Super-VL",
                    "choices": [{"message": {"content": json.dumps({"document_type": "invoice", "amount": "4250.00"})}}]}

    def fake_post(url, json=None, headers=None, timeout=None):
        captured.update(url=url, body=json, headers=headers)
        return Resp()

    monkeypatch.setattr(vision.httpx, "post", fake_post)
    monkeypatch.setenv("NEBIUS_API_KEY", "test-placeholder")
    monkeypatch.delenv("NEBIUS_BASE_URL", raising=False)
    ins = vision.inspect_document(load("vendor_invoice_clean.png"), "live")
    assert captured["url"] == "https://api.tokenfactory.nebius.com/v1/chat/completions"
    assert captured["body"]["model"] == "nvidia/Nemotron-3.5-Super-VL"
    image = captured["body"]["messages"][1]["content"][1]
    assert image["image_url"]["url"].startswith("data:image/png;base64,")
    assert ins.mode == "live" and ins.extraction["amount"] == "4250.00"


def test_pdf_first_page_renders():
    pdfium = pytest.importorskip("pypdfium2")
    from PIL import Image
    import io
    img = Image.open(SAMPLES / "vendor_invoice_clean.png")
    buf = io.BytesIO()
    img.save(buf, format="PDF")
    png, media = vision.render_page_png(buf.getvalue())
    assert media == "application/pdf" and png.startswith(b"\x89PNG")


def test_rejects_unsupported_file():
    with pytest.raises(vision.VisionError):
        vision.render_page_png(b"hello world")
