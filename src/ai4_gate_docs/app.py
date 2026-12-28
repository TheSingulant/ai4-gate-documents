"""FastAPI web app for AI4 Gate for Documents."""

from __future__ import annotations

import json
import os
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from ai4_gate_docs import __version__
from ai4_gate_docs.gate import DocumentGate
from ai4_gate_docs.keys import load_or_create
from ai4_gate_docs.policy import load_policy
from ai4_gate_docs.receipts import ReceiptSigner
from ai4_gate_docs.verify import verify_receipt
from ai4_gate_docs.vision import (DEFAULT_BASE_URL, DEFAULT_MODEL, MAX_UPLOAD_BYTES, SAMPLES_DIR,
                                   VisionError, inspect_document, resolve_mode)

ROOT = Path(__file__).resolve().parents[2]
STATIC = Path(__file__).resolve().parent / "static"

SAMPLES = {
    "vendor_invoice_clean": {"file": "vendor_invoice_clean.png", "title": "Vendor invoice",
                             "caption": "INV-2027-0418 · 4,250.00 USD · Meridian Cloud Labs"},
    "vendor_invoice_tampered": {"file": "vendor_invoice_tampered.png", "title": "Vendor invoice (altered)",
                                "caption": "INV-2027-0418 · total quietly changed to 42,500.00 USD"},
    "msa_redaction_notice": {"file": "msa_redaction_notice.png", "title": "Services agreement, Schedule C",
                             "caption": "CSA-2027-0092 · PII redaction required before filing"},
}
SWAP_PARTNER = {"vendor_invoice_clean": "vendor_invoice_tampered",
                "vendor_invoice_tampered": "vendor_invoice_clean"}

app = FastAPI(title="AI4 Gate for Documents", version=__version__,
              description="Single-user localhost demonstration. Not an authenticated multi-user service.")


@app.middleware("http")
async def no_store(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response
_policy = load_policy()
_signer = ReceiptSigner(load_or_create(os.environ.get("AI4_GATE_KEY_PATH") or None))
gate = DocumentGate(_signer, _policy)
_labels: dict[str, str] = {}


def _sample_bytes(sample_id: str) -> bytes:
    if sample_id not in SAMPLES:
        raise HTTPException(404, "unknown sample")
    return (SAMPLES_DIR / SAMPLES[sample_id]["file"]).read_bytes()


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/api/status")
def status() -> dict[str, Any]:
    try:
        mode = resolve_mode()
    except VisionError:
        mode = "live-unavailable"
    base = os.environ.get("NEBIUS_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    direct = base == DEFAULT_BASE_URL
    return {
        "version": __version__,
        "mode": mode,
        "model": (os.environ.get("NEBIUS_MODEL", DEFAULT_MODEL) if mode == "live" else "mock-replay-offline"),
        "provider": (("Nebius Token Factory" if direct else f"custom endpoint {base}")
                     if mode == "live" else "offline mock replay"),
        "base_url": base if mode == "live" else None,
        "policy": _policy.to_dict(),
        "policy_sha256": _policy.digest,
        "signer_public_key": _signer.public_key_hex,
        "signer_key_id": _signer.key_id,
    }


@app.get("/api/samples")
def samples() -> list[dict[str, Any]]:
    return [{"id": k, **v, "url": f"/samples/{v['file']}"} for k, v in SAMPLES.items()]


@app.get("/samples/{name}")
def sample_file(name: str) -> FileResponse:
    if name not in {v["file"] for v in SAMPLES.values()}:
        raise HTTPException(404, "unknown sample")
    return FileResponse(SAMPLES_DIR / name, media_type="image/png")


@app.post("/api/inspect")
async def inspect(sample_id: str | None = Form(None), file: UploadFile | None = File(None)) -> dict[str, Any]:
    if sample_id:
        data = _sample_bytes(sample_id)
        label = sample_id
    elif file is not None:
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        label = "upload"
    else:
        raise HTTPException(400, "provide sample_id or file")
    try:
        inspection = inspect_document(data)
    except VisionError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        record = gate.register_inspection(inspection, data, label)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    _labels[record.inspection_id] = label
    ok_policy = None
    from ai4_gate_docs.policy import check_policy
    ok_policy, policy_detail = check_policy(_policy, record.proposed_action)
    return {
        "inspection_id": record.inspection_id,
        "label": label,
        "preview": f"/api/documents/{record.inspection_id}",
        "media_type": record.media_type,
        "vision": inspection.to_dict(),
        "binding": gate.binding_view(record),
        "reasoning": record.reasoning,
        "policy_ok": ok_policy,
        "policy_detail": policy_detail,
        "swap_partner": SWAP_PARTNER.get(label),
    }


@app.get("/api/documents/{inspection_id}")
def document(inspection_id: str) -> Response:
    record = gate.inspections.get(inspection_id)
    if record is None:
        raise HTTPException(404, "unknown inspection")
    from ai4_gate_docs.vision import render_page_png
    png, _ = render_page_png(record.document)
    return Response(png, media_type="image/png")


class ApproveIn(BaseModel):
    inspection_id: str
    expected_approval_digest: str | None = None


@app.post("/api/approve")
def approve(body: ApproveIn) -> dict[str, Any]:
    """Approve one inspection. The UI sends the digest it displayed as expected_approval_digest."""
    try:
        result = gate.approve(body.inspection_id, body.expected_approval_digest)
    except KeyError as exc:
        raise HTTPException(404, "unknown inspection") from exc
    result["verification"] = _verification(result["receipt"])
    return result


class ExecuteIn(BaseModel):
    approval_id: str
    attack: str = "none"  # none | swap_document | alter_amount
    swap_sample_id: str | None = None


def _altered(action: dict[str, Any]) -> dict[str, Any]:
    out = dict(action)
    if out.get("type") == "approve_payment" and out.get("amount"):
        out["amount"] = f"{Decimal(out['amount']) * 10:.2f}"
    else:
        out["type"] = "send_notice" if out.get("type") != "send_notice" else "file_document"
    return out


@app.post("/api/execute")
def execute(body: ExecuteIn) -> dict[str, Any]:
    approval = gate.approvals.get(body.approval_id)
    presented_doc = None
    presented_action = None
    presented_label = None
    if approval is not None:
        label = _labels.get(approval.inspection_id, "")
        presented_label = label
        if body.attack == "swap_document":
            partner = body.swap_sample_id or SWAP_PARTNER.get(label)
            if partner:
                presented_doc = _sample_bytes(partner)
                presented_label = partner
            else:
                # Generic swap for uploads: flip nothing visible is impossible without the
                # partner, so present the tampered sample invoice as the substitute document.
                presented_doc = _sample_bytes("vendor_invoice_tampered")
                presented_label = "vendor_invoice_tampered"
                if presented_doc == gate.inspections[approval.inspection_id].document:
                    presented_doc = _sample_bytes("vendor_invoice_clean")
                    presented_label = "vendor_invoice_clean"
        elif body.attack == "alter_amount":
            presented_action = _altered(approval.approved_action)
        elif body.attack != "none":
            raise HTTPException(400, "attack must be none, swap_document or alter_amount")
    result = gate.execute(body.approval_id, presented_doc, presented_action)
    result["attack"] = body.attack
    result["presented_label"] = presented_label
    result["verification"] = _verification(result["receipt"])
    return result


def _verification(receipt: dict[str, Any]) -> dict[str, Any]:
    res = verify_receipt(receipt, _signer.public_key_hex)
    return {"valid": res.valid, "errors": res.errors, "notes": res.notes}


class VerifyIn(BaseModel):
    receipt: dict[str, Any]
    trusted_key: str | None = None


@app.post("/api/verify")
def verify(body: VerifyIn) -> dict[str, Any]:
    res = verify_receipt(body.receipt, body.trusted_key or _signer.public_key_hex)
    return {"valid": res.valid, "errors": res.errors, "notes": res.notes, "summary": res.summary,
            "trusted_key": body.trusted_key or _signer.public_key_hex}


@app.get("/api/receipts")
def receipts() -> list[dict[str, Any]]:
    return [{"receipt_id": r["receipt_id"], "kind": r["kind"], "decision": r["decision"],
             "reason": r["reason"], "issued_at": r["issued_at"]} for r in gate.receipts.values()]


@app.get("/api/receipts/{receipt_id}")
def receipt(receipt_id: str, download: bool = False) -> Response:
    r = gate.receipts.get(receipt_id)
    if r is None:
        raise HTTPException(404, "unknown receipt")
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="ai4-receipt-{r["reason"].lower()}-{receipt_id[:8]}.json"'
    return JSONResponse(r, headers=headers)


app.mount("/static", StaticFiles(directory=STATIC), name="static")
