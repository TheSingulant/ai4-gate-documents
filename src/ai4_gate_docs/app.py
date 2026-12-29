"""FastAPI web app for AI4 Gate for Documents."""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections import defaultdict, deque
from decimal import Decimal
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.concurrency import run_in_threadpool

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

SESSION_COOKIE = "ai4_gate_session"
MAX_SESSIONS = 400
SESSION_IDLE_S = 1800
MAX_SESSION_BYTES = 45 * 1024 * 1024
MAX_SESSION_INSPECTS = 30
INSPECT_LIMIT = 20
INSPECT_WINDOW_S = 600


def _live_caps() -> tuple[int, int]:
    return (int(os.environ.get("AI4_LIVE_HOURLY_CAP", "40")),
            int(os.environ.get("AI4_LIVE_DAILY_CAP", "200")))

app = FastAPI(title="AI4 Gate for Documents", version=__version__,
              description="Public demonstration of hash-bound document approval by The Singulant / AI4.")


class VisitorSession:
    def __init__(self) -> None:
        self.gate = DocumentGate(_signer, _policy)
        self.labels: dict[str, str] = {}
        self.touched = time.time()
        self.bytes_held = 0
        self.inspects = 0


_policy = load_policy()
_signer = ReceiptSigner(load_or_create(os.environ.get("AI4_GATE_KEY_PATH") or None))
gate = DocumentGate(_signer, _policy)  # default gate kept for local single-user runs
_sessions: dict[str, VisitorSession] = {}
_session_lock = threading.Lock()
_inspect_hits: dict[str, deque[float]] = defaultdict(deque)
_live_hour: deque[float] = deque()
_live_day: deque[float] = deque()
_live_lock = threading.Lock()


def _drop_idle_sessions(now: float) -> None:
    stale = [sid for sid, session in _sessions.items() if now - session.touched > SESSION_IDLE_S]
    for sid in stale:
        _sessions.pop(sid, None)
        _inspect_hits.pop(sid, None)


def _evict_sessions() -> None:
    now = time.time()
    _drop_idle_sessions(now)
    if len(_sessions) <= MAX_SESSIONS:
        return
    oldest = sorted(_sessions.items(), key=lambda item: item[1].touched)
    for sid, _ in oldest[: max(1, len(_sessions) - MAX_SESSIONS)]:
        _sessions.pop(sid, None)
        _inspect_hits.pop(sid, None)


def _lookup_session(request: Request) -> VisitorSession | None:
    existing = getattr(request.state, "visitor", None)
    if existing is not None:
        return existing
    sid = request.cookies.get(SESSION_COOKIE)
    if not sid:
        return None
    with _session_lock:
        session = _sessions.get(sid)
        if session is None:
            return None
        now = time.time()
        if now - session.touched > SESSION_IDLE_S:
            _sessions.pop(sid, None)
            _inspect_hits.pop(sid, None)
            return None
        session.touched = now
        request.state.visitor = session
        request.state.session_id = sid
        return session


def _require_session(request: Request) -> VisitorSession:
    session = _lookup_session(request)
    if session is None:
        raise HTTPException(404, "unknown inspection")
    return session


def _ensure_session(request: Request) -> tuple[str, VisitorSession]:
    existing = _lookup_session(request)
    if existing is not None:
        return request.state.session_id, existing
    sid = secrets.token_hex(16)
    session = VisitorSession()
    with _session_lock:
        _sessions[sid] = session
        _evict_sessions()
    request.state.new_session_id = sid
    request.state.session_id = sid
    request.state.visitor = session
    return sid, session


def _rate_limit_inspect(session_id: str) -> None:
    now = time.time()
    hits = _inspect_hits[session_id]
    while hits and now - hits[0] > INSPECT_WINDOW_S:
        hits.popleft()
    if len(hits) >= INSPECT_LIMIT:
        raise HTTPException(429, "too many inspections in this session; try again later")
    hits.append(now)


def _reserve_live_call() -> None:
    now = time.time()
    with _live_lock:
        while _live_hour and now - _live_hour[0] > 3600:
            _live_hour.popleft()
        while _live_day and now - _live_day[0] > 86400:
            _live_day.popleft()
        hourly, daily = _live_caps()
        if len(_live_hour) >= hourly or len(_live_day) >= daily:
            raise HTTPException(429, "live Nemotron demo capacity reached; try again later")
        _live_hour.append(now)
        _live_day.append(now)


@app.middleware("http")
async def no_store(request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    sid = getattr(request.state, "new_session_id", None)
    if sid:
        response.set_cookie(SESSION_COOKIE, sid, httponly=True, samesite="lax", max_age=86400)
    return response


def _sample_bytes(sample_id: str) -> bytes:
    if sample_id not in SAMPLES:
        raise HTTPException(404, "unknown sample")
    return (SAMPLES_DIR / SAMPLES[sample_id]["file"]).read_bytes()


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC / "index.html")


@app.get("/og.jpg")
def og_image() -> FileResponse:
    path = STATIC / "og.jpg"
    if not path.exists():
        raise HTTPException(404, "preview image not found")
    return FileResponse(path, media_type="image/jpeg")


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
async def inspect(request: Request, sample_id: str | None = Form(None),
                  file: UploadFile | None = File(None)) -> dict[str, Any]:
    session_id, session = _ensure_session(request)
    _rate_limit_inspect(session_id)
    if sample_id:
        data = _sample_bytes(sample_id)
        label = sample_id
    elif file is not None:
        data = await file.read(MAX_UPLOAD_BYTES + 1)
        label = "upload"
    else:
        raise HTTPException(400, "provide sample_id or file")
    if session.inspects >= MAX_SESSION_INSPECTS or session.bytes_held + len(data) > MAX_SESSION_BYTES:
        raise HTTPException(429, "this demo session has reached its inspection limit")
    try:
        mode = resolve_mode()
    except VisionError as exc:
        raise HTTPException(422, str(exc)) from exc
    if mode == "live":
        _reserve_live_call()
    try:
        inspection = await run_in_threadpool(inspect_document, data)
    except VisionError as exc:
        raise HTTPException(422, str(exc)) from exc
    try:
        record = session.gate.register_inspection(inspection, data, label)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    session.labels[record.inspection_id] = label
    session.bytes_held += len(data)
    session.inspects += 1
    from ai4_gate_docs.policy import check_policy
    ok_policy, policy_detail = check_policy(_policy, record.proposed_action)
    return {
        "inspection_id": record.inspection_id,
        "label": label,
        "preview": f"/api/documents/{record.inspection_id}",
        "media_type": record.media_type,
        "vision": inspection.to_dict(),
        "binding": session.gate.binding_view(record),
        "reasoning": record.reasoning,
        "policy_ok": ok_policy,
        "policy_detail": policy_detail,
        "swap_partner": SWAP_PARTNER.get(label),
    }


@app.get("/api/documents/{inspection_id}")
def document(inspection_id: str, request: Request) -> Response:
    session = _require_session(request)
    record = session.gate.inspections.get(inspection_id)
    if record is None:
        raise HTTPException(404, "unknown inspection")
    from ai4_gate_docs.vision import render_page_png
    png, _ = render_page_png(record.document)
    return Response(png, media_type="image/png")


class ApproveIn(BaseModel):
    inspection_id: str
    expected_approval_digest: str | None = None


@app.post("/api/approve")
def approve(body: ApproveIn, request: Request) -> dict[str, Any]:
    """Approve one inspection. The UI sends the digest it displayed as expected_approval_digest."""
    session = _require_session(request)
    try:
        result = session.gate.approve(body.inspection_id, body.expected_approval_digest)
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
def execute(body: ExecuteIn, request: Request) -> dict[str, Any]:
    session = _require_session(request)
    approval = session.gate.approvals.get(body.approval_id)
    presented_doc = None
    presented_action = None
    presented_label = None
    if approval is not None:
        label = session.labels.get(approval.inspection_id, "")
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
                if presented_doc == session.gate.inspections[approval.inspection_id].document:
                    presented_doc = _sample_bytes("vendor_invoice_clean")
                    presented_label = "vendor_invoice_clean"
        elif body.attack == "alter_amount":
            presented_action = _altered(approval.approved_action)
        elif body.attack != "none":
            raise HTTPException(400, "attack must be none, swap_document or alter_amount")
    result = session.gate.execute(body.approval_id, presented_doc, presented_action)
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
def receipts(request: Request) -> list[dict[str, Any]]:
    session = _lookup_session(request)
    if session is None:
        return []
    return [{"receipt_id": r["receipt_id"], "kind": r["kind"], "decision": r["decision"],
             "reason": r["reason"], "issued_at": r["issued_at"]} for r in session.gate.receipts.values()]


@app.get("/api/receipts/{receipt_id}")
def receipt(receipt_id: str, request: Request, download: bool = False) -> Response:
    session = _require_session(request)
    r = session.gate.receipts.get(receipt_id)
    if r is None:
        raise HTTPException(404, "unknown receipt")
    headers = {}
    if download:
        headers["Content-Disposition"] = f'attachment; filename="ai4-receipt-{r["reason"].lower()}-{receipt_id[:8]}.json"'
    return JSONResponse(r, headers=headers)


app.mount("/static", StaticFiles(directory=STATIC), name="static")
