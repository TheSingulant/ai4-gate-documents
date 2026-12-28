#!/usr/bin/env python3
"""Live end-to-end smoke test against NVIDIA Nemotron 3.5 Super VL on Nebius Token Factory.

Inspects samples/vendor_invoice_clean.png live, approves the exact binding, executes,
then runs the swap attack, the amount-alteration attack and a replay on fresh approvals.
Writes evidence/live-smoke.json (no API key, no raw prompts).
"""
from __future__ import annotations

import json
import os
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai4_gate_docs.gate import DocumentGate  # noqa: E402
from ai4_gate_docs.keys import load_or_create  # noqa: E402
from ai4_gate_docs.policy import load_policy  # noqa: E402
from ai4_gate_docs.receipts import ReceiptSigner  # noqa: E402
from ai4_gate_docs.verify import verify_receipt  # noqa: E402
from ai4_gate_docs.vision import DEFAULT_BASE_URL, DEFAULT_MODEL, inspect_document  # noqa: E402


def main() -> int:
    if not os.environ.get("NEBIUS_API_KEY"):
        print("NEBIUS_API_KEY is not set", file=sys.stderr)
        return 2
    clean = (ROOT / "samples/vendor_invoice_clean.png").read_bytes()
    tampered = (ROOT / "samples/vendor_invoice_tampered.png").read_bytes()
    signer = ReceiptSigner(load_or_create(None))
    gate = DocumentGate(signer, load_policy())
    key = signer.public_key_hex

    def fresh():
        ins = inspect_document(clean, "live")
        rec = gate.register_inspection(ins, clean, "vendor_invoice_clean")
        ap = gate.approve(rec.inspection_id, rec.approval_digest)
        return ins, rec, ap

    ins, rec, ap = fresh()
    executed = gate.execute(ap["approval"]["approval_id"])
    _, _, ap2 = fresh()
    swap = gate.execute(ap2["approval"]["approval_id"], presented_document=tampered)
    replay = gate.execute(ap2["approval"]["approval_id"])
    _, rec3, ap3 = fresh()
    altered = {**rec3.proposed_action, "amount": "42500.00"}
    tamper = gate.execute(ap3["approval"]["approval_id"], presented_action=altered)

    def view(out):
        r = out["receipt"]
        return {"decision": r["decision"], "reason": r["reason"], "receipt_id": r["receipt_id"],
                "signature_valid": verify_receipt(r, key).valid,
                "approved_document_sha256": r["approved_document_sha256"],
                "presented_document_sha256": r["presented_document_sha256"]}

    base_url = os.environ.get("NEBIUS_BASE_URL", DEFAULT_BASE_URL).rstrip("/")
    report = {
        "provider": "Nebius Token Factory (direct)" if base_url == DEFAULT_BASE_URL else f"custom endpoint {base_url}",
        "base_url": base_url,
        "model_id": ins.model_id,
        "vision_mode": ins.mode,
        "response_id": ins.response_id,
        "latency_ms": ins.latency_ms,
        "usage": ins.usage,
        "document": "samples/vendor_invoice_clean.png",
        "document_sha256": ins.document_sha256,
        "extraction": ins.extraction,
        "approval_digest": rec.approval_digest,
        "approval": {"reason": ap["reason"], "receipt_id": ap["receipt"]["receipt_id"],
                     "signature_valid": verify_receipt(ap["receipt"], key).valid},
        "clean_execution": view(executed),
        "swap_attack": view(swap),
        "replay_after_swap": view(replay),
        "alter_amount_attack": view(tamper),
        "signer_public_key": key,
        "python": platform.python_version(),
    }
    out = ROOT / "evidence" / "live-smoke.json"
    out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (ROOT / "evidence" / "live-execution-receipt.json").write_text(json.dumps(executed["receipt"], indent=2) + "\n")
    (ROOT / "evidence" / "live-swap-refusal-receipt.json").write_text(json.dumps(swap["receipt"], indent=2) + "\n")
    (ROOT / "evidence" / "live-approval-receipt.json").write_text(json.dumps(ap["receipt"], indent=2) + "\n")
    # Public verification key of this recorded run (a public key, not a secret). The web app
    # generates its own key unless AI4_GATE_KEY_PATH is set, so verify these files with this key.
    (ROOT / "evidence" / "live-run-public-key.txt").write_text(key + "\n")
    print(json.dumps(report, indent=2, ensure_ascii=False))
    ok = (ins.mode == "live" and base_url == DEFAULT_BASE_URL and ins.model_id == DEFAULT_MODEL and executed["reason"] == "EXECUTED" and swap["reason"] == "DOCUMENT_HASH_MISMATCH"
          and replay["reason"] == "APPROVAL_REPLAY" and tamper["reason"] == "ACTION_TAMPERED"
          and all(verify_receipt(x["receipt"], key).valid for x in (executed, swap, replay, tamper, ap)))
    print("LIVE SMOKE", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
