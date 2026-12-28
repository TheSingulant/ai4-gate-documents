"""The document policy gate.

Lifecycle of one document:

1. ``register_inspection`` stores what Nemotron saw: the document hash, the
   extracted fields and the proposed action, plus the approval digest.
2. ``approve`` is the human decision. It mints a single-use approval token
   bound to that digest and signs an approval receipt. If the proposal is
   outside the policy mandate, approval itself is refused with a signed
   ``POLICY_LIMIT_EXCEEDED`` receipt.
3. ``execute`` re-hashes the document that is actually about to be acted on and
   re-binds the action that is actually about to run. It hard-refuses on
   ``DOCUMENT_HASH_MISMATCH``, ``ACTION_TAMPERED``, ``APPROVAL_REPLAY`` and
   ``POLICY_LIMIT_EXCEEDED``. Every outcome is a signed receipt.
"""

from __future__ import annotations

import copy
import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from ai4_gate_docs.binding import approval_digest, digest_of
from ai4_gate_docs.canonical import sha256_hex
from ai4_gate_docs.policy import Policy, check_policy
from ai4_gate_docs.receipts import ReceiptSigner, rfc3339
from ai4_gate_docs.vision import Inspection, split_extraction

EXECUTED = "EXECUTED"
APPROVED = "APPROVED"
DOCUMENT_HASH_MISMATCH = "DOCUMENT_HASH_MISMATCH"
ACTION_TAMPERED = "ACTION_TAMPERED"
APPROVAL_REPLAY = "APPROVAL_REPLAY"
POLICY_LIMIT_EXCEEDED = "POLICY_LIMIT_EXCEEDED"
APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
UNKNOWN_APPROVAL = "UNKNOWN_APPROVAL"
UNKNOWN_INSPECTION = "UNKNOWN_INSPECTION"
APPROVAL_DIGEST_MISMATCH = "APPROVAL_DIGEST_MISMATCH"
PROPOSAL_INCONSISTENT = "PROPOSAL_INCONSISTENT"
POLICY_CHANGED = "POLICY_CHANGED"

REFUSAL_CODES = (DOCUMENT_HASH_MISMATCH, ACTION_TAMPERED, APPROVAL_REPLAY, POLICY_LIMIT_EXCEEDED,
                 APPROVAL_EXPIRED, UNKNOWN_APPROVAL, APPROVAL_DIGEST_MISMATCH,
                 PROPOSAL_INCONSISTENT, POLICY_CHANGED)


@dataclass
class InspectionRecord:
    inspection_id: str
    document: bytes
    document_sha256: str
    extracted_fields: dict[str, Any]
    proposed_action: dict[str, Any]
    reasoning: str
    approval_digest: str
    mode: str
    model_id: str
    media_type: str
    label: str = ""


@dataclass
class ApprovalRecord:
    approval_id: str
    nonce: str
    inspection_id: str
    approval_digest: str
    document_sha256: str
    extracted_fields: dict[str, Any]
    approved_action: dict[str, Any]
    policy_version: str
    approved_at: float
    expires_at: float
    consumed: bool = False
    consumed_by: str | None = None
    approval_receipt_id: str = ""
    history: list[str] = field(default_factory=list)


def _norm(text: Any) -> str:
    return " ".join(str(text or "").split()).casefold()


def reconcile_proposal(fields: dict[str, Any], action: dict[str, Any]) -> tuple[bool, str]:
    """Deterministic check that a payment proposal matches what was read from the document.

    For ``approve_payment`` the proposed amount, currency and recipient must equal the
    extracted invoice amount, currency and vendor. Returns (consistent, detail).
    """
    if action.get("type") != "approve_payment":
        return True, "no payment to reconcile"
    amount = str(action.get("amount", ""))
    doc_amount = str(fields.get("amount", ""))
    if amount.startswith("invalid:") or doc_amount.startswith("invalid:"):
        return False, "the amount is not an unambiguous decimal amount and needs manual review"
    if not doc_amount:
        return False, "no invoice amount was read from the document"
    if amount != doc_amount:
        return False, f"proposed payment {amount or '(none)'} differs from the invoice amount {doc_amount}"
    currency = str(action.get("currency", "")).upper()
    doc_currency = str(fields.get("currency", "")).upper()
    if currency != doc_currency:
        return False, (f"proposed currency {currency or '(none)'} differs from the invoice currency "
                       f"{doc_currency or '(none)'}")
    vendor = _norm(fields.get("vendor"))
    recipient = _norm(action.get("recipient"))
    if not vendor or recipient != vendor:
        return False, "proposed recipient does not match the vendor read from the document"
    return True, "proposed payment matches the invoice amount, currency and vendor"


class DocumentGate:
    def __init__(self, signer: ReceiptSigner, policy: Policy,
                 clock: Callable[[], float] = time.time) -> None:
        self.signer = signer
        self.policy = policy
        self.clock = clock
        self.inspections: dict[str, InspectionRecord] = {}
        self.approvals: dict[str, ApprovalRecord] = {}
        self.receipts: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------ inspection
    def register_inspection(self, inspection: Inspection, document: bytes, label: str = "") -> InspectionRecord:
        fields, action = split_extraction(inspection.extraction)
        # Own deep copies so later mutation of caller-held objects cannot change what was approved.
        fields, action = copy.deepcopy(fields), copy.deepcopy(action)
        record = InspectionRecord(
            inspection_id=os.urandom(12).hex(),
            document=document,
            document_sha256=inspection.document_sha256,
            extracted_fields=fields,
            proposed_action=action,
            reasoning=inspection.extraction.get("reasoning", ""),
            approval_digest=approval_digest(inspection.document_sha256, fields, action,
                                            self.policy.policy_version, self.policy.digest),
            mode=inspection.mode,
            model_id=inspection.model_id,
            media_type=inspection.media_type,
            label=label,
        )
        if sha256_hex(document) != record.document_sha256:
            raise ValueError("inspection hash does not match the document bytes")
        self.inspections[record.inspection_id] = record
        return record

    def binding_view(self, record: InspectionRecord) -> dict[str, Any]:
        return {
            "inspection_id": record.inspection_id,
            "document_sha256": record.document_sha256,
            "extracted_fields": record.extracted_fields,
            "extracted_fields_sha256": digest_of(record.extracted_fields),
            "proposed_action": record.proposed_action,
            "proposed_action_sha256": digest_of(record.proposed_action),
            "policy_version": self.policy.policy_version,
            "policy_sha256": self.policy.digest,
            "approval_digest": record.approval_digest,
        }

    # ------------------------------------------------------------ approval
    def approve(self, inspection_id: str, expected_approval_digest: str | None = None) -> dict[str, Any]:
        """Record the human decision on one inspection.

        If ``expected_approval_digest`` is given (the digest the approver reviewed), it must
        equal the digest recomputed from the stored inspection, otherwise approval is refused
        with a signed ``APPROVAL_DIGEST_MISMATCH`` receipt and no approval is minted.
        """
        record = self.inspections.get(inspection_id)
        if record is None:
            raise KeyError(UNKNOWN_INSPECTION)
        now = self.clock()
        current_digest = approval_digest(record.document_sha256, record.extracted_fields,
                                         record.proposed_action, self.policy.policy_version,
                                         self.policy.digest)
        ok, detail = check_policy(self.policy, record.proposed_action)
        if ok:
            ok, detail = reconcile_proposal(record.extracted_fields, record.proposed_action)
            refusal = PROPOSAL_INCONSISTENT
        else:
            refusal = POLICY_LIMIT_EXCEEDED
        if current_digest != record.approval_digest:
            ok = False
            refusal = POLICY_CHANGED
            detail = "the policy changed after this document was inspected; inspect it again"
        elif expected_approval_digest is not None and expected_approval_digest != current_digest:
            ok = False
            refusal = APPROVAL_DIGEST_MISMATCH
            detail = "the approval digest reviewed by the approver does not match this inspection"
        base = {
            "kind": "approval",
            "inspection_id": record.inspection_id,
            "document_sha256": record.document_sha256,
            "extracted_fields_sha256": digest_of(record.extracted_fields),
            "extracted_fields": copy.deepcopy(record.extracted_fields),
            "action": copy.deepcopy(record.proposed_action),
            "action_sha256": digest_of(record.proposed_action),
            "approval_digest": record.approval_digest,
            "policy_version": self.policy.policy_version,
            "policy_sha256": self.policy.digest,
            "vision_mode": record.mode,
            "model_id": record.model_id,
            "issued_at": rfc3339(now),
        }
        if not ok:
            receipt = self.signer.issue({**base, "decision": "refused", "reason": refusal,
                                         "detail": detail, "approval_id": None, "approval_nonce": None,
                                         "expires_at": None})
            self.receipts[receipt["receipt_id"]] = receipt
            return {"approved": False, "reason": refusal, "detail": detail, "receipt": receipt}
        approval = ApprovalRecord(
            approval_id="apr_" + os.urandom(8).hex(),
            nonce=os.urandom(16).hex(),
            inspection_id=record.inspection_id,
            approval_digest=record.approval_digest,
            document_sha256=record.document_sha256,
            extracted_fields=copy.deepcopy(record.extracted_fields),
            approved_action=copy.deepcopy(record.proposed_action),
            policy_version=self.policy.policy_version,
            approved_at=now,
            expires_at=now + self.policy.approval_ttl_seconds,
        )
        receipt = self.signer.issue({**base, "decision": "approved", "reason": APPROVED,
                                     "detail": "single-use approval bound to the approval digest",
                                     "approval_id": approval.approval_id,
                                     "approval_nonce": approval.nonce,
                                     "expires_at": rfc3339(approval.expires_at)})
        approval.approval_receipt_id = receipt["receipt_id"]
        self.approvals[approval.approval_id] = approval
        self.receipts[receipt["receipt_id"]] = receipt
        return {"approved": True, "reason": APPROVED, "approval": self.approval_view(approval),
                "receipt": receipt}

    def approval_view(self, a: ApprovalRecord) -> dict[str, Any]:
        return {
            "approval_id": a.approval_id,
            "approval_nonce": a.nonce,
            "inspection_id": a.inspection_id,
            "approval_digest": a.approval_digest,
            "document_sha256": a.document_sha256,
            "approved_action": a.approved_action,
            "policy_version": a.policy_version,
            "approved_at": rfc3339(a.approved_at),
            "expires_at": rfc3339(a.expires_at),
            "consumed": a.consumed,
            "single_use": True,
        }

    # ------------------------------------------------------------ execution
    def execute(self, approval_id: str, presented_document: bytes | None = None,
                presented_action: dict[str, Any] | None = None) -> dict[str, Any]:
        """Try to execute an approved action.

        ``presented_document`` defaults to the inspected document. ``presented_action``
        defaults to the approved action.
        """
        with self._lock:
            return self._execute(approval_id, presented_document, presented_action)

    def _execute(self, approval_id: str, presented_document: bytes | None,
                 presented_action: dict[str, Any] | None) -> dict[str, Any]:
        now = self.clock()
        approval = self.approvals.get(approval_id)
        if approval is None:
            receipt = self._execution_receipt(
                now, None, None, presented_document, presented_action, None,
                "refused", UNKNOWN_APPROVAL, "no approval with this id")
            return {"executed": False, "reason": UNKNOWN_APPROVAL, "receipt": receipt}
        record = self.inspections[approval.inspection_id]
        document = record.document if presented_document is None else presented_document
        action = copy.deepcopy(approval.approved_action if presented_action is None else presented_action)
        presented_sha = sha256_hex(document)
        presented_digest = approval_digest(presented_sha, approval.extracted_fields, action,
                                           self.policy.policy_version, self.policy.digest)

        decision, reason, detail = "executed", EXECUTED, "presented document and action match the approval"
        if approval.consumed:
            decision, reason = "refused", APPROVAL_REPLAY
            detail = f"approval nonce already consumed by receipt {approval.consumed_by}"
        elif now > approval.expires_at:
            decision, reason = "refused", APPROVAL_EXPIRED
            detail = "approval expired before execution"
        elif presented_sha != approval.document_sha256:
            decision, reason = "refused", DOCUMENT_HASH_MISMATCH
            detail = ("the document presented at execution is not the document that was approved "
                      f"(approved {approval.document_sha256[:16]}…, presented {presented_sha[:16]}…)")
        elif digest_of(action) != digest_of(approval.approved_action):
            decision, reason = "refused", ACTION_TAMPERED
            detail = "the action presented at execution differs from the approved action"
        elif presented_digest != approval.approval_digest:
            decision, reason = "refused", POLICY_CHANGED
            detail = "the policy in force at execution differs from the policy that was approved"
        else:
            ok, why = check_policy(self.policy, action)
            if not ok:
                decision, reason, detail = "refused", POLICY_LIMIT_EXCEEDED, why
            else:
                ok, why = reconcile_proposal(approval.extracted_fields, action)
                if not ok:
                    decision, reason, detail = "refused", PROPOSAL_INCONSISTENT, why

        receipt = self._execution_receipt(now, approval, record, document, action, presented_digest,
                                          decision, reason, detail)
        if not approval.consumed:
            # Single use: the first execution attempt consumes the approval, whether it
            # succeeds or is refused, so a refused swap cannot be followed by a retry.
            approval.consumed = True
            approval.consumed_by = receipt["receipt_id"]
        approval.history.append(receipt["receipt_id"])
        return {"executed": decision == "executed", "reason": reason, "detail": detail,
                "receipt": receipt, "approval": self.approval_view(approval)}

    def _execution_receipt(self, now: float, approval: ApprovalRecord | None,
                           record: InspectionRecord | None, document: bytes | None,
                           action: dict[str, Any] | None, presented_digest: str | None,
                           decision: str, reason: str, detail: str) -> dict[str, Any]:
        body = {
            "kind": "execution",
            "decision": decision,
            "reason": reason,
            "detail": detail,
            "approval_id": approval.approval_id if approval else None,
            "approval_nonce": approval.nonce if approval else None,
            "approval_receipt_id": approval.approval_receipt_id if approval else None,
            "inspection_id": record.inspection_id if record else None,
            "approved_document_sha256": approval.document_sha256 if approval else None,
            "presented_document_sha256": sha256_hex(document) if document is not None else None,
            "approved_action": copy.deepcopy(approval.approved_action) if approval else None,
            "presented_action": copy.deepcopy(action),
            "approved_digest": approval.approval_digest if approval else None,
            "presented_digest": presented_digest,
            "extracted_fields_sha256": digest_of(approval.extracted_fields) if approval else None,
            "extracted_fields": copy.deepcopy(approval.extracted_fields) if approval else None,
            "policy_version": self.policy.policy_version,
            "policy_sha256": self.policy.digest,
            "vision_mode": record.mode if record else None,
            "model_id": record.model_id if record else None,
            "issued_at": rfc3339(now),
        }
        receipt = self.signer.issue(body)
        self.receipts[receipt["receipt_id"]] = receipt
        return receipt
