"""Offline verifier for AI4 Gate for Documents receipts.

Usage::

    python -m ai4_gate_docs.verify receipt.json --trusted-key HEX [--json]
    verify-receipt receipt.json --trusted-key HEX

``--trusted-key`` is the gate's raw Ed25519 public key as 64 hex characters.
If omitted, the key embedded in the receipt is used and the result says so:
that only proves internal consistency, not who signed it.

Exit status: 0 valid, 1 invalid, 2 usage or input error. Never contacts the network.
It re-implements canonical JSON and the approval binding independently of the gate.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import sys
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RECEIPT_VERSION = "ai4-docs-receipt/1"
BINDING_VERSION = "ai4-docs-binding/1"
LIMITATION = ("A valid signature proves the gate key signed this decision about these exact hashes. "
              "It does not prove the action was carried out, or who operated the gate.")
_SAFE = 2**53 - 1


class _Encode(ValueError):
    pass


def _string(text: str) -> str:
    short = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
    out = ['"']
    for ch in text:
        if ch in short:
            out.append(short[ch])
        elif ord(ch) < 0x20:
            out.append("\\u%04x" % ord(ch))
        elif 0xD800 <= ord(ch) <= 0xDFFF:
            raise _Encode("lone surrogate")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _canon(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > _SAFE:
            raise _Encode("integer outside the safe range")
        return str(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list):
        return "[" + ",".join(_canon(v) for v in value) + "]"
    if isinstance(value, dict):
        parts = []
        for key in sorted(value):
            if not isinstance(key, str) or not key.isascii():
                raise _Encode("object keys must be ASCII strings")
            parts.append(_string(key) + ":" + _canon(value[key]))
        return "{" + ",".join(parts) + "}"
    raise _Encode(f"unsupported JSON value {type(value).__name__}")


def canonical(value: Any) -> bytes:
    return _canon(value).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recompute_digest(document_sha256: str, extracted_fields: dict, proposed_action: dict,
                     policy_version: str) -> str:
    return sha256_hex(canonical({
        "binding_version": BINDING_VERSION,
        "document_sha256": document_sha256,
        "extracted_fields": extracted_fields,
        "proposed_action": proposed_action,
        "policy_version": policy_version,
    }))


@dataclass
class Result:
    valid: bool = True
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    summary: dict[str, Any] = field(default_factory=dict)

    def fail(self, message: str) -> None:
        self.valid = False
        self.errors.append(message)


def verify_receipt(receipt: Any, trusted_key_hex: str | None = None) -> Result:
    result = Result()
    if not isinstance(receipt, dict):
        result.fail("receipt is not a JSON object")
        return result
    if receipt.get("receipt_version") != RECEIPT_VERSION:
        result.fail(f"receipt_version must be {RECEIPT_VERSION}")
    signature = receipt.get("signature")
    if not isinstance(signature, str):
        result.fail("missing signature")
        return result
    embedded = receipt.get("signer_public_key")
    key_hex = trusted_key_hex or embedded
    if not isinstance(key_hex, str):
        result.fail("no public key to verify against")
        return result
    try:
        raw = bytes.fromhex(key_hex)
        if len(raw) != 32:
            raise ValueError
        public = Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        result.fail("public key must be 64 hex characters")
        return result
    if trusted_key_hex:
        if embedded != trusted_key_hex:
            result.fail("receipt signer is not the trusted key")
    else:
        result.notes.append("verified against the key embedded in the receipt; supply --trusted-key to pin the signer")
    if receipt.get("signer_key_id") != sha256_hex(raw):
        result.fail("signer_key_id does not match the public key")
    body = {k: v for k, v in receipt.items() if k != "signature"}
    try:
        data = canonical(body)
        public.verify(base64.b64decode(signature, validate=True), data)
        result.notes.append("Ed25519 signature valid")
    except (InvalidSignature, ValueError, binascii.Error, _Encode):
        result.fail("Ed25519 signature invalid (receipt was altered or signed by another key)")

    kind = receipt.get("kind")
    decision = receipt.get("decision")
    reason = receipt.get("reason")
    try:
        if kind == "execution":
            approved_doc = receipt.get("approved_document_sha256")
            presented_doc = receipt.get("presented_document_sha256")
            approved_action = receipt.get("approved_action")
            presented_action = receipt.get("presented_action")
            if decision == "executed":
                if reason != "EXECUTED":
                    result.fail("executed receipt must carry reason EXECUTED")
                if approved_doc != presented_doc:
                    result.fail("executed receipt: presented document hash differs from approved")
                if canonical(approved_action) != canonical(presented_action):
                    result.fail("executed receipt: presented action differs from approved")
                if receipt.get("approved_digest") != receipt.get("presented_digest"):
                    result.fail("executed receipt: approval digests differ")
            elif decision == "refused":
                if reason == "DOCUMENT_HASH_MISMATCH" and approved_doc == presented_doc and approved_doc is not None:
                    result.fail("DOCUMENT_HASH_MISMATCH claimed but document hashes are equal")
                if reason == "ACTION_TAMPERED":
                    if approved_doc != presented_doc:
                        result.fail("ACTION_TAMPERED claimed but documents differ")
                    if canonical(approved_action) == canonical(presented_action):
                        result.fail("ACTION_TAMPERED claimed but actions are equal")
                if reason == "EXECUTED":
                    result.fail("refused receipt cannot carry reason EXECUTED")
            else:
                result.fail("decision must be executed or refused")
        elif kind == "approval":
            if decision not in ("approved", "refused"):
                result.fail("approval decision must be approved or refused")
        else:
            result.fail("kind must be approval or execution")
    except _Encode as exc:
        result.fail(f"receipt contains non-canonical values: {exc}")

    result.summary = {
        "kind": kind,
        "decision": decision,
        "reason": reason,
        "issued_at": receipt.get("issued_at"),
        "model_id": receipt.get("model_id"),
        "vision_mode": receipt.get("vision_mode"),
        "receipt_id": receipt.get("receipt_id"),
        "signer_key_id": receipt.get("signer_key_id"),
    }
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify an AI4 Gate for Documents receipt offline.")
    parser.add_argument("receipt", help="path to receipt JSON")
    parser.add_argument("--trusted-key", help="gate signer public key, 64 hex characters")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        with open(args.receipt, encoding="utf-8") as fh:
            receipt = json.load(fh)
        result = verify_receipt(receipt, args.trusted_key)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"valid": result.valid, "errors": result.errors, "notes": result.notes,
                          "summary": result.summary}, indent=2, sort_keys=True))
    else:
        print("VALID" if result.valid else "INVALID")
        for key, value in result.summary.items():
            print(f"  {key}: {value}")
        for error in result.errors:
            print(f"  error: {error}")
        for note in result.notes:
            print(f"  note: {note}")
        print(LIMITATION)
    return 0 if result.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
