"""Building and signing document-gate receipts (``ai4-docs-receipt/1``).

Every approval and every execution decision produces a JSON receipt signed with
Ed25519 over the canonical bytes of the receipt without its ``signature``.
See RECEIPT_SPEC.md.
"""

from __future__ import annotations

import copy
import datetime as _dt
import os
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ai4_gate_docs.canonical import canonical_bytes
from ai4_gate_docs.keys import key_id, public_hex, sign_b64

RECEIPT_VERSION = "ai4-docs-receipt/1"


def rfc3339(ts: float) -> str:
    return _dt.datetime.fromtimestamp(int(ts), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class ReceiptSigner:
    def __init__(self, private_key: Ed25519PrivateKey, issuer: str = "ai4-gate-documents") -> None:
        self._key = private_key
        self.issuer = issuer
        self.public_key_hex = public_hex(private_key.public_key())
        self.key_id = key_id(private_key.public_key())

    def issue(self, body: dict[str, Any]) -> dict[str, Any]:
        receipt = copy.deepcopy(body)
        receipt["receipt_version"] = RECEIPT_VERSION
        receipt.setdefault("receipt_id", os.urandom(16).hex())
        receipt["issuer"] = self.issuer
        receipt["signer_key_id"] = self.key_id
        receipt["signer_public_key"] = self.public_key_hex
        receipt["signature"] = sign_b64(self._key, canonical_bytes(receipt))
        return receipt
