"""The approval binding: what exactly a person approves.

An approval in AI4 Gate for Documents is not "approve this invoice". It is an
approval of one digest::

    approval_digest = SHA-256( canonical_json({
        "binding_version": "ai4-docs-binding/2",
        "document_sha256": <SHA-256 of the exact uploaded bytes>,
        "extracted_fields": <fields Nemotron read from the document>,
        "proposed_action": <the action the agent proposes>,
        "policy_version": <the policy version in force>,
        "policy_sha256": <SHA-256 of the canonical policy document in force>
    }) )

Change one pixel of the document, one digit of an extracted amount, the
recipient, the action, the policy version, or any policy rule (limit,
currency, payees, expiry), and the digest changes.
"""

from __future__ import annotations

from typing import Any

from ai4_gate_docs.canonical import canonical_bytes, sha256_hex

BINDING_VERSION = "ai4-docs-binding/2"


def binding_payload(document_sha256: str, extracted_fields: dict[str, Any],
                    proposed_action: dict[str, Any], policy_version: str,
                    policy_sha256: str) -> dict[str, Any]:
    return {
        "binding_version": BINDING_VERSION,
        "document_sha256": document_sha256,
        "extracted_fields": extracted_fields,
        "proposed_action": proposed_action,
        "policy_version": policy_version,
        "policy_sha256": policy_sha256,
    }


def approval_digest(document_sha256: str, extracted_fields: dict[str, Any],
                    proposed_action: dict[str, Any], policy_version: str, policy_sha256: str) -> str:
    """Lowercase hex SHA-256 of the canonical binding payload."""
    return sha256_hex(canonical_bytes(
        binding_payload(document_sha256, extracted_fields, proposed_action, policy_version,
                        policy_sha256)))


def digest_of(value: Any) -> str:
    return sha256_hex(canonical_bytes(value))
