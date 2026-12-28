"""The document-action policy mandate."""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from ai4_gate_docs.canonical import canonical_bytes, sha256_hex

DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "policy" / "documents.json"


@dataclass(frozen=True)
class Policy:
    policy_version: str
    allowed_actions: tuple[str, ...]
    payment_limit: Decimal
    payment_currency: str
    approved_payees: tuple[str, ...]
    approval_ttl_seconds: int

    @property
    def digest(self) -> str:
        return sha256_hex(canonical_bytes(self.to_dict()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_version": self.policy_version,
            "allowed_actions": list(self.allowed_actions),
            "payment_limit": f"{self.payment_limit:.2f}",
            "payment_currency": self.payment_currency,
            "approved_payees": list(self.approved_payees),
            "approval_ttl_seconds": self.approval_ttl_seconds,
        }


def load_policy(path: str | Path | None = None) -> Policy:
    data = json.loads(Path(path or DEFAULT_POLICY_PATH).read_text(encoding="utf-8"))
    return Policy(
        policy_version=data["policy_version"],
        allowed_actions=tuple(data["allowed_actions"]),
        payment_limit=Decimal(data["payment_limit"]),
        payment_currency=data["payment_currency"],
        approved_payees=tuple(data.get("approved_payees", [])),
        approval_ttl_seconds=int(data.get("approval_ttl_seconds", 900)),
    )


def parse_amount(text: Any) -> Decimal | None:
    try:
        value = Decimal(str(text))
    except (InvalidOperation, ValueError):
        return None
    return value if value.is_finite() else None


def check_policy(policy: Policy, action: dict[str, Any]) -> tuple[bool, str]:
    """Return (within_mandate, detail)."""
    kind = action.get("type")
    if kind not in policy.allowed_actions:
        return False, f"action {kind!r} is not in the policy mandate"
    if kind == "approve_payment":
        amount = parse_amount(action.get("amount", ""))
        if amount is None or amount <= 0:
            return False, "payment amount is missing or not a positive decimal"
        currency = str(action.get("currency", "")).upper()
        if currency != policy.payment_currency:
            return False, f"currency {currency or '(none)'} is outside the mandate ({policy.payment_currency})"
        if amount > policy.payment_limit:
            return False, (f"payment of {amount:.2f} {currency} exceeds the mandate limit of "
                           f"{policy.payment_limit:.2f} {policy.payment_currency}")
        recipient = str(action.get("recipient", "")).strip()
        if policy.approved_payees and recipient.casefold() not in {p.casefold() for p in policy.approved_payees}:
            return False, f"payee {recipient!r} is not on the approved payee list"
    return True, "within policy mandate"
