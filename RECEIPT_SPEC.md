# Receipt format: `ai4-docs-receipt/1`

Every approval and every execution decision produces one JSON receipt signed with Ed25519 over the canonical JSON (RFC 8785 subset: sorted ASCII keys, no whitespace, no floats) of the receipt without `signature`.

## Common fields

| Field | Meaning |
|---|---|
| `receipt_version` | `ai4-docs-receipt/1` |
| `receipt_id` | 32 hex characters |
| `kind` | `approval` or `execution` |
| `decision` | `approved`, `executed` or `refused` |
| `reason` | `APPROVED`, `EXECUTED`, `DOCUMENT_HASH_MISMATCH`, `ACTION_TAMPERED`, `APPROVAL_REPLAY`, `POLICY_LIMIT_EXCEEDED`, `APPROVAL_EXPIRED`, `UNKNOWN_APPROVAL`, `PROPOSAL_INCONSISTENT`, `APPROVAL_DIGEST_MISMATCH`, `POLICY_CHANGED` |
| `detail` | short explanation |
| `policy_version`, `policy_sha256` | mandate in force and its digest |
| `vision_mode`, `model_id` | `live` / `mock`, and the model that read the document |
| `issued_at` | RFC 3339 UTC |
| `issuer`, `signer_key_id`, `signer_public_key` | key id is SHA-256 of the raw 32-byte public key |
| `signature` | base64 Ed25519 signature |

## Approval receipts

`document_sha256`, `extracted_fields`, `extracted_fields_sha256`, `action`, `action_sha256`, `approval_digest`, `approval_id`, `approval_nonce`, `expires_at`.

## Execution receipts

`approval_id`, `approval_nonce`, `approval_receipt_id`, `approved_document_sha256`, `presented_document_sha256`, `approved_action`, `presented_action`, `approved_digest`, `presented_digest`, `extracted_fields`, `extracted_fields_sha256`.

## Binding

```
approval_digest = SHA-256(canonical_json({
  "binding_version": "ai4-docs-binding/2",
  "document_sha256": ..., "extracted_fields": ..., "proposed_action": ...,
  "policy_version": ..., "policy_sha256": ...}))
```

An `executed` receipt must show equal approved and presented document hashes, actions and digests; the verifier checks this. The verifier also checks the receipt schema and reconstructs `approval_digest` / `approved_digest` (and `presented_digest`, except for `POLICY_CHANGED`, where the execution-time policy differs) from the document hash, the `extracted_fields` snapshot, the action and the policy fields in the receipt. An `UNKNOWN_APPROVAL` execution receipt has no approval and therefore no `extracted_fields` snapshot; the verifier accepts a valid signature on that refusal without reconstructing a binding. `--trusted-key` pins the signer; `--allow-embedded-key` is an inspection-only mode.

A valid signature proves which gate key signed which decision about which exact hashes. It does not prove the action was carried out or who operated the gate.
