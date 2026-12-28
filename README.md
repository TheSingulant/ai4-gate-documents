![AI⁴ Gate for Documents](docs/assets/banner.png)

# AI⁴ Gate for Documents: Approve What the Agent Saw

A vision agent reads a document and proposes an action: pay this invoice, redact this agreement, file this record. A person approves. But what exactly did they approve? If the document can be swapped, or the amount changed, between approval and execution, the approval means nothing.

**AI⁴ Gate for Documents** binds every approval to one SHA-256 digest of:

```
approval_digest = SHA-256( canonical_json({
    document_sha256,     # the exact uploaded bytes
    extracted_fields,    # what Nemotron 3.5 Super VL read
    proposed_action,     # what the agent proposes to do
    policy_version       # the mandate in force
}) )
```

At execution the gate re-hashes the document that is actually presented and re-binds the action that is actually about to run. Any difference is a hard refusal. Every approval, execution and refusal is an **Ed25519-signed receipt** that anyone can verify offline.

Built by **The Singulant** for the Nebius AI Builder Hackathon, using **NVIDIA Nemotron 3.5 Super VL** directly on **Nebius Token Factory**.

License: Apache-2.0.

## What it refuses

| Code | Trigger |
|---|---|
| `DOCUMENT_HASH_MISMATCH` | The document presented at execution is not the approved document: a swap, or a one-pixel / one-digit edit |
| `ACTION_TAMPERED` | The amount, recipient or action type changed after approval |
| `APPROVAL_REPLAY` | A single-use approval nonce is presented again (the first attempt consumes it, even if that attempt was refused) |
| `POLICY_LIMIT_EXCEEDED` | The payment is over the mandate limit, in another currency, to an unapproved payee, or the action is not allowed |
| `APPROVAL_EXPIRED` | The approval's time-to-live passed |

## Architecture

```
Document (PNG / JPEG / PDF page)
   │  SHA-256 of exact bytes ─────────────────────────────┐
   ▼                                                      │
Nemotron 3.5 Super VL  ── direct ──► Nebius Token Factory │
   │  structured JSON: type, parties, amount, fields,      │
   │  risk flags, proposed action, reasoning               │
   ▼                                                      ▼
SHA-256 approval binding  ◄── policy_version ── policy/documents.json
   │
   ▼  human approves the exact digest → single-use approval token + nonce
Policy gate at execution
   ├─ match      → EXECUTED                 → Ed25519 receipt
   └─ mismatch   → DOCUMENT_HASH_MISMATCH / ACTION_TAMPERED /
                   APPROVAL_REPLAY / POLICY_LIMIT_EXCEEDED → signed refusal receipt
                                                              │
                                                              ▼
                                          offline verifier (verify-receipt)
```

The vision call goes straight to `https://api.tokenfactory.nebius.com/v1/chat/completions` with model `nvidia/Nemotron-3.5-Super-VL` and the page as a base64 image. No third-party router is used, and the key is never logged. Nemotron reasons before it answers; if reasoning exhausts the token budget, the client retries once with thinking disabled.

## Quick start

Requires Python 3.11+.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
python -m pytest -v
```

Run the web app:

```bash
export NEBIUS_API_KEY="..."     # optional; without it the app uses offline mock replay
python app.py                  # http://127.0.0.1:8000
```

Modes (`AI4_GATE_MODE`):

- unset or `auto`: live `nvidia/Nemotron-3.5-Super-VL` when `NEBIUS_API_KEY` is set, otherwise mock.
- `live`: always call Nemotron (fails if the key is missing).
- `mock`: deterministic offline replay of recorded Nemotron extractions for the three samples (`samples/mock_extractions.json`). Tests use this mode.

Optional: `NEBIUS_BASE_URL` (default `https://api.tokenfactory.nebius.com/v1`), `NEBIUS_MODEL`, `AI4_GATE_KEY_PATH` (persist the Ed25519 signing key; otherwise a new key is generated per start), `PORT`.

## Demo walkthrough

1. **Inspect.** Click *Vendor invoice* (INV-2027-0418, 4,250.00 USD, Meridian Cloud Labs) and *Inspect with Nemotron 3.5 Super VL*. The page shows the extraction, the proposed action `approve_payment`, and the document SHA-256.
2. **Approve exact binding.** Review `document_sha256`, the extracted-fields hash, the proposed action, the policy version and the resulting `approval_digest`. Click *Approve this exact binding* to mint a single-use approval.
3. **Execute.** Choose *The approved document and action* and execute: `EXECUTED`, with a signed receipt. Or choose *Swap document after approval*: the altered invoice (total quietly changed to 42,500.00) is presented instead, and the gate refuses with `DOCUMENT_HASH_MISMATCH`. *Alter amount / action after approval* gives `ACTION_TAMPERED`. *Replay the same approval* gives `APPROVAL_REPLAY`.
4. **Offline verifier.** Pick any receipt, download it, and click *Verify signature*. You can also load a receipt JSON edited by hand and watch verification fail.

Loading the altered invoice directly and approving it is refused with `POLICY_LIMIT_EXCEEDED` (42,500.00 USD is over the 10,000.00 USD mandate). The services agreement proposes `redact_pii`.

## Verify a receipt offline

```bash
python -m ai4_gate_docs.verify evidence/live-execution-receipt.json --trusted-key <gate public key>
# or, after install:
verify-receipt evidence/live-swap-refusal-receipt.json --trusted-key <gate public key>
```

The gate public key is shown in the app status bar. The verifier re-implements canonical JSON independently, checks the Ed25519 signature and signer key id, and checks that an `EXECUTED` receipt really has matching document hashes, actions and digests. Exit code 0 means valid. See [RECEIPT_SPEC.md](RECEIPT_SPEC.md).

## Live Nemotron smoke test

```bash
python scripts/live_smoke.py     # needs NEBIUS_API_KEY; writes evidence/live-smoke.json
```

## Significant Updates Since AI⁴ Gate v1

AI⁴ Gate v1 (the Nebius x NVIDIA Global AI Hackathon edition, a policy gate for a coding agent's tool calls) predates this hackathon's submission period, which opened on December 18, 2026. AI⁴ Gate for Documents reuses its proven core and is a significant update made after December 18, 2026:

| Area | AI⁴ Gate v1 | AI⁴ Gate for Documents (after Dec 18, 2026) |
|---|---|---|
| Input | Text task → tool call (`git_push`, file edits) | Uploaded document image or PDF page read by a **vision-language** model |
| Model use | Nemotron text planner proposes tool calls | **Nemotron 3.5 Super VL** extracts document type, parties, amounts, key fields and risk flags, and proposes a document action (`approve_payment`, `file_document`, `send_notice`, `redact_pii`) |
| What is approved | Hash of the tool action | New **document binding**: SHA-256 over document bytes hash + extracted fields + proposed action + policy version |
| New attack coverage | Altered tool action, replay | **Post-approval document swap / pixel or digit edit** (`DOCUMENT_HASH_MISMATCH`), action tampering (`ACTION_TAMPERED`), replay (`APPROVAL_REPLAY`), mandate limits (`POLICY_LIMIT_EXCEEDED`) |
| Approvals | Approver-signed approvals | Single-use approval tokens with nonces and expiry, consumed on the first execution attempt |
| Receipts | `gate-receipt/1` | New `ai4-docs-receipt/1` with approved vs presented document hashes, actions and digests, plus a new standalone offline verifier |
| Interface | Guided tool-call scenarios | New four-step Swiss editorial web app with sample documents, upload, swap-attack simulation and receipt inspector |
| Evidence | Live tool-call runs | Live Nemotron 3.5 Super VL document runs (`evidence/`) |

Reused from v1: canonical JSON (RFC 8785 subset, floats rejected), Ed25519 key handling and key ids, the signed-receipt pattern, and the principle of an independently written offline verifier.

## Repository layout

```
app.py                          run the web app
src/ai4_gate_docs/vision.py     Nemotron 3.5 Super VL client (live) + mock replay
src/ai4_gate_docs/binding.py    SHA-256 approval binding
src/ai4_gate_docs/gate.py       policy gate, single-use approvals, refusals
src/ai4_gate_docs/receipts.py   Ed25519 signed receipts
src/ai4_gate_docs/verify.py     offline verifier CLI
src/ai4_gate_docs/app.py        FastAPI endpoints
src/ai4_gate_docs/static/       Swiss editorial single-page frontend
policy/documents.json           mandate (limit 10,000.00 USD, approved payees)
samples/                        three synthetic documents + recorded mock extractions
scripts/make_samples.py         regenerates the sample documents
scripts/live_smoke.py           live end-to-end smoke test
evidence/                       recorded live run and signed receipts
docs/assets/banner.png          editorial banner
tests/                          pytest suite
```

## Tests

`python -m pytest -v`: **39 passed** (offline mock mode), covering vision parsing and the direct Nebius request shape, PDF rendering, canonical SHA-256 binding, clean execution, document swap and one-pixel edit refusal, action tamper refusal, replay refusal, policy limit refusal, approval expiry, Ed25519 signature verification (including the CLI), and the FastAPI endpoints.

Live end-to-end smoke test (`scripts/live_smoke.py`, recorded in [evidence/live-smoke.json](evidence/live-smoke.json)):

| Check | Result |
|---|---|
| Provider / model | Nebius Token Factory (direct) · `nvidia/Nemotron-3.5-Super-VL` |
| Document | `samples/vendor_invoice_clean.png` |
| Latency | 4,054 ms |
| Extracted | invoice INV-2027-0418 · Meridian Cloud Labs → Northline Records Services · 4250.00 USD · proposes `approve_payment` |
| Approval | `APPROVED`, signature valid |
| Clean execution | `EXECUTED`, signature valid |
| Swap attack | `DOCUMENT_HASH_MISMATCH`, signed refusal valid |
| Replay after swap | `APPROVAL_REPLAY`, signed refusal valid |
| Alter amount attack | `ACTION_TAMPERED`, signed refusal valid |

## Sample documents

All sample documents are synthetic, and all parties are fictional organisations.

- `samples/vendor_invoice_clean.png`: Invoice INV-2027-0418, 4,250.00 USD to Meridian Cloud Labs.
- `samples/vendor_invoice_tampered.png`: the same invoice with the total quietly changed to 42,500.00 USD.
- `samples/msa_redaction_notice.png`: Commercial Services Agreement CSA-2027-0092, Schedule C, requiring PII redaction before filing.
