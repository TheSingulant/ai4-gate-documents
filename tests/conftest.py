import os
from pathlib import Path

import pytest

os.environ["AI4_GATE_MODE"] = "mock"

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


@pytest.fixture
def gate():
    from ai4_gate_docs.gate import DocumentGate
    from ai4_gate_docs.keys import load_or_create
    from ai4_gate_docs.policy import load_policy
    from ai4_gate_docs.receipts import ReceiptSigner
    return DocumentGate(ReceiptSigner(load_or_create(None)), load_policy())


def load(name: str) -> bytes:
    return (SAMPLES / name).read_bytes()


def inspect_into(gate, name: str):
    from ai4_gate_docs.vision import inspect_document
    data = load(name)
    return gate.register_inspection(inspect_document(data, "mock"), data, name.removesuffix(".png"))
