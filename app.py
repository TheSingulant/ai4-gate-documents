"""AI⁴ Gate for Documents web app.

Run with ``uvicorn app:app`` or ``python app.py``. The FastAPI object is exported
as ``app`` so the process can bind the host and port the environment provides.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from ai4_gate_docs.app import app  # noqa: E402

def bind_host() -> str:
    """Local runs stay on localhost. Hosted platforms set PORT and need 0.0.0.0."""
    if os.environ.get("HOST"):
        return os.environ["HOST"]
    if os.environ.get("PORT"):
        return "0.0.0.0"
    return "127.0.0.1"


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        app,
        host=bind_host(),
        port=int(os.environ.get("PORT", "8000")),
    )
