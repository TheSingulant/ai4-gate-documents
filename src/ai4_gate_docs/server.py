"""Console entry point: ``ai4-gate-documents`` serves the web app."""
import os

import uvicorn


def main() -> None:
    uvicorn.run(
        "ai4_gate_docs.app:app",
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "8000")),
    )
