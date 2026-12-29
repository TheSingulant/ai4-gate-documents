"""Console entry point: ``ai4-gate-documents`` serves the web app."""
import os

import uvicorn


def bind_host() -> str:
    """Local runs stay on localhost. Hosted platforms set PORT and need 0.0.0.0."""
    if os.environ.get("HOST"):
        return os.environ["HOST"]
    if os.environ.get("PORT"):
        return "0.0.0.0"
    return "127.0.0.1"


def main() -> None:
    uvicorn.run(
        "ai4_gate_docs.app:app",
        host=bind_host(),
        port=int(os.environ.get("PORT", "8000")),
    )
