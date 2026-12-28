"""Run the AI4 Gate for Documents web app: ``python app.py`` then open http://127.0.0.1:8000."""
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

import uvicorn  # noqa: E402

if __name__ == "__main__":
    uvicorn.run("ai4_gate_docs.app:app", host=os.environ.get("HOST", "127.0.0.1"),
                port=int(os.environ.get("PORT", "8000")))
