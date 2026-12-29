import asyncio
import os
import time

import httpx
import pytest
from fastapi.testclient import TestClient
from httpx import ASGITransport

from ai4_gate_docs.app import SESSION_COOKIE, app
import ai4_gate_docs.app as appmod


@pytest.fixture
def client():
    return TestClient(app)


def test_unknown_approval_api_receipt_verifies(client):
    inspected = client.post("/api/inspect", data={"sample_id": "vendor_invoice_clean"})
    assert inspected.status_code == 200
    refused = client.post("/api/execute", json={"approval_id": "apr_nope"}).json()
    assert refused["reason"] == "UNKNOWN_APPROVAL"
    assert refused["verification"]["valid"]
    checked = client.post("/api/verify", json={"receipt": refused["receipt"]}).json()
    assert checked["valid"]


def test_cookie_less_reads_do_not_create_sessions():
    before = len(appmod._sessions)
    for _ in range(5):
        fresh = TestClient(app)
        status = fresh.get("/api/status")
        page = fresh.get("/")
        assert status.status_code == 200
        assert page.status_code == 200
        assert SESSION_COOKIE not in status.cookies
        assert SESSION_COOKIE not in page.cookies
    assert len(appmod._sessions) == before


def test_inspect_creates_one_session_and_isolates_visitors():
    a = TestClient(app)
    b = TestClient(app)
    first = a.post("/api/inspect", data={"sample_id": "vendor_invoice_clean"})
    assert first.status_code == 200
    assert SESSION_COOKIE in first.cookies
    stolen = b.post("/api/approve", json={"inspection_id": first.json()["inspection_id"]})
    assert stolen.status_code == 404
    own = a.post("/api/approve", json={"inspection_id": first.json()["inspection_id"]})
    assert own.status_code == 200 and own.json()["approved"]


def test_inspect_does_not_block_other_requests(monkeypatch):
    original = appmod.inspect_document

    def slow(data, mode=None):
        time.sleep(1.0)
        return original(data, mode)

    monkeypatch.setattr(appmod, "inspect_document", slow)

    async def run():
        transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            started = time.perf_counter()
            inspect_task = asyncio.create_task(
                ac.post("/api/inspect", data={"sample_id": "vendor_invoice_clean"})
            )
            status = await ac.get("/api/status")
            status_s = time.perf_counter() - started
            inspected = await inspect_task
            inspect_s = time.perf_counter() - started
            return status.status_code, inspected.status_code, status_s, inspect_s

    status_code, inspect_code, status_s, inspect_s = asyncio.run(run())
    assert status_code == 200 and inspect_code == 200
    assert inspect_s >= 1.0
    assert status_s < 0.5


def test_live_calls_have_a_global_cap(monkeypatch):
    monkeypatch.setenv("AI4_GATE_MODE", "live")
    monkeypatch.setenv("NEBIUS_API_KEY", "test-placeholder")
    monkeypatch.setenv("AI4_LIVE_HOURLY_CAP", "1")
    monkeypatch.setenv("AI4_LIVE_DAILY_CAP", "1")
    appmod._live_hour.clear()
    appmod._live_day.clear()

    from ai4_gate_docs.vision import inspect_document as real_inspect

    monkeypatch.setattr(appmod, "inspect_document", lambda data, mode=None: real_inspect(data, "mock"))
    monkeypatch.setattr(appmod, "resolve_mode", lambda requested=None: "live")

    first = TestClient(app).post("/api/inspect", data={"sample_id": "vendor_invoice_clean"})
    second = TestClient(app).post("/api/inspect", data={"sample_id": "vendor_invoice_clean"})
    assert first.status_code == 200
    assert second.status_code == 429
    assert "capacity" in second.json()["detail"]


def test_local_bind_defaults_to_localhost(monkeypatch):
    import app as root
    from ai4_gate_docs.server import bind_host as server_bind

    monkeypatch.delenv("HOST", raising=False)
    monkeypatch.delenv("PORT", raising=False)
    assert root.bind_host() == "127.0.0.1"
    assert server_bind() == "127.0.0.1"
    monkeypatch.setenv("PORT", "8080")
    assert root.bind_host() == "0.0.0.0"
    monkeypatch.setenv("HOST", "127.0.0.1")
    assert root.bind_host() == "127.0.0.1"


def test_replay_mode_is_labelled_in_the_ui(client):
    html = client.get("/").text
    assert "Replay recorded Nemotron extraction" in html
    assert "Recorded replay" in html
    assert "Recorded replay mode." in html
    assert "The Singulant" in html
    status = client.get("/api/status").json()
    assert status["mode"] == "mock"
