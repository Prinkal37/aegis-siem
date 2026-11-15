from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from workers.tasks import process_event

client = TestClient(app)

URL = "/api/v1/ingest"
AUTH = {"Authorization": f"Bearer {settings.ingest_token}"}
VALID = {
    "timestamp": "2026-11-07T22:00:00+05:30",
    "source": "auth_log",
    "host": "pd-LOQ-15ARP9",
    "event_type": "ssh_login",
    "outcome": "failure",
    "raw": {},
}


def test_missing_token_gets_401():
    response = client.post(URL, json=VALID)
    assert response.status_code == 401


def test_malformed_gets_422():
    bad = {**VALID, "source_ip": "1.1.1.1; rm -rf /"}

    response = client.post(URL, json=bad, headers=AUTH)
    assert response.status_code == 422

def test_valid_event_gets_202(monkeypatch):
    calls = []                                   # will record every call to the fake

    def fake_delay(*args):
        calls.append(args)                       # remember what the route tried to send

    monkeypatch.setattr(process_event, "delay", fake_delay)   # swap .delay for the fake

    response = client.post(URL, json=VALID, headers=AUTH)

    assert response.status_code == 202
    assert "event_id" in response.json()
    assert len(calls) == 1                       # the route enqueued exactly one job

def test_utc(monkeypatch):
    calls = []                                   # will record every call to the fake

    def fake_delay(*args):
        calls.append(args)                       # remember what the route tried to send

    monkeypatch.setattr(process_event, "delay", fake_delay)   # swap .delay for the fake

    response = client.post(URL, json=VALID, headers=AUTH)
    assert response.status_code == 202
    assert len(calls) == 1 
    assert calls[0][1]["timestamp"] == "2026-11-07T16:30:00Z"