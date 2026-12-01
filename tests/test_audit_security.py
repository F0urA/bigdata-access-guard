"""Проверки аутентификации источника в защищённом журнале."""
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from audit.app.main import Journal, app


def test_secure_audit_requires_the_exact_producer(monkeypatch):
    async def append(self, event):
        assert event.source == "access-service"
        return 1, datetime.now(timezone.utc)

    monkeypatch.setenv("PATTERN_BACKEND", "secure")
    monkeypatch.setenv("DB_USER", "audit")
    monkeypatch.setenv("DB_PASSWORD", "test")
    monkeypatch.setenv("AUDIT_TOKEN_ACCESS_SERVICE", "fixture-access")
    monkeypatch.setenv("AUDIT_TOKEN_POLICY_GUARD", "fixture-guard")
    monkeypatch.setenv("AUDIT_TOKEN_RECONCILER", "fixture-reconciler")
    monkeypatch.setattr(Journal, "append", append)
    event = {"source": "access-service", "kind": "access_decision", "result": "allowed:200"}
    with TestClient(app) as client:
        assert client.post("/events", json=event).status_code == 401
        assert client.post("/events", json=event, headers={"Authorization": "Bearer fixture-guard"}).status_code == 401
        assert client.post("/events", json=event, headers={"Authorization": "Bearer fixture-access"}).status_code == 201
        assert client.get("/events").status_code == 403
