"""Сервис регистрации audit (Audit и Alerting)."""
from contextlib import asynccontextmanager
import secrets
from typing import Literal, Optional

import psycopg
from fastapi import HTTPException, Request
from prometheus_client import Counter
from pydantic import BaseModel

from common.service import create_app
from common.settings import backend_mode, database_url, env

EVENTS = Counter("audit_events_total", "Зарегистрированные события",
                 ["source", "kind", "severity"])


class Event(BaseModel):
    """Состав полей события выбран с учётом ГОСТ Р 59548-2022."""
    source: str
    kind: str
    result: str
    severity: Literal["info", "warning", "high"] = "info"
    subject: Optional[str] = None
    object: Optional[str] = None
    action: Optional[str] = None
    reason: Optional[str] = None


class Journal:
    def __init__(self, dsn):
        self.dsn = dsn

    async def append(self, e):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute(
                "INSERT INTO audit_events (source, kind, severity, subject,"
                " object, action, result, reason)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
                " RETURNING id, ts",
                (e.source, e.kind, e.severity, e.subject, e.object,
                 e.action, e.result, e.reason))
            return await cur.fetchone()

    async def recent(self, limit):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute(
                "SELECT id, ts, source, kind, severity, subject, object,"
                " action, result, reason FROM audit_events"
                " ORDER BY id DESC LIMIT %s", (limit,))
            names = [c.name for c in cur.description]
            return [dict(zip(names, r)) for r in await cur.fetchall()]


@asynccontextmanager
async def lifespan(app):
    app.state.journal = Journal(database_url())
    app.state.ingest_tokens = {}
    if backend_mode() == "secure":
        app.state.ingest_tokens = {
            source: ("Bearer " + env("AUDIT_TOKEN_" + source.upper().replace("-", "_"))).encode()
            for source in ("access-service", "policy-guard", "reconciler")
        }
    yield


app = create_app("audit", lifespan)


@app.post("/events", status_code=201)
async def register_event(event: Event, request: Request):
    """Запись события в журнал и увеличение счётчика для Prometheus."""
    tokens = request.app.state.ingest_tokens
    expected = tokens.get(event.source)
    if tokens and (not expected or not secrets.compare_digest(
            request.headers.get("authorization", "").encode(), expected)):
        raise HTTPException(401, "источник события не аутентифицирован")
    event_id, ts = await request.app.state.journal.append(event)
    EVENTS.labels(event.source, event.kind, event.severity).inc()
    return {"id": event_id, "ts": ts.isoformat()}


@app.get("/events")
async def recent_events(request: Request, limit: int = 50):
    if request.app.state.ingest_tokens:
        raise HTTPException(403, "журнал доступен через административный контур")
    return await request.app.state.journal.recent(min(limit, 500))


@app.get("/health/ready")
async def ready():
    return {"status": "ready"}
