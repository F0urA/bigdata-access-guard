"""Сервис верификации policy-guard (Policy Guard, сценарий С1)."""
import asyncio
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx
from fastapi import BackgroundTasks, Request
from prometheus_client import Counter
from pydantic import BaseModel

from common.audit_client import AuditClient
from common.ranger import RangerAdmin
from common.service import create_app
from common.settings import database_url, env, env_float

from .repo import GuardRepo
from .verify import check_policies, verify_object

log = logging.getLogger("policy-guard")
CYCLES = Counter("guard_cycles_total", "Циклы опроса", ["result"])


@dataclass
class Context:
    ranger: RangerAdmin
    repo: GuardRepo
    audit: AuditClient
    service: str
    policy_version: object = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class ObjectNote(BaseModel):
    path: str
    category: str


async def verify_safely(ctx, path, category):
    """Проверка объекта; при сбое объект остаётся закрытым."""
    async with ctx.lock:
        try:
            await verify_object(ctx, path, category)
        except Exception as exc:
            log.warning("объект %s не проверен: %s", path, exc)
            await ctx.audit.send(
                "verification_failed", "retry", object=path,
                reason=str(exc), severity="warning")


async def guard_loop(ctx, period):
    """Опрос версии политик и повторная проверка закрытых объектов."""
    while True:
        await asyncio.sleep(period)
        try:
            for obj in await ctx.repo.objects("unverified"):
                await verify_safely(ctx, obj["path"], obj["category"])
            async with ctx.lock:
                await check_policies(ctx)
            CYCLES.labels("ok").inc()
        except Exception as exc:
            CYCLES.labels("error").inc()
            log.warning("опрос политик не выполнен: %s", exc)


@asynccontextmanager
async def lifespan(app):
    async with httpx.AsyncClient(timeout=10.0) as http:
        service = env("RANGER_SERVICE", "hadoopdev")
        ctx = Context(
            ranger=RangerAdmin(http, env("RANGER_URL",
                                         "http://emulator:8000"),
                               service, env("RANGER_USER", "admin"),
                               env("RANGER_PASSWORD"), "policy-guard"),
            repo=GuardRepo(database_url()),
            audit=AuditClient(http, env("AUDIT_URL", "http://audit:8000"),
                              "policy-guard"),
            service=service)
        app.state.ctx = ctx
        task = asyncio.create_task(
            guard_loop(ctx, env_float("GUARD_POLL_PERIOD", 30)))
        yield
        task.cancel()


app = create_app("policy-guard", lifespan)


@app.post("/objects", status_code=202)
async def register_object(note: ObjectNote,
                          background: BackgroundTasks,
                          request: Request):
    """Новый объект: сначала реестр, затем ответ 202."""
    ctx = request.app.state.ctx
    await ctx.repo.register(note.path, note.category)
    background.add_task(verify_safely, ctx, note.path, note.category)
    return {"path": note.path, "state": "unverified"}


@app.get("/health/ready")
async def ready():
    return {"status": "ready"}
