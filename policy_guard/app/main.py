"""Сервис верификации policy-guard (Policy Guard, сценарий С1)."""
import asyncio
import logging
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx
from fastapi import BackgroundTasks, HTTPException, Request
from prometheus_client import Counter, Gauge, Histogram
from pydantic import BaseModel

from common.audit_client import AuditClient
from common.ranger import RangerAdmin, UnsupportedRangerService
from common.service import create_app
from common.settings import backend_mode, database_url, env, env_float

from .inspection import inspect_cycle, unsupported_cycle
from .repo import GuardRepo
from .verify import check_policies, verify_object

log = logging.getLogger("policy-guard")
CYCLES = Counter("guard_cycles_total", "Циклы опроса", ["result"])
RANGER_UP = Gauge("guard_ranger_admin_up", "Последний запрос снимка Ranger Admin")
FINDINGS = Gauge("guard_ranger_excess_paths", "Пути с потенциально лишними подтверждённо не устранёнными разрешениями")
DURATION = Histogram("guard_cycle_seconds", "Время цикла сверки политик")


@dataclass
class Context:
    ranger: RangerAdmin
    repo: GuardRepo
    audit: AuditClient
    service: str
    policy_version: object = None
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    secure: bool = False
    write_root: str = ""
    trusted_admin: str = ""
    writer: RangerAdmin | None = None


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
            with DURATION.time():
                if ctx.secure:
                    try:
                        revision, policies = await ctx.ranger.hdfs_snapshot()
                    except UnsupportedRangerService as exc:
                        RANGER_UP.set(1)
                        FINDINGS.set(await unsupported_cycle(ctx.repo, ctx.audit, ctx.write_root, str(exc)))
                        CYCLES.labels("error").inc()
                        continue
                    except Exception:
                        RANGER_UP.set(0)
                        raise
                    RANGER_UP.set(1)
                    FINDINGS.set(await inspect_cycle(
                        policies, ctx.repo, ctx.audit, ctx.write_root, ctx.trusted_admin,
                        ranger=ctx.ranger, writer=ctx.writer, revision=revision))
                else:
                    for obj in await ctx.repo.objects("unverified"):
                        await verify_safely(ctx, obj["path"], obj["category"])
                    async with ctx.lock:
                        await check_policies(ctx)
                    RANGER_UP.set(1)
            CYCLES.labels("ok").inc()
        except Exception as exc:
            if not ctx.secure:
                RANGER_UP.set(0)
            CYCLES.labels("error").inc()
            log.warning("сверка политик не выполнена: %s", type(exc).__name__)
            await ctx.audit.send("ranger_inspection_failed", "error", severity="warning",
                                 reason=type(exc).__name__)


@asynccontextmanager
async def lifespan(app):
    secure = backend_mode() == "secure"
    async with httpx.AsyncClient(timeout=10.0, trust_env=False) as http:
        service = env("RANGER_SERVICE", "hadoopdev")
        ctx = Context(
            ranger=RangerAdmin(http, env("RANGER_URL") if secure else env(
                               "RANGER_URL", "http://emulator:8000"),
                               service, env("RANGER_USER", "admin"),
                               env("RANGER_PASSWORD"), "policy-guard"),
            repo=GuardRepo(database_url()),
            audit=AuditClient(http, env("AUDIT_URL", "http://audit:8000"),
                              "policy-guard"),
            service=service, secure=secure,
            write_root=env("HDFS_WRITE_ROOT", "") if secure else "",
            trusted_admin=env("HDFS_TRUSTED_ADMIN", "") if secure else "")
        if secure and env("RANGER_REPAIR_USER", ""):
            ctx.writer = RangerAdmin(http, env("RANGER_URL"), service,
                                     env("RANGER_REPAIR_USER"), env("RANGER_REPAIR_PASSWORD"),
                                     "policy-guard")
        app.state.ctx = ctx
        task = asyncio.create_task(
            guard_loop(ctx, env_float("GUARD_POLL_PERIOD", 30)))
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


app = create_app("policy-guard", lifespan)


@app.post("/objects", status_code=202)
async def register_object(note: ObjectNote,
                          background: BackgroundTasks,
                          request: Request):
    """Новый объект: сначала реестр, затем ответ 202."""
    ctx = request.app.state.ctx
    if ctx.secure:
        raise HTTPException(405, "объекты регистрирует шлюз размещения")
    await ctx.repo.register(note.path, note.category)
    background.add_task(verify_safely, ctx, note.path, note.category)
    return {"path": note.path, "state": "unverified"}


@app.get("/health/ready")
async def ready():
    return {"status": "ready"}
