"""Сервис сверки reconciler (Reconciler, сценарий С2)."""
import asyncio
import logging
import time
from contextlib import asynccontextmanager

import httpx
from prometheus_client import Gauge

from common.audit_client import AuditClient
from common.ranger import RangerAdmin
from common.service import create_app
from common.settings import database_url, env, env_float

from .reconcile import ReferenceRepo, reconcile_cycle

log = logging.getLogger("reconciler")
FOUND = Gauge("reconcile_discrepancies",
              "Расхождений в последнем цикле сверки")
LAST_OK = Gauge("reconcile_last_success_timestamp_seconds",
                "Момент последней успешной сверки")


async def run_cycle(ranger, repo, audit):
    """Цикл сверки, который всегда завершается итоговым событием."""
    try:
        found = await reconcile_cycle(ranger, repo, audit)
    except Exception as exc:
        log.warning("сверка не выполнена: %s", exc)
        await audit.send("reconcile_failed", "error", reason=str(exc),
                         severity="high")
        return
    FOUND.set(len(found))
    LAST_OK.set(time.time())
    await audit.send("reconcile_done", "ok",
                     reason="сверка выполнена, расхождений — %d"
                     % len(found))


async def reconcile_loop(ranger, repo, audit, period):
    while True:
        await run_cycle(ranger, repo, audit)
        await asyncio.sleep(period)


@asynccontextmanager
async def lifespan(app):
    period = env_float("RECONCILE_PERIOD", 600)
    if period >= 3600:
        # расхождение, внесённое UserSync, должно устраняться
        # до следующего цикла синхронизации (пункт 2.1.4)
        raise RuntimeError("период сверки должен быть меньше 60 мин")
    async with httpx.AsyncClient(timeout=10.0) as http:
        ranger = RangerAdmin(
            http, env("RANGER_URL", "http://emulator:8000"),
            env("RANGER_SERVICE", "hadoopdev"),
            env("RANGER_USER", "admin"), env("RANGER_PASSWORD"),
            "reconciler")
        audit = AuditClient(http, env("AUDIT_URL", "http://audit:8000"),
                            "reconciler")
        task = asyncio.create_task(reconcile_loop(
            ranger, ReferenceRepo(database_url()), audit, period))
        yield
        task.cancel()


app = create_app("reconciler", lifespan)


@app.get("/health/ready")
async def ready():
    return {"status": "ready"}
