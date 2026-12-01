"""Сервис сверки reconciler (Reconciler, сценарий С2)."""
import asyncio
import logging
import time
from contextlib import asynccontextmanager

import httpx
from prometheus_client import Gauge, Histogram

from common.audit_client import AuditClient
from common.directory import KeycloakDirectory
from common.ranger import RangerAdmin
from common.service import create_app
from common.settings import backend_mode, database_url, env, env_float

from .reconcile import ReferenceRepo, inspect_directory, reconcile_cycle

log = logging.getLogger("reconciler")
FOUND = Gauge("reconcile_discrepancies",
              "Расхождений в последнем цикле сверки")
LAST_OK = Gauge("reconcile_last_success_timestamp_seconds",
                "Момент последней успешной сверки")
STARTED = Gauge("reconcile_started_timestamp_seconds", "Запуск reconciler")
PERIOD = Gauge("reconcile_period_seconds", "Интервал между циклами сверки")
DURATION = Histogram("reconcile_cycle_seconds", "Время цикла сверки каталога")


async def run_cycle(source, repo, audit, reconcile=reconcile_cycle):
    """Цикл сверки, который всегда завершается итоговым событием."""
    try:
        with DURATION.time():
            found = await reconcile(source, repo, audit)
    except Exception as exc:
        log.warning("сверка не выполнена: %s", type(exc).__name__)
        await audit.send("reconcile_failed", "error", reason=type(exc).__name__,
                         severity="high")
        return
    FOUND.set(len(found))
    LAST_OK.set(time.time())
    await audit.send("reconcile_done", "ok",
                     reason="сверка выполнена, расхождений — %d"
                     % len(found))


async def reconcile_loop(source, repo, audit, period, reconcile):
    while True:
        await run_cycle(source, repo, audit, reconcile)
        await asyncio.sleep(period)


@asynccontextmanager
async def lifespan(app):
    period = env_float("RECONCILE_PERIOD", 600)
    if not 0 < period < 3600:
        raise RuntimeError("период сверки должен быть между 0 и 3600 с")
    PERIOD.set(period)
    STARTED.set(time.time())
    LAST_OK.set(0)
    async with httpx.AsyncClient(timeout=10.0, trust_env=False) as http:
        if backend_mode() == "secure":
            source = KeycloakDirectory(
                http, env("KEYCLOAK_URL"), env("KEYCLOAK_REALM", "bigdata"),
                env("RECONCILER_CLIENT_ID", "reconciler"), env("RECONCILER_CLIENT_SECRET"))
            reconcile = inspect_directory
        else:
            source = RangerAdmin(http, env("RANGER_URL", "http://emulator:8000"),
                                 env("RANGER_SERVICE", "hadoopdev"),
                                 env("RANGER_USER", "admin"), env("RANGER_PASSWORD"),
                                 "reconciler")
            reconcile = reconcile_cycle
        audit = AuditClient(http, env("AUDIT_URL", "http://audit:8000"),
                            "reconciler")
        task = asyncio.create_task(reconcile_loop(
            source, ReferenceRepo(database_url()), audit, period, reconcile))
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


app = create_app("reconciler", lifespan)


@app.get("/health/ready")
async def ready():
    return {"status": "ready"}
