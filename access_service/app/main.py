"""Сервис доступа access-service: PEP и PDP паттерна."""
import asyncio
import json
import logging
import ssl
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass

import httpx
import jwt
import redis.asyncio as aioredis
from fastapi import Request, Response
from prometheus_client import Counter, Gauge, Histogram

from common.audit_client import AuditClient
from common.directory import KeycloakDirectory
from common.service import create_app
from common.settings import backend_mode, database_url, env, env_float

from .attrs import (ObjectRegistry, canonical,
                    get_object_attrs, get_subject_attrs)
from .checks import (OPERATIONS, Denied, check_object, check_permission,
                     check_ready, check_subject, declared_category,
                     verify_token)
from .hdfs import forward_to_hdfs, place_object
from .placement import PlacementRegistry, place, placement_parameters
from .secure_hdfs import SecureWebHDFS, Spnego, open_parameters, valid_path
from .snapshot import Snapshot, load_reference

log = logging.getLogger("access-service")

DECISIONS = Counter("access_decisions_total",
                    "Решения сервиса доступа", ["result", "stage"])
LATENCY = Histogram("access_decision_seconds",
                    "Время комплексной проверки запроса")
SNAPSHOT_AGE = Gauge("access_snapshot_age_seconds",
                     "Возраст снимка эталона в памяти реплики")
SNAPSHOT_LIMIT = Gauge("access_snapshot_max_age_seconds", "Предельный возраст снимка")


@dataclass
class Context:
    """Зависимости обработчика; в тестах заменяются подставными."""
    snapshot: Snapshot
    jwks: object
    issuer: str
    audience: str
    redis: object
    directory: object
    registry: object
    http: httpx.AsyncClient
    audit: AuditClient
    hdfs_url: str
    proxy_user: str
    guard_url: str
    attrs_ttl: float
    secure_hdfs: SecureWebHDFS | None = None
    write_root: str = ""
    placements: PlacementRegistry | None = None


async def load_attrs(ctx, login, path, subject_id=None):
    """Атрибуты субъекта и объекта из PIP; None — не получены."""
    try:
        if subject_id is None:
            subject = await get_subject_attrs(
                ctx.redis, ctx.directory, login, ctx.attrs_ttl)
            obj = await get_object_attrs(ctx.redis, ctx.registry, path, ctx.attrs_ttl)
        else:
            # В защищённом режиме для авторизации нужны актуальная запись
            # с тем же sub и точная запись файла в реестре. Redis выполняет
            # роль PIP для тестового профиля, но кэш не выдаёт разрешений здесь.
            await ctx.redis.ping()
            subject = await ctx.directory.user_attrs(login, subject_id)
            if ctx.write_root and (path == ctx.write_root or path.startswith(ctx.write_root + "/")):
                obj = await ctx.placements.lookup(path)
            else:
                obj = (await ctx.registry.lookup((path,))).get(path)
            if obj is None:
                obj = {"path": path, "category": None, "state": None}
    except Exception as exc:          # недоступен Redis или источник
        log.warning("атрибуты не получены: %s", type(exc).__name__)
        return None, None
    return subject, obj


def bearer(request):
    header = request.headers.get("authorization", "")
    return header[7:] if header.lower().startswith("bearer ") else None


async def execute(ctx, request, path, login, declared):
    """Этап 6: выполнение разрешённого запроса."""
    if declared is not None:
        return await place_object(ctx, path, login, declared)
    return await forward_to_hdfs(
        ctx, request.method, path, dict(request.query_params),
        login, await request.body())


async def handle_request(ctx, request, path):
    """Комплексная проверка запроса WebHDFS (рисунки 4 и 5)."""
    params = request.query_params
    op = params.get("op", "").upper()
    action = OPERATIONS.get(op)
    path = "/" + path if ctx.secure_hdfs else canonical(path)
    login = None
    try:
        # загрузка ключей Keycloak блокирует поток, а не цикл событий
        identity = await asyncio.to_thread(
            verify_token, bearer(request), ctx.jwks,
            ctx.issuer, ctx.audience, with_subject_id=ctx.secure_hdfs is not None)
        if ctx.secure_hdfs:
            login, subject_id = identity
            if request.method == "PUT":
                category, size = placement_parameters(request, path, ctx.write_root, op)
            else:
                query = open_parameters(request.method, path, params)
        else:
            login, subject_id = identity, None
        subject, obj = await load_attrs(ctx, login, path, subject_id)
        check_ready(ctx.snapshot, subject, obj)
        ref = ctx.snapshot.ref
        check_subject(ref, login, subject)
        if ctx.secure_hdfs and request.method == "PUT":
            resp = await place(ctx, request, path, login, subject, ref, op, category, size)
        else:
            declared = declared_category(op, params)
            check_object(obj, op, action, declared)
            check_permission(ref, login, subject, obj, action, declared)
            if ctx.secure_hdfs:
                if obj.get("kind") == "directory":
                    raise Denied(403, 4, "OPEN поддерживается для файлов")
                resp = await ctx.secure_hdfs.open(path, query, login)
            else:
                resp = await execute(ctx, request, path, login, declared)
        stage, reason = 6, "проверки пройдены, ответ HDFS"
        ok = resp.status_code < 400
        result = "allowed" if ok else "hdfs_denied"
    except Denied as d:
        stage, reason, result = d.stage, d.reason, "denied"
        resp = Response(json.dumps({"error": d.reason}), d.status,
                        media_type="application/json")
    DECISIONS.labels(result, str(stage)).inc()
    await ctx.audit.send(
        "access_decision", "%s:%d" % (result, resp.status_code),
        subject=login, object=path[:1024] if "\n" not in path and "\r" not in path else None,
        action=op if op in OPERATIONS else None,
        reason="этап %d: %s" % (stage, reason),
        severity="info" if result == "allowed" else "warning")
    return resp


async def refresh_snapshot(snapshot, dsn, period):
    """Периодически обновляет снимок; при ошибке сохраняет прежний."""
    while True:
        try:
            snapshot.load(await load_reference(dsn))
        except Exception as exc:
            log.warning("снимок не обновлён, возраст %.0f с: %s",
                        snapshot.age(), type(exc).__name__)
        await asyncio.sleep(period)


def build_context(http, secure_hdfs=None):
    keycloak = env("KEYCLOAK_URL", "http://keycloak:8080")
    realm = env("KEYCLOAK_REALM", "bigdata")
    certs = "%s/realms/%s/protocol/openid-connect/certs" % (keycloak,
                                                           realm)
    write_root = env("HDFS_WRITE_ROOT", "") if secure_hdfs else ""
    if write_root:
        valid_path(write_root)
    dsn = database_url()
    return Context(
        snapshot=Snapshot(env_float("SNAPSHOT_MAX_AGE", 300)),
        jwks=jwt.PyJWKClient(certs, lifespan=300, timeout=5),
        issuer=env("TOKEN_ISSUER",
                   "http://keycloak:8080/realms/" + realm),
        audience=env("TOKEN_AUDIENCE", "access-service"),
        redis=aioredis.from_url(env("REDIS_URL", "redis://redis:6379"),
                                socket_connect_timeout=3, socket_timeout=3),
        directory=KeycloakDirectory(http, keycloak, realm,
                                    env("KEYCLOAK_CLIENT_ID",
                                        "access-service"),
                                    env("KEYCLOAK_CLIENT_SECRET")),
        registry=ObjectRegistry(dsn),
        http=http,
        audit=AuditClient(http, env("AUDIT_URL", "http://audit:8000"),
                          "access-service"),
        hdfs_url=env("HDFS_URL", "http://emulator:8000"),
        proxy_user=env("HDFS_PROXY_USER", "access-service"),
        guard_url=env("GUARD_URL", "http://policy-guard:8000"),
        attrs_ttl=env_float("ATTRS_TTL", 60),
        secure_hdfs=secure_hdfs,
        write_root=write_root,
        placements=PlacementRegistry(dsn) if write_root else None,
    )


@asynccontextmanager
async def lifespan(app):
    mode = backend_mode()
    async with httpx.AsyncClient(timeout=10.0, trust_env=False) as http:
        if mode == "emulator":
            async with serve_context(app, build_context(http)):
                yield
            return
        tls = ssl.create_default_context(cafile=env("HDFS_CA_FILE"))
        spnego = Spnego(env("HDFS_PRINCIPAL"), env("HDFS_KEYTAB"),
                        env("HDFS_HTTP_PRINCIPAL"))
        async with httpx.AsyncClient(verify=tls, timeout=15.0, trust_env=False) as hdfs_http:
            hdfs = SecureWebHDFS(hdfs_http, env("HDFS_URL"),
                                 env("HDFS_DATANODES").split(), spnego)
            async with serve_context(app, build_context(http, hdfs)):
                yield


@asynccontextmanager
async def serve_context(app, ctx):
    SNAPSHOT_LIMIT.set(ctx.snapshot.max_age)
    SNAPSHOT_AGE.set_function(lambda: min(ctx.snapshot.age(), 1e9))
    app.state.ctx = ctx
    task = asyncio.create_task(refresh_snapshot(ctx.snapshot, database_url(),
                                                env_float("SNAPSHOT_REFRESH", 30)))
    try:
        yield
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        await ctx.redis.aclose()


app = create_app("access-service", lifespan)


@app.get("/health/ready")
async def ready(request: Request):
    # реплика с устаревшим снимком исключается из балансировки
    if request.app.state.ctx.snapshot.is_fresh():
        return {"status": "ready"}
    return Response('{"status": "snapshot stale"}', 503,
                    media_type="application/json")


@app.api_route("/webhdfs/v1/{path:path}", methods=["GET", "PUT"])
async def webhdfs(path: str, request: Request):
    started = time.perf_counter()
    try:
        return await handle_request(request.app.state.ctx, request, path)
    finally:
        LATENCY.observe(time.perf_counter() - started)
