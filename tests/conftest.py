"""Подставные хранилища и маршрутизация HTTP для модульных тестов.

PostgreSQL, Redis и Keycloak заменены объектами в памяти; Ranger Admin
и HDFS — настоящим эмулятором, вызываемым через ASGI без сети.
"""
import asyncio
import os
import sys
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from access_service.app.main import Context as AccessContext  # noqa: E402
from access_service.app.snapshot import Reference, Snapshot  # noqa: E402
from common.audit_client import AuditClient  # noqa: E402
from common.ranger import RangerAdmin  # noqa: E402
from emulator.app import main as emulator  # noqa: E402

ISSUER = "http://keycloak:8080/realms/bigdata"
AUDIENCE = "access-service"
os.environ.setdefault("RANGER_PASSWORD", "rangerpass")


def run(coro):
    return asyncio.run(coro)


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


class FakeRedis:
    def __init__(self, clock):
        self.clock, self.data = clock, {}

    async def get(self, key):
        value, expires = self.data.get(key, (None, 0))
        return value if self.clock() < expires else None

    async def set(self, key, value, ex):
        self.data[key] = (value, self.clock() + ex)

    async def delete(self, *keys):
        for k in keys:
            self.data.pop(k, None)

    async def scan_iter(self, pattern):
        prefix = pattern.rstrip("*")
        for key in list(self.data):
            if key.startswith(prefix):
                yield key


class FailingRedis(FakeRedis):
    async def get(self, key):
        raise ConnectionError("Redis недоступен")


class FakeDirectory:
    """Keycloak: состояние записи и группы."""

    def __init__(self):
        self.users = {
            "petrov": {"enabled": True, "groups": ["analysts"]},
            "sidorova": {"enabled": True, "groups": ["pdn_operators"]},
            "ivanov": {"enabled": False, "groups": []},
        }

    async def user_attrs(self, login):
        return self.users.get(login, {"enabled": False, "groups": []})


class Store:
    """Общее состояние PostgreSQL: эталон, реестр, политики, журнал."""

    def __init__(self):
        self.matrix = {
            ("analysts", "anon", "read"),
            ("pdn_operators", "anon", "read"),
            ("pdn_operators", "anon", "place"),
            ("pdn_operators", "pdn", "read"),
            ("pdn_operators", "pdn", "place"),
            ("etl_anon", "anon", "place"),
        }
        self.subjects = {"petrov": "active", "sidorova": "active",
                         "ivanov": "blocked", "kozlov": "active"}
        self.groups = {"petrov": {"analysts"},
                       "sidorova": {"pdn_operators"},
                       "kozlov": {"etl_anon"}}
        self.objects = {"/data/marts/sales": {
            "path": "/data/marts/sales", "category": "anon",
            "state": "verified"}}
        self.policy_versions = {}

    def reference(self):
        return Reference(1, frozenset(self.matrix), dict(self.subjects),
                         {k: frozenset(v) for k, v in self.groups.items()})


class FakeRegistry:
    def __init__(self, store):
        self.store = store

    async def lookup(self, paths):
        return {p: dict(self.store.objects[p]) for p in paths
                if p in self.store.objects}


class FakeGuardRepo:
    def __init__(self, store):
        self.store = store

    async def register(self, path, category):
        self.store.objects[path] = {"path": path, "category": category,
                                    "state": "unverified"}

    async def mark_verified(self, path):
        self.store.objects[path]["state"] = "verified"

    async def objects(self, state=None):
        return [dict(o) for o in self.store.objects.values()
                if state is None or o["state"] == state]

    async def permitted_groups(self, category, action):
        return {g for g, c, a in self.store.matrix
                if c == category and a == action}

    async def verified_policies(self):
        return dict(self.store.policy_versions)

    async def save_policies(self, policies):
        for p in policies:
            self.store.policy_versions[p["id"]] = {
                "version": p.get("version"), "body": dict(p)}


class FakeReferenceRepo:
    def __init__(self, store):
        self.store = store

    async def reference(self):
        return dict(self.store.subjects), {
            k: set(v) for k, v in self.store.groups.items()}


class Router(httpx.AsyncBaseTransport):
    """Направляет запросы по имени узла, как DNS кластера."""

    def __init__(self, store):
        self.store = store
        self.events = []
        self.guard_up = True
        self.hdfs_calls = 0
        self.hdfs_urls = []
        self.emulator = httpx.ASGITransport(app=emulator.app)

    async def handle_async_request(self, request):
        host = request.url.host
        if host == "emulator":
            if request.url.path.startswith("/webhdfs"):
                self.hdfs_calls += 1
                self.hdfs_urls.append(request.url)
            return await self.emulator.handle_async_request(request)
        if host == "audit":
            import json
            self.events.append(json.loads(request.content))
            return httpx.Response(201, json={"id": len(self.events)})
        if host == "policy-guard":
            if not self.guard_up:
                return httpx.Response(503)
            import json
            note = json.loads(request.content)
            await FakeGuardRepo(self.store).register(
                note["path"], note["category"])
            return httpx.Response(202, json={"state": "unverified"})
        return httpx.Response(404)


class Keys:
    def __init__(self):
        self.private = rsa.generate_private_key(
            public_exponent=65537, key_size=2048)
        self.public = self.private.public_key()

    def get_signing_key_from_jwt(self, token):
        return SimpleNamespace(key=self.public)

    def token(self, login, *, issuer=ISSUER, audience=AUDIENCE,
              lifetime=300, key=None):
        now = int(time.time())
        claims = {"preferred_username": login, "sub": login, "iss": issuer,
                  "aud": audience, "iat": now, "exp": now + lifetime}
        return jwt.encode(claims, key or self.private, algorithm="RS256")


KEYS = Keys()


@pytest.fixture
def env():
    """Собранный стенд: сервис доступа, эмулятор, подставные хранилища."""
    emulator.reset()
    clock = Clock()
    store = Store()
    router = Router(store)
    http = httpx.AsyncClient(transport=router)
    snapshot = Snapshot(max_age=300, clock=clock)
    snapshot.load(store.reference())
    ctx = AccessContext(
        snapshot=snapshot, jwks=KEYS, issuer=ISSUER, audience=AUDIENCE,
        redis=FakeRedis(clock), directory=FakeDirectory(),
        registry=FakeRegistry(store), http=http,
        audit=AuditClient(http, "http://audit:8000", "access-service"),
        hdfs_url="http://emulator:8000", proxy_user="access-service",
        guard_url="http://policy-guard:8000", attrs_ttl=60)
    ranger = RangerAdmin(http, "http://emulator:8000", "hadoopdev",
                         "admin", "rangerpass", "test")
    guard = SimpleNamespace(
        ranger=ranger, repo=FakeGuardRepo(store), service="hadoopdev",
        audit=AuditClient(http, "http://audit:8000", "policy-guard"),
        policy_version=None)
    return SimpleNamespace(ctx=ctx, store=store, router=router,
                           clock=clock, http=http, ranger=ranger,
                           guard=guard, keys=KEYS)
