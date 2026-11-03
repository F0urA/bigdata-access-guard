"""Получение атрибутов субъекта и объекта через PIP (Redis).

Ключи Redis заполняет сам сервис доступа по схеме cache-aside: при
отсутствии ключа атрибуты запрашиваются у источника — Keycloak или
реестра объектов — и сохраняются с ограниченным временем жизни.
"""
import json
import posixpath
import time

import httpx
import psycopg


class KeycloakDirectory:
    """Состояние учётной записи и группы по данным Keycloak."""

    def __init__(self, http, base_url, realm, client_id, secret):
        self.http = http
        self.admin = "%s/admin/realms/%s" % (base_url, realm)
        self.token_url = ("%s/realms/%s/protocol/openid-connect/token"
                          % (base_url, realm))
        self.client = (client_id, secret)
        self._token, self._expires = None, 0.0

    async def _admin_token(self):
        # сервисная учётная запись клиента access-service имеет только
        # роль view-users: паттерн читает каталог, но не изменяет его
        if self._token and time.monotonic() < self._expires - 10:
            return self._token
        resp = await self.http.post(self.token_url, data={
            "grant_type": "client_credentials",
            "client_id": self.client[0], "client_secret": self.client[1]})
        resp.raise_for_status()
        body = resp.json()
        self._token = body["access_token"]
        self._expires = time.monotonic() + body["expires_in"]
        return self._token

    async def user_attrs(self, login):
        headers = {"Authorization": "Bearer " + await self._admin_token()}
        resp = await self.http.get(
            self.admin + "/users", headers=headers,
            params={"username": login, "exact": "true"})
        resp.raise_for_status()
        users = resp.json()
        if not users:
            return {"enabled": False, "groups": []}
        resp = await self.http.get(
            "%s/users/%s/groups" % (self.admin, users[0]["id"]),
            headers=headers)
        resp.raise_for_status()
        return {"enabled": users[0]["enabled"],
                "groups": sorted(g["name"] for g in resp.json())}


class ObjectRegistry:
    """Реестр объектов в PostgreSQL (доступ только на чтение)."""

    def __init__(self, dsn):
        self.dsn = dsn

    async def lookup(self, paths):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute(
                "SELECT path, category, state FROM objects"
                " WHERE path = ANY(%s)", (list(paths),))
            return {p: {"path": p, "category": c, "state": s}
                    for p, c, s in await cur.fetchall()}


def canonical(path):
    """Абсолютный путь без «..», «.» и повторных «/»."""
    return posixpath.normpath("/" + path.lstrip("/"))


def object_candidates(path):
    """Объект запроса — сам каталог или каталог, содержащий файл.

    Категория не наследуется от вышестоящих каталогов: иначе паттерн
    повторил бы ошибку наследования из сценария С1.
    """
    path = canonical(path)
    return path, posixpath.dirname(path)


async def get_subject_attrs(redis, directory, login, ttl):
    key = "subject:" + login
    cached = await redis.get(key)
    if cached is not None:
        return json.loads(cached)
    attrs = await directory.user_attrs(login)
    await redis.set(key, json.dumps(attrs), ex=int(ttl))
    return attrs


async def get_object_attrs(redis, registry, path, ttl):
    own, parent = object_candidates(path)
    key = "object:" + own
    cached = await redis.get(key)
    if cached is not None:
        return json.loads(cached)
    found = await registry.lookup((own, parent))
    attrs = found.get(own) or found.get(parent)
    if attrs is None:
        # незарегистрированный объект не кэшируется: после внесения
        # в реестр он должен стать видимым без ожидания
        return {"path": own, "category": None, "state": None}
    await redis.set(key, json.dumps(attrs), ex=int(ttl))
    return attrs


async def forget_object(redis, path):
    """Удаляет ключи объекта и вложенных путей после его изменения."""
    keys = [k async for k in redis.scan_iter("object:%s*" % path)]
    if keys:
        await redis.delete(*keys)
