"""Получение атрибутов субъекта и объекта через PIP (Redis).

Ключи Redis заполняет сам сервис доступа по схеме cache-aside: при
отсутствии ключа атрибуты запрашиваются у источника — Keycloak или
реестра объектов — и сохраняются с ограниченным временем жизни.
"""
import json
import posixpath

import psycopg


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
