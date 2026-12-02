"""Резервирование пути в PAP до обращения к HDFS."""
import posixpath

import psycopg
from fastapi.responses import JSONResponse

from .checks import Denied, check_permission
from .secure_hdfs import valid_path


MAX_UPLOAD = 512 * 1024 * 1024


class PlacementRegistry:
    def __init__(self, dsn):
        self.dsn = dsn

    async def lookup(self, path):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute("""
                SELECT p.category, p.kind, p.owner_login, p.materialized,
                    CASE WHEN EXISTS (
                         SELECT 1 FROM placements a
                         WHERE starts_with(p.path, a.path || '/') AND a.state <> 'verified'
                    ) THEN 'unverified' ELSE p.state END
                FROM placements p WHERE p.path = %s
            """, (path,))
            row = await cur.fetchone()
        if row:
            category, kind, owner, materialized, state = row
            return {"category": category, "kind": kind, "owner": owner,
                    "materialized": materialized, "state": state}
        return {"category": None, "kind": None, "state": None}

    async def reserve(self, path, kind, category, login):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute("""
                INSERT INTO placements (path, kind, category, owner_login)
                VALUES (%s, %s, %s, %s) ON CONFLICT DO NOTHING RETURNING path
            """, (path, kind, category, login))
            return await cur.fetchone() is not None

    async def finish(self, path, login):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute("""
                UPDATE placements SET materialized = true
                WHERE path = %s AND owner_login = %s AND state = 'unverified'
                  AND NOT materialized
            """, (path, login))
            if cur.rowcount != 1:
                raise Denied(503, 6, "резервирование объекта утрачено")


def placement_parameters(request, path, root, op):
    if not root or request.method != "PUT" or op not in {"MKDIRS", "CREATE"}:
        raise Denied(403, 4, "операция не поддерживается защищённым профилем")
    valid_path(path)
    if not path.startswith(root + "/"):
        raise Denied(403, 4, "путь вне разрешённой области размещения")
    expected = {"op", "category"} if op == "MKDIRS" else {"op"}
    items = request.query_params.multi_items()
    if len(items) != len(expected) or {k for k, _ in items} != expected:
        raise Denied(400, 4, "неподдерживаемые параметры размещения")
    lengths = request.headers.getlist("content-length")
    if op == "MKDIRS":
        if lengths not in ([], ["0"]) or "transfer-encoding" in request.headers:
            raise Denied(400, 4, "создание каталога не принимает тело запроса")
        return request.query_params["category"], 0
    if (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit()
            or len(lengths[0]) > 10 or "transfer-encoding" in request.headers):
        raise Denied(411, 4, "для записи нужен точный Content-Length")
    size = int(lengths[0])
    if size > MAX_UPLOAD:
        raise Denied(413, 4, "превышен лимит размера файла")
    return None, size


async def place(ctx, request, path, login, subject, ref, op, category, size):
    kind = "directory" if op == "MKDIRS" else "file"
    registry = ctx.placements
    try:
        parent = await registry.lookup(posixpath.dirname(path))
        if parent["kind"] != "directory" or parent["state"] != "verified":
            raise Denied(403, 4, "родительский каталог не зарегистрирован или не проверен")
        if kind == "directory":
            can_restrict = (parent["category"], category) == ("anon", "pdn") and (
                posixpath.dirname(path) != ctx.write_root)
            if category != parent["category"] and not can_restrict:
                raise Denied(403, 4, "категория каталога не может ослаблять защиту родителя")
        else:
            category = parent["category"]
        check_permission(ref, login, subject, parent, "place", category)
        if not await registry.reserve(path, kind, category, login):
            existing = await registry.lookup(path)
            if (kind == "directory" and existing["kind"] == kind and
                    existing["category"] == category and existing["owner"] == login and
                    existing["materialized"]):
                return JSONResponse({"boolean": True})
            raise Denied(409, 4, "путь уже зарезервирован, перезапись запрещена")
        if kind == "directory":
            await ctx.secure_hdfs.mkdir(path, login)
        else:
            await ctx.secure_hdfs.create(path, login, request.stream(), size)
        await registry.finish(path, login)
    except psycopg.Error:
        raise Denied(503, 6, "реестр размещения недоступен") from None
    return JSONResponse({"boolean": True, "state": "unverified"},
                        status_code=201 if kind == "file" else 200)
