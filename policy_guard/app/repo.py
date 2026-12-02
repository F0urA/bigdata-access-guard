"""Реестр объектов и проверенные версии политик в PostgreSQL."""
import psycopg
from psycopg.types.json import Jsonb

ACTIVE = "(SELECT version FROM matrix_versions WHERE active)"


class GuardRepo:
    def __init__(self, dsn):
        self.dsn = dsn

    async def _rows(self, sql, args=()):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            cur = await conn.execute(sql, args)
            return await cur.fetchall() if cur.description else []

    async def register(self, path, category):
        """Объект вносится (или возвращается) в состояние «не проверен»."""
        await self._rows(
            "INSERT INTO objects (path, category, state)"
            " VALUES (%s, %s, 'unverified')"
            " ON CONFLICT (path) DO UPDATE SET category = EXCLUDED.category,"
            " state = 'unverified', updated_at = now()", (path, category))

    async def mark_verified(self, path):
        await self._rows(
            "UPDATE objects SET state = 'verified', updated_at = now()"
            " WHERE path = %s", (path,))

    async def objects(self, state=None):
        sql = "SELECT path, category, state FROM objects"
        rows = await self._rows(sql if state is None else sql + " WHERE state = %s",
                                () if state is None else (state,))
        return [{"path": p, "category": c, "state": s} for p, c, s in rows]

    async def permitted_groups(self, category, action):
        rows = await self._rows(
            "SELECT group_name FROM access_matrix WHERE version = " + ACTIVE
            + " AND category = %s AND action = %s", (category, action))
        return {r[0] for r in rows}

    async def policy_reference(self):
        _, objects, _, groups = await self.audit_reference()
        return objects, groups

    async def audit_reference(self, write_root=""):
        """Категории и матрица из одного согласованного снимка PostgreSQL."""
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur = await conn.execute("SELECT version FROM matrix_versions WHERE active")
            row = await cur.fetchone()
            if row is None:
                raise RuntimeError("нет активной версии эталона")
            (version,) = row
            cur = await conn.execute("SELECT path, category FROM objects ORDER BY path")
            objects = await cur.fetchall()
            placements = []
            if write_root:
                cur = await conn.execute("""
                    SELECT path, category, state FROM placements
                    WHERE materialized
                      AND (path = %s OR starts_with(path, %s || '/')) ORDER BY path
                """, (write_root, write_root))
                placements = await cur.fetchall()
            cur = await conn.execute(
                "SELECT category, group_name FROM access_matrix WHERE version = %s AND action = 'read'",
                (version,))
            groups = {}
            for category, group in await cur.fetchall():
                groups.setdefault(category, set()).add(group)
        return version, objects, placements, groups

    async def update_placement(self, path, previous, state, version):
        changed = await self._rows("""
            UPDATE placements SET state = %s
            WHERE path = %s AND state = %s AND materialized
              AND %s = (SELECT version FROM matrix_versions WHERE active)
            RETURNING path
        """, (state, path, previous, version))
        return bool(changed)

    async def hdfs_confirmed(self, path, matrix, revision, prior_correction=None):
        policy_id = prior_correction["id"] if prior_correction else None
        policy_version = prior_correction["version"] if prior_correction else None
        return bool(await self._rows("""
            SELECT 1 FROM guard_hdfs_confirmations
            WHERE path = %s AND ((matrix_version = %s AND ranger_revision = %s)
                                 OR (policy_id = %s AND policy_version = %s))
            LIMIT 1
        """, (path, matrix, revision, policy_id, policy_version)))

    async def verified_policies(self):
        rows = await self._rows(
            "SELECT DISTINCT ON (policy_id) policy_id, version, body"
            " FROM policy_versions ORDER BY policy_id, version DESC")
        return {i: {"version": v, "body": b} for i, v, b in rows}

    async def save_policies(self, policies):
        for p in policies:
            await self._rows(
                "INSERT INTO policy_versions (policy_id, version, body)"
                " VALUES (%s, %s, %s) ON CONFLICT DO NOTHING",
                (p["id"], p.get("version", 1), Jsonb(p)))
