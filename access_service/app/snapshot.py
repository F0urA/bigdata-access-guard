"""Снимок эталона в памяти реплики сервиса доступа (этап 2)."""
import time
from dataclasses import dataclass

import psycopg


@dataclass(frozen=True)
class Reference:
    """Активная версия эталонной матрицы и эталонного перечня."""
    version: int
    matrix: frozenset        # (группа, категория, действие)
    subjects: dict           # учётная запись -> состояние
    groups: dict             # учётная запись -> frozenset групп


class Snapshot:
    def __init__(self, max_age, clock=time.monotonic):
        self.max_age = max_age
        self.clock = clock
        self.ref = None
        self.loaded_at = None

    def load(self, ref):
        self.ref = ref
        self.loaded_at = self.clock()

    def age(self):
        if self.loaded_at is None:
            return float("inf")
        return self.clock() - self.loaded_at

    def is_fresh(self):
        """Снимок загружен и не старше предельного возраста."""
        return self.ref is not None and self.age() <= self.max_age


ACTIVE = "SELECT version FROM matrix_versions WHERE active"


async def load_reference(dsn):
    """Читает активную версию эталона из PostgreSQL."""
    async with await psycopg.AsyncConnection.connect(dsn) as conn:
        await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        cur = await conn.execute(ACTIVE)
        active = await cur.fetchone()
        if active is None:
            raise RuntimeError("нет активной версии эталона")
        (version,) = active
        cur = await conn.execute(
            "SELECT group_name, category, action FROM access_matrix"
            " WHERE version = %s", (version,))
        matrix = frozenset(await cur.fetchall())
        cur = await conn.execute(
            "SELECT login, state FROM subjects WHERE version = %s",
            (version,))
        subjects = dict(await cur.fetchall())
        cur = await conn.execute(
            "SELECT login, group_name FROM subject_groups"
            " WHERE version = %s", (version,))
        groups = {}
        for login, group in await cur.fetchall():
            groups.setdefault(login, set()).add(group)
    return Reference(version, matrix, subjects,
                     {k: frozenset(v) for k, v in groups.items()})
