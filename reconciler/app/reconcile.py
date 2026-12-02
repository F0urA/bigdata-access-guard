"""Сверка с эталонным перечнем и откат расхождений (сценарий С2)."""
from dataclasses import dataclass

import psycopg

ACTIVE = "(SELECT version FROM matrix_versions WHERE active)"
REBLOCK = "заблокировать запись в каталоге повторно"


@dataclass(frozen=True)
class Discrepancy:
    kind: str          # inactive_member, extra_member, missing_member
    user: str
    group: str


def find_discrepancies(members, subjects, groups):
    """Сопоставляет членство в Ranger с эталонным перечнем (таблица 10).

    members  — множество пар (учётная запись, группа) из Ranger;
    subjects — учётная запись -> состояние по эталону;
    groups   — учётная запись -> множество групп по эталону.
    """
    found = []
    for user, group in sorted(members):
        if subjects.get(user) != "active":
            found.append(Discrepancy("inactive_member", user, group))
        elif group not in groups.get(user, set()):
            found.append(Discrepancy("extra_member", user, group))
    for user, expected in sorted(groups.items()):
        if subjects.get(user) == "active":
            for group in sorted(expected):
                if (user, group) not in members:
                    found.append(
                        Discrepancy("missing_member", user, group))
    return found


async def ranger_members(ranger):
    """Пары (учётная запись, группа) по данным Ranger Admin."""
    names = {u["id"]: u["name"] for u in await ranger.users()}
    return {(names[m["userId"]], m["name"])
            for m in await ranger.group_users() if m["userId"] in names}


async def reconcile_cycle(ranger, repo, audit):
    """Один цикл сверки (рисунок 7). Действия только сужают права."""
    members = await ranger_members(ranger)
    subjects, groups = await repo.reference()
    found = find_discrepancies(members, subjects, groups)
    for d in found:
        if d.kind == "missing_member":
            await audit.send(d.kind, "reported", subject=d.user,
                             object=d.group, severity="warning",
                             reason="право не выдаётся автоматически")
            continue
        await ranger.remove_member(d.group, d.user)
        high = d.kind == "inactive_member"
        await audit.send(
            d.kind, "removed", subject=d.user, object=d.group,
            action="remove_member",
            severity="high" if high else "warning",
            reason=REBLOCK if high else "членство вне эталона")
    return found


async def inspect_directory(directory, repo, audit):
    """Сверка известных эталону субъектов через каталог Keycloak."""
    subjects, groups = await repo.reference()
    found = []
    for login, state in sorted(subjects.items()):
        attrs = await directory.user_attrs(login)
        actual = set(attrs["groups"])
        expected = groups.get(login, set())
        if attrs["enabled"] and state != "active":
            found.append(Discrepancy("inactive_account", login, ""))
            found.extend(Discrepancy("inactive_member", login, group) for group in sorted(actual))
        if state == "active":
            found.extend(Discrepancy("extra_member", login, group)
                         for group in sorted(actual - expected))
            found.extend(Discrepancy("missing_member", login, group)
                         for group in sorted(expected - actual))
    for discrepancy in found:
        await audit.send(discrepancy.kind, "reported", subject=discrepancy.user,
                         object=discrepancy.group or None,
                         severity="warning" if discrepancy.kind == "missing_member" else "high",
                         reason="требуется проверка авторитетного каталога администратором")
    return found


class ReferenceRepo:
    """Эталонный перечень субъектов (доступ только на чтение)."""

    def __init__(self, dsn):
        self.dsn = dsn

    async def reference(self):
        async with await psycopg.AsyncConnection.connect(self.dsn) as conn:
            await conn.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            cur = await conn.execute("SELECT version FROM matrix_versions WHERE active")
            if await cur.fetchone() is None:
                raise RuntimeError("нет активной версии эталона")
            cur = await conn.execute(
                "SELECT login, state FROM subjects WHERE version = "
                + ACTIVE)
            subjects = dict(await cur.fetchall())
            cur = await conn.execute(
                "SELECT login, group_name FROM subject_groups"
                " WHERE version = " + ACTIVE)
            groups = {}
            for login, group in await cur.fetchall():
                groups.setdefault(login, set()).add(group)
        return subjects, groups
