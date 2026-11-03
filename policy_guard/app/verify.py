"""Верификация автоматически назначаемых прав (сценарий С1)."""
from fnmatch import fnmatchcase

ACCESS_TYPES = ("read", "write", "execute")


def covers(policy, path):
    """Действует ли политика Ranger на путь с учётом рекурсии."""
    res = policy.get("resources", {}).get("path", {})
    hit = False
    for value in res.get("values", []):
        base = value.rstrip("/")
        hit = hit or fnmatchcase(path, value) or (
            res.get("isRecursive", False)
            and fnmatchcase(path, base + "/*"))
    return hit != res.get("isExcludes", False)


def read_principals(items):
    """Субъекты элементов политики, которым назначено чтение.

    Субъект — пара («group», имя) или («user», имя): право может быть
    выдано группе или непосредственно учётной записи.
    """
    found = set()
    for item in items or []:
        if any(a["type"] == "read" and a.get("isAllowed", True)
               for a in item.get("accesses", [])):
            found |= {("group", g) for g in item.get("groups", [])}
            found |= {("user", u) for u in item.get("users", [])}
    return found


def opened_by_policies(path, policies):
    """Субъекты, которым действующие политики открывают чтение пути."""
    allowed, denied = set(), set()
    for policy in policies:
        enabled = policy.get("isEnabled", True)
        if not enabled or not covers(policy, path):
            continue
        allowed |= read_principals(policy.get("policyItems"))
        denied |= read_principals(policy.get("denyPolicyItems"))
    return allowed - denied


def deny_policy(service, path, principals):
    """Запрещающее условие Ranger для субъектов на каталог объекта."""
    return {
        "service": service,
        "name": "pattern-deny" + path.replace("/", "_"),
        "description": "policy-guard: исправление наследования (С1)",
        "isEnabled": True,
        "resources": {"path": {"values": [path], "isRecursive": True}},
        "denyPolicyItems": [{
            "groups": sorted(n for k, n in principals if k == "group"),
            "users": sorted(n for k, n in principals if k == "user"),
            "accesses": [{"type": t, "isAllowed": True}
                         for t in ACCESS_TYPES]}],
    }


async def permitted(ctx, category):
    """Субъекты, которым матрица разрешает чтение: только группы."""
    groups = await ctx.repo.permitted_groups(category, "read")
    return {("group", g) for g in groups}


def names(principals):
    return ", ".join("%s %s" % (k, n) for k, n in sorted(principals))


async def fix_inheritance(ctx, path, excess, policies):
    """Создаёт или расширяет запрещающее условие на каталог."""
    policy = deny_policy(ctx.service, path, excess)
    old = next((p for p in policies
                if p.get("name") == policy["name"]), None)
    if old is None:
        await ctx.ranger.create_policy(policy)
    else:
        excess = excess | read_principals(old.get("denyPolicyItems"))
        policy = deny_policy(ctx.service, path, excess)
        await ctx.ranger.update_policy(old["id"], policy)
    await ctx.audit.send(
        "inheritance_fixed", "fixed", object=path, action="deny",
        reason="запрет для " + names(excess),
        severity="high")


async def verify_object(ctx, path, category):
    """Проверка объекта по эталонной матрице (рисунки 6 и 9)."""
    _, policies = await ctx.ranger.download(None)
    allowed = await permitted(ctx, category)
    excess = opened_by_policies(path, policies) - allowed
    if excess:
        await fix_inheritance(ctx, path, excess, policies)
    await ctx.repo.mark_verified(path)
    await ctx.audit.send(
        "object_verified", "verified", object=path,
        reason="категория %s, лишних субъектов: %d"
        % (category, len(excess)))


def changed(policy, verified):
    """Политика изменена после последней проверенной версии."""
    old = verified.get(policy["id"])
    return old is not None and old["version"] != policy.get("version")


async def check_policies(ctx):
    """Опрос версии набора политик и устранение расширения доступа.

    Изменённая политика, открывающая объект субъектам сверх матрицы,
    восстанавливается в последней проверенной версии; если такой нет,
    на каталог объекта создаётся запрещающее условие.
    """
    got = await ctx.ranger.download(ctx.policy_version)
    if got is None:
        return
    version, policies = got
    verified = await ctx.repo.verified_policies()
    clean = True
    for obj in await ctx.repo.objects():
        allowed = await permitted(ctx, obj["category"])
        excess = opened_by_policies(obj["path"], policies) - allowed
        if not excess:
            continue
        clean = False
        culprits = [p for p in policies if changed(p, verified)
                    and covers(p, obj["path"])
                    and read_principals(p.get("policyItems")) & excess]
        for policy in culprits:
            await ctx.ranger.update_policy(
                policy["id"], verified[policy["id"]]["body"])
            await ctx.audit.send(
                "policy_restored", "fixed", object=obj["path"],
                action="restore", severity="high",
                reason="политика %s возвращена к версии %s" % (
                    policy["id"], verified[policy["id"]]["version"]))
        if not culprits:
            await fix_inheritance(ctx, obj["path"], excess, policies)
    if clean:
        # проверенными сохраняются только версии без расхождений
        await ctx.repo.save_policies(policies)
        ctx.policy_version = version
