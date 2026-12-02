"""Сверка чтения для ограниченного профиля Ranger HDFS."""
import hashlib
import re
from dataclasses import dataclass

import httpx
from prometheus_client import Counter

PATH = re.compile(r"/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?")
PRINCIPAL = re.compile(r"[A-Za-z0-9._-]+")
CORRECTION_PREFIX = "ubi148-guard-deny-"
PLACEMENT_CHANGES = Counter("guard_placement_changes_total", "Изменения состояния размещения", ["state"])
REPAIRS = Counter("guard_ranger_repairs_total", "Результаты исправления политик Ranger", ["result"])
for placement_state in ("verified", "quarantined"):
    PLACEMENT_CHANGES.labels(placement_state)
for repair_result in ("created", "pending_hdfs", "confirmed", "review", "retry"):
    REPAIRS.labels(repair_result)


@dataclass(frozen=True)
class ReadPolicy:
    paths: tuple
    recursive: bool
    grants: frozenset
    name: str

    def covers(self, path):
        return any(path == value or (self.recursive and path.startswith(value.rstrip("/") + "/"))
                   for value in self.paths)


def literal_path(path):
    return isinstance(path, str) and PATH.fullmatch(path) and not {".", ".."}.intersection(path.split("/"))


def correction_name(path):
    return CORRECTION_PREFIX + hashlib.sha256(path.encode("ascii")).hexdigest()


def read_item(groups, users=()):
    return {
        "groups": sorted(groups), "users": sorted(users),
        "accesses": [{"type": "read", "isAllowed": True}],
        "delegateAdmin": False,
    }


def correction_policy(service, path, allowed, trusted_admin):
    """Точный override-deny оставляет действовать штатные allow для исключений."""
    return {
        "service": service,
        "name": correction_name(path),
        "description": "УБИ.148 Policy Guard: ограничение чтения по эталону",
        "isEnabled": True,
        "isAuditEnabled": True,
        "policyType": 0,
        "policyPriority": 1,
        "resources": {"path": {"values": [path], "isRecursive": False, "isExcludes": False}},
        "denyPolicyItems": [read_item(["public"])],
        "denyExceptions": [read_item(allowed, [trusted_admin])],
    }


def matches_correction(policy, expected):
    for key in ("service", "name", "isEnabled", "isAuditEnabled", "policyType", "policyPriority",
                "resources"):
        if policy.get(key) != expected[key]:
            return False
    if any(policy.get(key) for key in (
            "policyItems", "allowExceptions", "conditions", "zoneName", "validitySchedules",
            "options", "additionalResources", "dataMaskPolicyItems", "rowFilterPolicyItems",
            "isDenyAllElse")):
        return False

    for key in ("denyPolicyItems", "denyExceptions"):
        items = policy.get(key) or []
        if len(items) != 1 or any(items[0].get(field) for field in ("roles", "conditions", "delegateAdmin")):
            return False
        groups, users = items[0].get("groups") or [], items[0].get("users") or []
        if items[0].get("accesses") != expected[key][0]["accesses"]:
            return False
        if sorted(groups) != expected[key][0]["groups"] or sorted(users) != expected[key][0]["users"]:
            return False
    return True


def compiled_policies(policies):
    for policy in policies:
        if not policy.get("isEnabled", True):
            continue
        if (policy.get("policyPriority") not in (0, None)
                or policy.get("policyType") not in (0, None)
                or any(policy.get(key) for key in (
                    "conditions", "validitySchedules", "zoneName", "options", "additionalResources",
                    "dataMaskPolicyItems", "rowFilterPolicyItems", "isDenyAllElse"))):
            raise ValueError("неподдерживаемая модель политики Ranger")
        resources = policy["resources"]
        if set(resources) != {"path"}:
            raise ValueError("ожидается ресурс path HDFS")
        resource = resources["path"]
        recursive = resource.get("isRecursive") is True
        values = tuple("/" if recursive and value == "/*" else value for value in resource["values"])
        if resource.get("isExcludes") or not values or any(not literal_path(value) for value in values):
            raise ValueError("поддерживаются только точные пути Ranger")
        reads = set()
        for key in ("policyItems", "denyPolicyItems", "allowExceptions", "denyExceptions"):
            for item in policy.get(key) or []:
                if item.get("conditions") or item.get("roles"):
                    raise ValueError("неподдерживаемый элемент политики Ranger")
                if key == "policyItems" and any(
                        access.get("type") in {"read", "_any", "all"}
                        and access.get("isAllowed") is True for access in item["accesses"]):
                    reads.update(("group", group) for group in item.get("groups") or [])
                    reads.update(("user", user) for user in item.get("users") or [])
        yield ReadPolicy(values, recursive, frozenset(reads), policy.get("name", ""))


def potential_excess(path, category, groups, compiled, trusted_admin):
    """Верхняя оценка allow. Deny/исключения администратора могут уже ограничивать allow."""
    allowed = {("group", group) for group in groups.get(category, ())}
    if trusted_admin:
        allowed.add(("user", trusted_admin))
    sources = {}
    for policy in compiled:
        excess = policy.grants - allowed
        if excess and policy.covers(path):
            kind = "recursive" if policy.recursive and path not in policy.paths else "direct"
            sources.setdefault(kind, set()).update(excess)
    return sources


async def set_state(repo, audit, path, previous, state, matrix):
    if state == previous:
        return True
    if not await repo.update_placement(path, previous, state, matrix):
        return False
    PLACEMENT_CHANGES.labels(state).inc()
    await audit.send("placement_review", state, object=path,
                     reason="сверка разрешений Ranger с активным эталоном",
                     severity="warning" if state == "quarantined" else "info")
    return True


async def repair_event(audit, result, path, reason):
    REPAIRS.labels(result).inc()
    await audit.send("ranger_repair", result, object=path, action="deny_read", reason=reason,
                     severity="high" if result in {"review", "retry"} else "info")


async def unsupported_cycle(repo, audit, write_root, reason):
    matrix, _, placements, _ = await repo.audit_reference(write_root)
    for path, _, previous in placements:
        await set_state(repo, audit, path, previous, "quarantined", matrix)
    await repair_event(audit, "review", None, reason)
    return len(placements)


async def create_correction(ranger, writer, repo, path, category, matrix, revision, write_root, expected):
    # Recheck both sources before POST. Ranger 2.7.0 has no conditional update
    # here. Create-only leaves concurrent administrator edits intact.
    current, _, placements, _ = await repo.audit_reference(write_root)
    if current != matrix or (path, category, "quarantined") not in placements:
        return "retry", "эталон или реестр изменился перед исправлением"
    current_revision, _ = await ranger.hdfs_snapshot()
    if current_revision != revision:
        return "retry", "политики Ranger изменились перед исправлением"
    name = expected["name"]
    saved = await ranger.policy_by_name(name)
    if saved is not None:
        return "retry", "имя политики занято после чтения снимка"
    try:
        created = await writer.create_hdfs_correction(expected)
    except httpx.HTTPStatusError as exc:
        # A conflicting insert or an uncertain previous cycle must never cause an overwrite.
        return "retry", f"Ranger Admin отклонил создание, HTTP {exc.response.status_code}"
    saved = await ranger.policy_by_name(name)
    if not saved or saved.get("id") != created.get("id") or not matches_correction(saved, expected):
        return "review", "Ranger Admin не подтвердил точное содержимое созданной политики"
    return "created", f"Ranger policy id={saved['id']} version={saved.get('version')}"


async def inspect_cycle(policies, repo, audit, write_root="", trusted_admin="",
                        *, ranger=None, writer=None, revision=None):
    matrix, objects, placements, groups = await repo.audit_reference(write_root)
    candidates = {}
    ordinary = []
    for policy in policies:
        name = policy.get("name", "")
        if name.startswith(CORRECTION_PREFIX):
            values = policy.get("resources", {}).get("path", {}).get("values") or []
            if len(values) != 1 or not literal_path(values[0]) or correction_name(values[0]) != name:
                return await unsupported_cycle(repo, audit, write_root, "коллизия имени исправления Ranger")
            exception_items = policy.get("denyExceptions") or []
            allowed = exception_items[0].get("groups") or [] if exception_items else []
            if (not ranger or not allowed or "public" in allowed or
                    not matches_correction(policy, correction_policy(
                        ranger.service, values[0], set(allowed), trusted_admin))):
                return await unsupported_cycle(repo, audit, write_root, "изменена модель исправления Ranger")
            candidates[values[0]] = policy
        else:
            ordinary.append(policy)

    try:
        compiled = list(compiled_policies(ordinary))
    except (ValueError, KeyError, TypeError) as exc:
        return await unsupported_cycle(repo, audit, write_root, str(exc))

    findings = 0
    repairs = []
    for path, category, previous in [
            *((path, category, None) for path, category in objects),
            *placements]:
        excess = potential_excess(path, category, groups, compiled, trusted_admin)
        correction = candidates.get(path)
        findings += bool(excess)
        if excess and (not correction or previous != "verified"):
            reason = ", ".join(
                f"{kind}: {principal_type} {name}"
                for kind, grants in sorted(excess.items()) for principal_type, name in sorted(grants))
            await audit.send("ranger_excess_grants", "reported", object=path, severity="high", reason=reason)
        if previous is None:
            continue
        if not (excess or correction or previous == "quarantined"):
            await set_state(repo, audit, path, previous, "verified", matrix)
            continue

        allowed = groups.get(category, set())
        if (not literal_path(path) or not trusted_admin or not allowed or "public" in allowed
                or any(not PRINCIPAL.fullmatch(name) for name in {*allowed, trusted_admin})):
            await set_state(repo, audit, path, previous, "quarantined", matrix)
            await repair_event(audit, "review", path, "нет однозначного ограничения по текущему эталону")
            continue
        expected = correction_policy(ranger.service, path, allowed, trusted_admin) if ranger else None
        if correction and (not expected or not matches_correction(correction, expected)):
            await set_state(repo, audit, path, previous, "quarantined", matrix)
            await repair_event(audit, "review", path, "исправление Ranger расходится с текущим эталоном")
            continue
        if correction or not excess:
            prior_correction = correction if previous == "verified" else None
            if await repo.hdfs_confirmed(path, matrix, revision, prior_correction):
                findings -= bool(excess)
                if previous != "verified" and await set_state(repo, audit, path, previous, "verified", matrix):
                    await repair_event(audit, "confirmed", path, f"версия HDFS {revision}, эталон {matrix}")
                continue
            await set_state(repo, audit, path, previous, "quarantined", matrix)
            await repair_event(audit, "pending_hdfs", path, f"ожидается HDFS {revision}, эталон {matrix}")
            continue

        if await set_state(repo, audit, path, previous, "quarantined", matrix):
            if writer:
                repairs.append((path, category, expected))
            else:
                await repair_event(audit, "review", path, "учётная запись для исправления не настроена")

    # One write per snapshot. The next cycle reassesses every object under the new revision.
    if repairs:
        path, category, expected = repairs[0]
        try:
            result, reason = await create_correction(
                ranger, writer, repo, path, category, matrix, revision, write_root, expected)
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
            result, reason = "retry", f"проверка Ranger прервана: {type(exc).__name__}"
        await repair_event(audit, result, path, reason)
    return findings
