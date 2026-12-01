"""Консервативная сверка чтения для ограниченного профиля Ranger HDFS."""
import re


PATH = re.compile(r"/(?:[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*)?")


def compiled_policies(policies):
    for policy in policies:
        if not policy.get("isEnabled", True):
            continue
        if (policy.get("policyPriority") not in (0, None)
                or policy.get("policyType") not in (0, None)
                or any(policy.get(key) for key in (
                    "conditions", "validitySchedules", "zoneName", "options", "policyLabels",
                    "allowExceptions", "denyExceptions", "dataMaskPolicyItems",
                    "rowFilterPolicyItems", "isDenyAllElse"))):
            raise ValueError("неподдерживаемая модель политики Ranger")
        resources = policy["resources"]
        if set(resources) != {"path"}:
            raise ValueError("ожидается ресурс path HDFS")
        resource = resources["path"]
        recursive = resource.get("isRecursive") is True
        values = ["/" if recursive and value == "/*" else value for value in resource["values"]]
        if (resource.get("isExcludes") or not values
                or any(not PATH.fullmatch(value) for value in values)):
            raise ValueError("поддерживаются только точные пути Ranger")
        reads = set()
        for key in ("policyItems", "denyPolicyItems"):
            for item in policy.get(key) or []:
                if item.get("conditions") or item.get("roles"):
                    raise ValueError("неподдерживаемый элемент политики Ranger")
                if key == "policyItems" and any(
                        access.get("type") in {"read", "_any", "all"}
                        and access.get("isAllowed") is True for access in item["accesses"]):
                    reads.update(("group", group) for group in item.get("groups") or [])
                    reads.update(("user", user) for user in item.get("users") or [])
        yield values, recursive, reads


def excessive_grants(objects, groups, policies):
    """Перечисляет потенциально лишние allow независимо от deny и ACL."""
    compiled = list(compiled_policies(policies))
    for path, category in objects:
        allowed = {("group", group) for group in groups.get(category, ())}
        excess = set()
        for values, recursive, reads in compiled:
            if any(path == value or (recursive and path.startswith(value.rstrip("/") + "/"))
                   for value in values):
                excess.update(reads - allowed)
        if excess:
            yield path, excess


async def inspect_cycle(ranger, repo, audit):
    policies = await ranger.hdfs_policies()
    objects, groups = await repo.policy_reference()
    found = list(excessive_grants(objects, groups, policies))
    for path, grants in found:
        await audit.send("ranger_excess_grants", "reported", object=path,
                         severity="high", reason="; ".join(
                             f"{kind} {name}" for kind, name in sorted(grants)))
    return len(found)
