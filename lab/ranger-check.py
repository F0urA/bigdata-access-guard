"""Проверяет API Ranger Admin и создаёт выделенный HDFS service для лаборатории."""
import base64
import json
import secrets
import sys
from urllib.error import HTTPError
from urllib.request import Request, urlopen

URL = "http://127.0.0.1:6080/service"
PUBLIC = "/public/v2/api"
SERVICE = "ubi148-hdfs"


def call(path, authorization, body=None):
    request = Request(URL + path, headers={"Authorization": authorization,
                                          "Content-Type": "application/json"},
                      data=None if body is None else json.dumps(body).encode())
    with urlopen(request, timeout=10) as response:
        return response.status, json.load(response)


def ensure_policy(auth, policy):
    name = policy["name"]
    try:
        status, saved = call(PUBLIC + "/service/" + SERVICE + "/policy/" + name, auth)
    except HTTPError as error:
        if error.code != 404:
            raise
        status, saved = call(PUBLIC + "/policy/", auth, policy)
    return status, saved


def permit_read_fixtures(auth):
    """Настраивает штатные разрешения для трёх синтетических файлов категории anon."""
    for name, paths, actions in (
            ("ubi148-sales-traverse", ["/", "/data", "/data/marts", "/data/marts/sales"], ["execute"]),
            ("ubi148-sales-files", ["/data/marts/sales/" + name for name in (
                "report.txt", "large.bin", "policy-check.txt")], ["read"])):
        status, saved = ensure_policy(auth, {
            "service": SERVICE, "name": name, "isEnabled": True, "isAuditEnabled": True,
            "resources": {"path": {"values": paths, "isRecursive": False, "isExcludes": False}},
            "policyItems": [{"groups": ["analysts", "pdn_operators"],
                             "accesses": [{"type": action, "isAllowed": True} for action in actions]}],
        })
        print(f"Ranger Admin HTTP {status}, baseline={saved['name']}, version={saved['version']}")


def protect_probe(auth):
    """Один узкий deny для синтетического файла, без выдачи новых прав."""
    path = "/data/marts/sales/policy-check.txt"
    status, saved = ensure_policy(auth, {
        "service": SERVICE, "name": "ubi148-deny-fixture", "isEnabled": True, "isAuditEnabled": True,
        "resources": {"path": {"values": [path], "isRecursive": False, "isExcludes": False}},
        "denyPolicyItems": [{"groups": ["analysts"], "accesses": [{"type": "read", "isAllowed": True}]}],
    })
    resource = saved.get("resources", {}).get("path", {})
    deny = saved.get("denyPolicyItems", [])
    if (resource.get("values") != [path] or resource.get("isRecursive") or resource.get("isExcludes")
            or saved.get("policyItems") or not saved.get("isEnabled") or len(deny) != 1
            or deny[0].get("groups") != ["analysts"] or deny[0].get("users") or deny[0].get("roles")
            or deny[0].get("accesses") != [{"type": "read", "isAllowed": True}]):
        raise SystemExit("Конфликт с существующей политикой контрольного файла")
    print(f"Ranger Admin HTTP {status}, deny id={saved['id']}, version={saved['version']}")


def main():
    with open("/run/lab/install.properties", encoding="utf-8") as source:
        password = next(line.partition("=")[2].strip() for line in source
                        if line.startswith("rangerAdmin_password="))
    auth = "Basic " + base64.b64encode(("admin:" + password).encode()).decode()
    status, definition = call(PUBLIC + "/servicedef/name/hdfs", auth)
    print(f"Ranger Admin HTTP {status}, serviceDef={definition['name']}")
    if sys.argv[1:] == ["--directory"]:
        status, users = call("/xusers/users", auth)
        _, groups = call("/xusers/groups", auth)
        _, group_users = call("/xusers/groupusers", auth)
        actual = {user["id"]: user["name"] for user in users.get("vXUsers", [])}
        memberships = {group["name"] for group in groups.get("vXGroups", [])}
        expected = {"petrov", "sidorova"}
        expected_groups = {"analysts", "pdn_operators"}
        pairs = {(actual.get(row["userId"]), row["name"]) for row in group_users.get("vXGroupUsers", [])}
        expected_pairs = {("petrov", "analysts"), ("sidorova", "pdn_operators")}
        if not expected <= set(actual.values()) or not expected_groups <= memberships or not expected_pairs <= pairs:
            raise SystemExit("Ranger ещё не получил всех пользователей и группы LDAP")
        print(f"Ranger directory HTTP {status}, memberships={sorted(expected_pairs)}")
        return
    if sys.argv[1:] == ["--protect-probe"]:
        protect_probe(auth)
        return
    if sys.argv[1:] == ["--permit-read-fixtures"]:
        permit_read_fixtures(auth)
        return
    if sys.argv[1:] != ["--provision"]:
        return
    try:
        status, service = call(PUBLIC + "/service/name/" + SERVICE, auth)
    except HTTPError as error:
        if error.code != 404:
            raise
        status, service = call(PUBLIC + "/service/", auth, {
            "name": SERVICE, "type": "hdfs", "isEnabled": True,
            "description": "Изолированный стенд UBI.148",
            "configs": {"fs.default.name": "hdfs://namenode.lab.test:8020",
                        "username": "hdfs", "password": secrets.token_urlsafe(24),
                        "hadoop.security.authentication": "kerberos",
                        "hadoop.security.authorization": "true",
                        "policy.download.auth.users": "hdfs"},
        })
    print(f"Ranger Admin HTTP {status}, service={service['name']}")


if __name__ == "__main__":
    main()
