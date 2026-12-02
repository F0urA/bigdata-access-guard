"""Эмулятор управляемой среды: Apache Ranger Admin и HDFS (WebHDFS).

Тестовая среда, а не часть паттерна. Повторяет только те обращения
REST-интерфейсов, которые использует паттерн, с теми же путями и полями,
что в Apache Ranger и Apache Hadoop, и проверяет запросы WebHDFS по
политикам так, как это делает плагин Ranger в NameNode: запрещающие
элементы политики имеют приоритет, рекурсивная политика действует на
все вложенные пути. Точки /emulator/* воспроизводят сбои С1–С3.
"""
import json
import os
import secrets
import time
from fnmatch import fnmatchcase

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials

app = FastAPI(title="ranger-hdfs-emulator")
basic = HTTPBasic()
SERVICE = os.environ.get("RANGER_SERVICE", "hadoopdev")
OPS = {"OPEN": "read", "GETFILESTATUS": "read", "LISTSTATUS": "read",
       "GETXATTRS": "read", "MKDIRS": "write", "CREATE": "write",
       "SETXATTR": "write"}


def initial_state():
    marts = {
        "id": 1, "guid": "marts", "isEnabled": True, "version": 1,
        "service": SERVICE, "name": "marts-recursive",
        "resources": {"path": {"values": ["/data/marts"],
                               "isRecursive": True,
                               "isExcludes": False}},
        "policyItems": [
            {"groups": ["analysts", "pdn_operators"],
             "accesses": [{"type": "read", "isAllowed": True},
                          {"type": "execute", "isAllowed": True}]},
            {"groups": ["pdn_operators"],
             "accesses": [{"type": "write", "isAllowed": True}]}],
        "denyPolicyItems": [],
    }
    return {
        "policy_version": 1,
        "policies": {1: marts},
        # status: 1 — учётная запись активна, 0 — заблокирована
        "users": {
            "petrov": {"id": 1, "status": 1, "groups": ["analysts"]},
            "sidorova": {"id": 2, "status": 1,
                         "groups": ["pdn_operators"]},
            "ivanov": {"id": 3, "status": 0, "groups": [],
                       "before_block": ["analysts"]},
        },
        "fs": {
            "/data/marts": {"type": "DIRECTORY", "xattrs": {}},
            "/data/marts/sales": {"type": "DIRECTORY",
                                  "xattrs": {"user.category": "anon"}},
            "/data/marts/sales/report.parquet": {
                "type": "FILE", "xattrs": {}, "data": b"sales;anon"},
        },
        "admin_down": False,
    }


STATE = initial_state()


def admin(cred: HTTPBasicCredentials = Depends(basic)):
    if STATE["admin_down"]:
        raise HTTPException(503, "Ranger Admin недоступен (сбой С3)")
    ok = secrets.compare_digest(
        cred.password, os.environ.get("RANGER_PASSWORD", "rangerpass"))
    if cred.username != "admin" or not ok:
        raise HTTPException(401, "Unauthorized")


def bump(policy):
    policy["version"] = policy.get("version", 0) + 1
    STATE["policy_version"] += 1


# ------------------------------------------------------------ Ranger Admin

@app.get("/service/plugins/policies/download/{service}",
         dependencies=[Depends(admin)])
def download(service: str, lastKnownVersion: int = -1,
             pluginId: str = ""):
    if lastKnownVersion == STATE["policy_version"]:
        return Response(status_code=304)
    return {"serviceName": service, "serviceId": 1,
            "policyVersion": STATE["policy_version"],
            "policyUpdateTime": int(time.time() * 1000),
            "policies": list(STATE["policies"].values())}


@app.get("/service/public/v2/api/policy/{pid}",
         dependencies=[Depends(admin)])
def get_policy(pid: int):
    return STATE["policies"][pid]


@app.post("/service/public/v2/api/policy", dependencies=[Depends(admin)])
async def create_policy(request: Request):
    policy = await request.json()
    policy["id"] = max(STATE["policies"], default=0) + 1
    policy["version"] = 0
    STATE["policies"][policy["id"]] = policy
    bump(policy)
    return policy


@app.put("/service/public/v2/api/policy/{pid}",
         dependencies=[Depends(admin)])
async def update_policy(pid: int, request: Request):
    old = STATE["policies"][pid]
    policy = {**await request.json(), "id": pid,
              "version": old.get("version", 1)}
    STATE["policies"][pid] = policy
    bump(policy)
    return policy


@app.get("/service/xusers/users", dependencies=[Depends(admin)])
def users(pageSize: int = 100000):
    return {"vXUsers": [
        {"id": u["id"], "name": n, "status": u["status"], "isVisible": 1,
         "groupNameList": u["groups"]}
        for n, u in STATE["users"].items()]}


@app.get("/service/xusers/groupusers", dependencies=[Depends(admin)])
def group_users(pageSize: int = 100000):
    return {"vXGroupUsers": [
        {"name": g, "userId": u["id"]}
        for u in STATE["users"].values() for g in u["groups"]]}


@app.delete("/service/xusers/group/{group}/user/{user}",
            dependencies=[Depends(admin)], status_code=204)
def remove_member(group: str, user: str):
    groups = STATE["users"][user]["groups"]
    if group in groups:
        groups.remove(group)


# ------------------------------------------------------------- сбои С1–С3

@app.post("/emulator/faults/usersync-restore/{user}")
def usersync_restore(user: str):
    """С2: сбой UserSync восстанавливает запись вместе с группами."""
    u = STATE["users"][user]
    u["status"] = 1
    u["groups"] = list(u.get("before_block", []))
    return u


@app.post("/emulator/faults/admin-down")
def admin_down(on: bool = True):
    """С3: Ranger Admin недоступен."""
    STATE["admin_down"] = on
    return {"admin_down": on}


@app.post("/emulator/faults/widen-policy/{pid}")
def widen_policy(pid: int, group: str):
    """С1: изменение политики открывает чтение ещё одной группе."""
    policy = STATE["policies"][pid]
    policy["policyItems"][0]["groups"].append(group)
    bump(policy)
    return policy


@app.post("/emulator/reset")
def reset():
    STATE.clear()
    STATE.update(initial_state())
    return {"reset": True}


# ----------------------------------------------------------------- WebHDFS

def covers(policy, path):
    res = policy["resources"]["path"]
    hit = any(fnmatchcase(path, v) or (
        res.get("isRecursive") and fnmatchcase(path, v.rstrip("/") + "/*"))
        for v in res["values"])
    return hit != res.get("isExcludes", False)


def item_grants(items, groups, user, access):
    return any(
        (set(i.get("groups", [])) & groups or user in i.get("users", []))
        and any(a["type"] == access and a.get("isAllowed", True)
                for a in i.get("accesses", []))
        for i in items or [])


def ranger_allows(user, path, access):
    """Решение плагина Ranger: запрет имеет приоритет над разрешением."""
    groups = set(STATE["users"].get(user, {}).get("groups", []))
    policies = [p for p in STATE["policies"].values()
                if p.get("isEnabled", True) and covers(p, path)]
    if any(item_grants(p.get("denyPolicyItems"), groups, user, access)
           for p in policies):
        return False
    return any(item_grants(p.get("policyItems"), groups, user, access)
               for p in policies)


def remote_exception(status, exc, message):
    body = {"RemoteException": {
        "exception": exc, "message": message,
        "javaClassName": "org.apache.hadoop.security." + exc}}
    return Response(json.dumps(body, ensure_ascii=False), status,
                    media_type="application/json")


@app.api_route("/webhdfs/v1/{path:path}", methods=["GET", "PUT"])
async def webhdfs(path: str, request: Request):
    path = "/" + path.strip("/")
    q = request.query_params
    op = q.get("op", "").upper()
    user = q.get("doas") or q.get("user.name", "")
    if op not in OPS:
        return remote_exception(400, "IllegalArgumentException",
                                "Invalid value for webhdfs parameter op")
    if not ranger_allows(user, path, OPS[op]):
        return remote_exception(
            403, "AccessControlException",
            "Permission denied: user=%s, access=%s, path=%s"
            % (user, OPS[op].upper(), path))
    fs = STATE["fs"]
    node = fs.get(path)
    if op == "MKDIRS":
        fs.setdefault(path, {"type": "DIRECTORY", "xattrs": {}})
        return {"boolean": True}
    if op == "CREATE":
        fs[path] = {"type": "FILE", "xattrs": {},
                    "data": await request.body()}
        return Response(status_code=201)
    if node is None:
        return remote_exception(404, "FileNotFoundException",
                                "File does not exist: " + path)
    if op == "SETXATTR":
        node["xattrs"][q["xattr.name"]] = q.get("xattr.value", "")
        return Response(status_code=200)
    if op == "GETXATTRS":
        return {"XAttrs": [{"name": k, "value": v}
                           for k, v in node["xattrs"].items()]}
    if op == "OPEN":
        if node["type"] != "FILE":
            return remote_exception(400, "FileNotFoundException",
                                    "Path is not a file: " + path)
        return Response(node["data"],
                        media_type="application/octet-stream")
    children = [p for p in fs if p.rsplit("/", 1)[0] == path]
    return {"FileStatuses": {"FileStatus": [
        {"pathSuffix": c.rsplit("/", 1)[1], "type": fs[c]["type"]}
        for c in children]}} if op == "LISTSTATUS" else {
        "FileStatus": {"type": node["type"]}}


@app.get("/health/live")
def live():
    return {"status": "ok"}


@app.get("/health/ready")
def ready():
    return {"status": "ready"}

