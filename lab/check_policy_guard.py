"""С1 для синтетического объекта в рабочем защищённом профиле."""
import argparse
import asyncio
import hashlib
import json
import os
import time
import uuid
from pathlib import Path

import httpx

from common.ranger import RangerAdmin
from lab.check_placement import check, token
from lab.confirm_guard_hdfs import (
    ROOT, SERVICE, command, compose, confirm, check_groups, psql,
)
from policy_guard.app.inspection import correction_name


def row_state(path):
    return psql("SELECT state FROM placements WHERE path = :'path';", path=path)


async def wait_state(path, state, timeout=100):
    deadline = time.monotonic() + timeout
    while row_state(path) != state:
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{path}: ожидалось состояние {state}")
        await asyncio.sleep(1)


async def accept_correction(ranger, path, start):
    await wait_state(path, "quarantined")
    print(f"quarantined elapsed_s={time.monotonic() - start:.3f} path={path}", flush=True)
    for _ in range(90):
        saved = await ranger.policy_by_name(correction_name(path))
        if saved:
            print("Ranger после исправления " + json.dumps(saved, ensure_ascii=False), flush=True)
            print(f"native_readback elapsed_s={time.monotonic() - start:.3f}", flush=True)
            break
        await asyncio.sleep(1)
    else:
        raise TimeoutError("Ranger не сохранил корректирующую политику")

    cache_path = f"/lab/data/ranger-cache/hdfs_{SERVICE}.json"
    revision, _ = await ranger.hdfs_snapshot()
    for _ in range(60):
        cached = json.loads(compose("exec", "-T", "namenode", "cat", cache_path))
        if cached["policyVersion"] == revision:
            break
        await asyncio.sleep(1)
    await confirm(ranger, path)
    await wait_state(path, "verified")
    print(f"released elapsed_s={time.monotonic() - start:.3f} path={path}", flush=True)


async def expand_fixture(http, address, path, suffix):
    """Расширяет точную политику только для нового синтетического теста."""
    admin = Path("lab/state/ranger/admin-password").read_text().strip()
    endpoint = f"http://{address}:6080/service/public/v2/api/policy/"
    name = "ubi148-acceptance-direct-" + suffix
    expected = {
        "name": name, "service": SERVICE, "isEnabled": True, "isAuditEnabled": True,
        "resources": {"path": {"values": [path], "isRecursive": False, "isExcludes": False}},
        "policyItems": [{"groups": ["pdn_operators"], "accesses": [{"type": "read", "isAllowed": True}]}],
    }
    saved = (await http.post(endpoint, auth=("admin", admin), json=expected)).raise_for_status().json()
    print("Точная политика до расширения " + json.dumps(saved, ensure_ascii=False), flush=True)
    saved["policyItems"][0]["groups"].append("analysts")
    changed = (await http.put(endpoint + str(saved["id"]), auth=("admin", admin),
                              json=saved)).raise_for_status().json()
    print("Точная политика после расширения " + json.dumps(changed, ensure_ascii=False), flush=True)
    return changed["id"], changed["version"]


async def main(direct):
    suffix = uuid.uuid4().hex[:12]
    directory = ROOT + "/guard-c1-" + suffix
    private = directory + "/pdn"
    path = private + "/fixture.txt"
    gateway = os.getenv("LAB_GATEWAY_URL", "http://127.0.0.1:18080") + "/webhdfs/v1"
    issuer = os.getenv("LAB_TOKEN_ISSUER", "http://127.0.0.1:18180/realms/bigdata")
    address = command("docker", "inspect", "-f",
                      '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}',
                      "ubi148-ranger-ranger-1")
    if not address.startswith("172.30.148."):
        raise ValueError("Ranger Admin вне доверенного контура")
    password = Path("lab/state/ranger/policy-reader-password").read_text().strip()
    check_groups()
    async with httpx.AsyncClient(timeout=10, trust_env=False) as http:
        ranger = RangerAdmin(http, f"http://{address}:6080", SERVICE, "policy-reader", password, "c1-check")
        with httpx.Client(timeout=20, trust_env=False) as gateway_http:
            operator = token(gateway_http, issuer, "sidorova")
            analyst = token(gateway_http, issuer, "petrov")
            check(gateway_http.put(gateway + directory, headers=operator,
                                   params={"op": "MKDIRS", "category": "anon"}), 200, "Родитель anon")
            await wait_state(directory, "verified")
            expanded = await expand_fixture(http, address, private, suffix) if direct else None
            before, policies = await ranger.hdfs_snapshot()
            inherited = next(p for p in policies if p["name"] == "ubi148-placement-read")
            print(f"Ranger service_version={before} исходная политика " +
                  json.dumps(inherited, ensure_ascii=False), flush=True)

            start = time.monotonic()
            check(gateway_http.put(gateway + private, headers=operator,
                                   params={"op": "MKDIRS", "category": "pdn"}), 200, "Вложенный каталог pdn")
            response = gateway_http.get(gateway + private, params={"op": "OPEN"}, headers=analyst)
            check(response, 403, "Шлюз до исправления")
            print("GATEWAY " + response.text, flush=True)
            # Решение читается из NameNode без передачи содержимого объекта.
            decision = compose("--profile", "acceptance", "run", "--interactive=false", "-T", "--rm",
                               "--no-deps", "webhdfs-check", "python3", "/lab/check_webhdfs.py",
                               "--check-access", private, "petrov")
            print(f"CHECKACCESS до исправления {private} petrov {decision}", flush=True)
            if decision != "HTTP 200":
                raise ValueError("избыточное решение до вмешательства не зафиксировано")
            await accept_correction(ranger, private, start)
            if expanded:
                _, source_policies = await ranger.hdfs_snapshot()
                original = next(p for p in source_policies if p["id"] == expanded[0])
                if original["version"] != expanded[1]:
                    raise ValueError("изменился исходный документ администратора")
                print("Точная политика администратора сохранена " +
                      json.dumps(original, ensure_ascii=False), flush=True)

            data = b"ubi148 synthetic Policy Guard fixture\n"
            start = time.monotonic()
            check(gateway_http.put(gateway + path, params={"op": "CREATE"}, headers=operator,
                                   content=data), 201, "Создание синтетического файла pdn")
            check(gateway_http.get(gateway + path, params={"op": "OPEN"}, headers=operator), 403,
                  "OPEN оператора до проверки файла")
            await accept_correction(ranger, path, start)
            check(gateway_http.get(gateway + path, params={"op": "OPEN"}, headers=analyst), 403,
                  "OPEN аналитика после проверки файла")
            selected = gateway_http.get(gateway + path, params={"op": "OPEN"}, headers=operator)
            check(selected, 200, "OPEN оператора после проверки файла")
            if selected.content != data:
                raise ValueError("синтетический файл не совпадает с исходным")
            print(f"bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}", flush=True)
            for login in ("petrov", "sidorova"):
                decision = compose("--profile", "acceptance", "run", "--interactive=false", "-T", "--rm",
                                   "--no-deps", "webhdfs-check", "python3", "/lab/check_webhdfs.py",
                                   "--check-open", path, login)
                print(f"Прямой OPEN {path} {login} {decision}", flush=True)

            events = psql("""
                SELECT ts, kind, result, object, reason FROM audit_events
                WHERE object IN (:'private', :'file') AND source = 'policy-guard' ORDER BY id;
            """, private=private, file=path)
            print(events, flush=True)
            print("PASS C1 с расширением точной политики" if direct else "PASS C1", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--direct", action="store_true")
    asyncio.run(main(parser.parse_args().direct))
