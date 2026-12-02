"""Наблюдение за действующим защищённым стендом без изменений конфигурации."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import re
import subprocess

import httpx

from common.ranger import RangerAdmin
from policy_guard.app.inspection import correction_name

GATEWAY = "http://127.0.0.1:18080/webhdfs/v1"
ISSUER = "http://127.0.0.1:18180/realms/bigdata"
PROMETHEUS = "http://127.0.0.1:19090"
SALES = "/data/marts/sales/report.txt"
HR = "/data/marts/hr/private.txt"
ROOT = "/data/marts/sales/incoming"
C1 = ROOT + "/guard-c1-6c7a16925e4a/pdn/fixture.txt"
EXPANDED = ROOT + "/guard-c1-702a5f3f2e29/pdn"
LARGE = ROOT + "/acceptance-e1cc09347942/stream.bin"
LARGE_SHA = "9942003e84c1648820149cb7b82869eb1e6515ddd04951bd2c69f9273b09c053"


def expect(response, code, label):
    print(f"{label} HTTP {response.status_code}", flush=True)
    if response.status_code != code:
        raise SystemExit(f"Ожидался HTTP {code}")


def gateway(client, path, headers=None):
    return client.get(GATEWAY + path, params={"op": "OPEN"}, headers=headers)


def verify_body(body, expected, show_content=False):
    if body != expected:
        raise SystemExit("Содержимое контрольного файла отличается")
    print(f"bytes={len(body)} sha256={hashlib.sha256(body).hexdigest()}", flush=True)
    if show_content:
        print(body.decode("ascii").rstrip("\n"), flush=True)


def baseline(client):
    from lab.check_placement import token

    expect(gateway(client, SALES), 401, "Без JWT")
    petrov = token(client, ISSUER, "petrov")
    sidorova = token(client, ISSUER, "sidorova")
    public = gateway(client, SALES, petrov)
    expect(public, 200, "petrov / report.txt")
    verify_body(public.content, b"ubi148 synthetic sales fixture\n", show_content=True)
    expect(gateway(client, HR, petrov), 403, "petrov / private.txt")
    permitted = gateway(client, HR, sidorova)
    expect(permitted, 200, "sidorova / private.txt")
    verify_body(permitted.content, b"ubi148 synthetic hr fixture\n")


def c1_gateway(client):
    from lab.check_placement import token

    expect(gateway(client, C1, token(client, ISSUER, "petrov")), 403, "C1 petrov через шлюз")
    response = gateway(client, C1, token(client, ISSUER, "sidorova"))
    expect(response, 200, "C1 sidorova через шлюз")
    verify_body(response.content, b"ubi148 synthetic Policy Guard fixture\n")


async def policy():
    address = subprocess.check_output(
        ["docker", "inspect", "-f", '{{(index .NetworkSettings.Networks "ubi148-backend").IPAddress}}',
         "ubi148-ranger-ranger-1"], text=True, timeout=10).strip()
    if not re.fullmatch(r"172\.30\.148\.[0-9]{1,3}", address):
        raise SystemExit("Ranger Admin вне лабораторной сети")
    password = Path("lab/state/ranger/policy-reader-password").read_text(encoding="utf-8").strip()
    async with httpx.AsyncClient(timeout=10, trust_env=False) as http:
        ranger = RangerAdmin(http, f"http://{address}:6080", "ubi148-hdfs",
                             "policy-reader", password, "read-only-showcase")
        revision, policies = await ranger.hdfs_snapshot()
    expected = {"ubi148-placement-read", "ubi148-acceptance-direct-702a5f3f2e29",
                correction_name(C1), correction_name(EXPANDED)}
    selected = [item for item in policies if item["name"] in expected]
    if {item["name"] for item in selected} != expected:
        raise SystemExit("Контрольные политики этого стенда отличаются. Откройте протокол приёмки.")
    print(f"Ranger Admin HTTP 200 service_revision={revision}", flush=True)
    for item in sorted(selected, key=lambda row: row["id"]):
        view = {key: item[key] for key in ("id", "version", "name", "policyPriority", "resources",
                                          "policyItems", "denyPolicyItems", "denyExceptions") if key in item}
        print(json.dumps(view, ensure_ascii=False), flush=True)


def metrics(client):
    targets = client.get(PROMETHEUS + "/api/v1/targets").raise_for_status().json()["data"]["activeTargets"]
    up = sum(target["health"] == "up" for target in targets)
    print(f"Prometheus targets up={up}/{len(targets)}", flush=True)
    for query in ("min(guard_ranger_admin_up)", "max(reconcile_discrepancies)",
                  "sum(guard_ranger_repairs_total{result=\"confirmed\"})"):
        rows = client.get(PROMETHEUS + "/api/v1/query", params={"query": query}).raise_for_status().json()
        values = [item["value"][1] for item in rows["data"]["result"]]
        print(f"{query} = {', '.join(values) or 'absent'}")
    alerts = client.get(PROMETHEUS + "/api/v1/alerts").raise_for_status().json()["data"]["alerts"]
    state = next((alert["state"] for alert in alerts
                  if alert["labels"]["alertname"] == "GuardRangerAdminUnavailable"), "inactive")
    print(f"GuardRangerAdminUnavailable = {state}", flush=True)


def hash_file(client, path):
    from lab.check_placement import token

    if not re.fullmatch(re.escape(ROOT) + r"/acceptance-[0-9a-f]{12}/stream\.bin", path):
        raise SystemExit("Ожидается синтетический stream.bin из проверки размещения")
    digest = hashlib.sha256()
    size = 0
    headers = token(client, ISSUER, "petrov")
    with client.stream("GET", GATEWAY + path, headers=headers, params={"op": "OPEN"}) as response:
        expect(response, 200, "Чтение через шлюз")
        for block in response.iter_bytes(65536):
            digest.update(block)
            size += len(block)
            if size > 335544320:
                raise SystemExit("Контрольный файл больше 320 МиБ")
    print(f"bytes={size} sha256={digest.hexdigest()}", flush=True)
    if (size, digest.hexdigest()) != (335544320, LARGE_SHA):
        raise SystemExit("320 МиБ или SHA-256 не совпали")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=("baseline", "c1-gateway", "policy", "metrics", "hash"))
    parser.add_argument("--path", default=LARGE, help="Синтетический файл для команды hash")
    args = parser.parse_args()
    if args.step == "policy":
        asyncio.run(policy())
        return
    with httpx.Client(timeout=45, trust_env=False) as client:
        if args.step == "hash":
            hash_file(client, args.path)
        else:
            {"baseline": baseline, "c1-gateway": c1_gateway, "metrics": metrics}[args.step](client)


if __name__ == "__main__":
    main()
