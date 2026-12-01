"""Штатные контроли С1/С2 и умеренная нагрузка чтения через Kubernetes."""
import concurrent.futures
import os
import statistics
import time

import httpx

from check_placement import check, token


SALES = b"ubi148 synthetic sales fixture\n"
HR = b"ubi148 synthetic hr fixture\n"


def main():
    access = os.getenv("LAB_GATEWAY_URL", "http://127.0.0.1:18080") + "/webhdfs/v1"
    issuer = os.getenv("LAB_TOKEN_ISSUER", "http://127.0.0.1:18180/realms/bigdata")
    with httpx.Client(timeout=15, trust_env=False) as client:
        analyst = token(client, issuer, "petrov")
        operator = token(client, issuer, "sidorova")
        op = {"op": "OPEN"}
        hr = access + "/data/marts/hr/private.txt"
        sales = access + "/data/marts/sales/report.txt"
        check(client.get(hr, params=op, headers=analyst), 403, "Категория pdn и группа analysts")
        legitimate = client.get(hr, params=op, headers=operator)
        check(legitimate, 200, "Категория pdn и группа pdn_operators")
        assert legitimate.content == HR
        blocked = client.post(issuer + "/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "hdfs-cli", "username": "ivanov",
            "password": "no-password-is-issued-for-this-fixture",
        })
        check(blocked, 401, "Иванов отсутствует в LDAP, JWT не выдан")

        def measure(_):
            start = time.perf_counter()
            response = client.get(sales, params=op, headers=analyst).raise_for_status()
            assert response.content == SALES
            return (time.perf_counter() - start) * 1000

        for workers, count in ((1, 25), (4, 80)):
            start = time.perf_counter()
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                durations = sorted(pool.map(measure, range(count)))
            elapsed = time.perf_counter() - start
            p95 = durations[(95 * count + 99) // 100 - 1]
            print(f"K8s через port-forward, bytes={len(SALES)}, n={count}, workers={workers}, "
                  f"p50_ms={statistics.median(durations):.2f}, p95_ms={p95:.2f}, "
                  f"RPS={count/elapsed:.2f}, elapsed_s={elapsed:.2f}", flush=True)


if __name__ == "__main__":
    main()
