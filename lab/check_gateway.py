"""Реальные штатные запросы к защищённому профилю через port-forward."""
import hashlib
import os
from pathlib import Path

import httpx


def main():
    access = os.environ.get("LAB_GATEWAY_URL", "http://127.0.0.1:18080").rstrip("/")
    issuer = os.environ.get("LAB_TOKEN_ISSUER", "http://127.0.0.1:18180/realms/bigdata").rstrip("/")
    source = Path(__file__).resolve().parent / "state" / "petrov-password"
    target = access + "/webhdfs/v1/data/marts/sales/report.txt"
    expected = int(os.environ.get("LAB_EXPECT_GATEWAY_STATUS", "200"))
    with httpx.Client(timeout=15, trust_env=False) as http:
        missing = http.get(target, params={"op": "OPEN"})
        if missing.status_code != 401:
            raise SystemExit(f"Запрос без JWT: ожидался 401, получен {missing.status_code}")
        print("Запрос без JWT: HTTP 401")
        issued = http.post(issuer + "/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "hdfs-cli", "username": "petrov",
            "password": source.read_text(encoding="ascii").strip(),
        })
        if issued.status_code != 200:
            raise SystemExit(f"Keycloak не выдал токен: HTTP {issued.status_code}")
        headers = {"Authorization": "Bearer " + issued.json()["access_token"]}
        digest = hashlib.sha256()
        count = 0
        with http.stream("GET", target, params={"op": "OPEN"}, headers=headers) as response:
            if response.status_code != expected:
                raise SystemExit(f"Чтение через шлюз: ожидался {expected}, получен {response.status_code}")
            if expected != 200:
                print(f"Шлюз безопасно отклонил запрос: HTTP {response.status_code}")
                return
            for block in response.iter_bytes():
                digest.update(block)
                count += len(block)
        sample = b"ubi148 synthetic sales fixture\n"
        if count != len(sample) or digest.digest() != hashlib.sha256(sample).digest():
            raise SystemExit("Шлюз вернул неожиданные данные")
        print(f"Легитимное чтение: HTTP 200, bytes={count}, sha256={digest.hexdigest()}")


if __name__ == "__main__":
    main()
