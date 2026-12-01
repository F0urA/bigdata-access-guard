"""Приёмка размещения синтетических данных в защищённом профиле."""
import concurrent.futures
import hashlib
import os
import resource
import threading
import time
import uuid
from pathlib import Path

import httpx


ROOT = "/data/marts/sales/incoming"
STATE = Path(__file__).resolve().parent / "state"


def token(client, issuer, login):
    response = client.post(issuer + "/protocol/openid-connect/token", data={
        "grant_type": "password", "client_id": "hdfs-cli", "username": login,
        "password": (STATE / f"{login}-password").read_text(encoding="ascii").strip(),
    })
    if response.status_code != 200:
        raise SystemExit(f"Keycloak: {login} HTTP {response.status_code}")
    return {"Authorization": "Bearer " + response.json()["access_token"]}


def check(response, status, label):
    if response.status_code != status:
        raise SystemExit(f"{label}: ожидался HTTP {status}, получен {response.status_code}: {response.text[:240]}")
    print(f"{label}: HTTP {status}", flush=True)


def wait_readable(client, url, headers, size, expected):
    start = time.monotonic()
    while True:
        with client.stream("GET", url, headers=headers, params={"op": "OPEN"}) as response:
            if response.status_code == 200:
                allowed = time.monotonic()
                digest = hashlib.sha256()
                count = 0
                for block in response.iter_bytes(65536):
                    count += len(block)
                    digest.update(block)
                assert (count, digest.hexdigest()) == (size, expected)
                print(f"OPEN: HTTP 200, bytes={count}, sha256={digest.hexdigest()}, "
                      f"публикация={allowed-start:.2f} с, скачивание={time.monotonic()-allowed:.2f} с", flush=True)
                return
            if response.status_code != 403 or time.monotonic() - start > 100:
                response.read()
                check(response, 200, "OPEN после проверки")
        time.sleep(2)


def interrupted_write(client, url, writer, reader):
    class DroppedUpload(Exception):
        pass

    def incomplete():
        yield bytes(1024 * 1024)
        time.sleep(2)
        raise DroppedUpload

    try:
        client.put(url, params={"op": "CREATE"}, content=incomplete(),
                   headers={**writer, "Content-Length": "2097152"})
    except DroppedUpload:
        pass
    else:
        raise AssertionError("отключение клиента при записи не произошло")
    check(client.get(url, params={"op": "OPEN"}, headers=reader), 403, "OPEN после обрыва записи")
    check(client.put(url, params={"op": "CREATE"}, headers=writer, content=b"retry"),
          409, "повтор после обрыва записи")


def main():
    issuer = os.getenv("LAB_TOKEN_ISSUER", "http://127.0.0.1:18180/realms/bigdata")
    gateway = os.getenv("LAB_GATEWAY_URL", "http://127.0.0.1:18080")
    base = gateway + "/webhdfs/v1" + ROOT + "/acceptance-" + uuid.uuid4().hex[:12]
    with httpx.Client(timeout=45, trust_env=False) as client:
        writer = token(client, issuer, "sidorova")
        reader = token(client, issuer, "petrov")
        mkdir = {"op": "MKDIRS", "category": "anon"}
        create = {"op": "CREATE"}
        check(client.put(base + "-denied", params=mkdir, headers=reader), 403, "MKDIRS без права place")
        check(client.put(base + "-other", params={"op": "MKDIRS", "category": "pdn"}, headers=writer),
              403, "MKDIRS с другой категорией")
        check(client.put(base, params=mkdir, headers=writer), 200, "MKDIRS")
        check(client.put(base, params=mkdir, headers=writer), 200, "повтор MKDIRS")
        check(client.put(base + "/forbidden.bin", params=create, headers=reader, content=b"x"),
              403, "CREATE без права place")
        destination = base + "/stream.bin"
        count = int(os.getenv("LAB_UPLOAD_MIB", "32"))
        assert 1 <= count <= 512
        block = bytes(1024 * 1024)
        size = count * len(block)
        expected = hashlib.sha256()
        for _ in range(count):
            expected.update(block)
        first = threading.Event()
        proceed = threading.Event()

        def pieces():
            yield block
            first.set()
            if not proceed.wait(20):
                raise TimeoutError("проверка чтения во время записи")
            for _ in range(count - 1):
                yield block

        deadline = time.monotonic() + 100
        while True:
            # Разрешённый каталог становится родителем после очередного цикла.
            gate = client.put(base + "/ready", params=mkdir, headers=writer)
            if gate.status_code == 200:
                break
            if gate.status_code != 403 or time.monotonic() >= deadline:
                check(gate, 200, "проверка родительского каталога")
            time.sleep(2)

        started = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            upload = pool.submit(client.put, destination, params=create,
                                 headers={**writer, "Content-Length": str(size)}, content=pieces())
            try:
                if not first.wait(12):
                    check(upload.result(), 201, "CREATE")
                    raise SystemExit("поток не передан")
                check(client.get(destination, params={"op": "OPEN"}, headers=reader),
                      403, "OPEN до завершения записи")
                collision = pool.submit(client.put, destination, params=create, headers=writer, content=b"retry")
                check(collision.result(), 409, "конкурентный CREATE по тому же пути")
            finally:
                proceed.set()
            accepted = upload.result()
        check(accepted, 201, "CREATE")
        assert accepted.json()["state"] == "unverified"
        print(f"CREATE: bytes={size}, время={time.monotonic()-started:.2f} с, "
              f"объект={destination.split('/webhdfs/v1', 1)[1]}", flush=True)
        check(client.put(destination, params=create, headers=writer, content=b"retry"), 409, "повтор CREATE")
        wait_readable(client, destination, reader, size, expected.hexdigest())
        interrupted_write(client, base + "/interrupted.bin", writer, reader)
        print(f"Пиковая память клиента: {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss} КиБ", flush=True)


if __name__ == "__main__":
    main()
