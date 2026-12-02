"""Проверяет штатное чтение синтетического файла через реальный WebHDFS."""
import asyncio
import hashlib
import json
import resource
import ssl
import statistics
import sys
import time

import httpx

from access_service.app.checks import Denied
from access_service.app.secure_hdfs import SecureWebHDFS, Spnego, close_response, valid_path


async def check_access(hdfs, path, login):
    """Запрашивает решение NameNode о чтении без передачи данных."""
    valid_path(path)
    if login not in {"petrov", "sidorova"}:
        raise SystemExit("Ожидается лабораторная учётная запись")
    response = await hdfs.namenode_request(
        "GET", "/webhdfs/v1" + path, {"op": "CHECKACCESS", "fsaction": "r--"}, login)
    try:
        if response.status_code == 200:
            print("HTTP 200")
        elif response.status_code == 403:
            error = json.loads(await response.aread())["RemoteException"]
            if error["exception"] not in {"AccessControlException", "RangerAccessControlException"}:
                raise SystemExit("HTTP 403 вне проверки полномочий HDFS")
            message = error["message"].splitlines()[0]
            if f"user={login}, access=READ" not in message or f'inode="{path}"' not in message:
                raise SystemExit("HTTP 403 получен при проверке другого ресурса или действия")
            print(f"HTTP 403 {error['exception']}")
        else:
            raise SystemExit(f"CHECKACCESS завершился с HTTP {response.status_code}")
    finally:
        await close_response(response)


async def check_fixture_open(hdfs, path, login):
    valid_path(path)
    if (not path.startswith("/data/marts/sales/incoming/guard-c1-")
            or not path.endswith("/pdn/fixture.txt") or login not in {"petrov", "sidorova"}):
        raise SystemExit("OPEN предназначен для синтетического файла С1")
    try:
        response = await hdfs.open(path, {"op": "OPEN"}, login)
    except Denied as exc:
        if login != "petrov" or exc.status != 403:
            raise
        print("HTTP 403")
        return
    try:
        if login != "sidorova":
            raise SystemExit("После исправления OPEN для аналитика должен вернуть HTTP 403")
        body = b"".join([part async for part in response.body_iterator])
        if body != b"ubi148 synthetic Policy Guard fixture\n":
            raise SystemExit("Содержимое контрольного файла HDFS расходится")
        print(f"HTTP 200 bytes={len(body)} sha256={hashlib.sha256(body).hexdigest()}")
    finally:
        await response.background()


async def main():
    argument = sys.argv[1:]
    probes = {"--check-access": check_access, "--check-open": check_fixture_open}
    probe = len(argument) == 3 and argument[0] in probes
    if not probe and argument not in ([], ["--large"], ["--policy-before"], ["--policy-denied"], ["--benchmark"]):
        raise SystemExit("Допустимы --large, --policy-before, --policy-denied, --benchmark, "
                         "--check-access PATH USER, --check-open PATH USER")
    large = argument == ["--large"]
    expects_deny = argument == ["--policy-denied"]
    file = "large.bin" if large else "policy-check.txt" if argument and argument != ["--benchmark"] else "report.txt"
    context = ssl.create_default_context(cafile="/lab/keys/ca.crt")
    auth = Spnego("gateway@LAB.TEST", "/lab/keys/gateway.keytab",
                  "HTTP/namenode.lab.test@LAB.TEST")
    async with httpx.AsyncClient(verify=context, trust_env=False, timeout=15) as http:
        hdfs = SecureWebHDFS(http, "https://namenode.lab.test:9871",
                             ["https://datanode.lab.test:9865"], auth)
        if probe:
            await probes[argument[0]](hdfs, *argument[1:])
            return
        if argument == ["--benchmark"]:
            async def measure():
                start = time.perf_counter()
                response = await hdfs.open("/data/marts/sales/report.txt", {"op": "OPEN"}, "petrov")
                body = b"".join([part async for part in response.body_iterator])
                assert body == b"ubi148 synthetic sales fixture\n"
                return (time.perf_counter() - start) * 1000

            for workers, count in ((1, 25), (4, 80)):
                limit = asyncio.Semaphore(workers)

                async def limited():
                    async with limit:
                        return await measure()

                start = time.perf_counter()
                durations = sorted(await asyncio.gather(*(limited() for _ in range(count))))
                elapsed = time.perf_counter() - start
                p95 = durations[(95 * count + 99) // 100 - 1]
                print(f"WebHDFS HTTPS из административного контура, bytes=31, n={count}, workers={workers}, "
                      f"p50_ms={statistics.median(durations):.2f}, p95_ms={p95:.2f}, "
                      f"RPS={count/elapsed:.2f}, elapsed_s={elapsed:.2f}")
            return
        try:
            result = await hdfs.open("/data/marts/sales/" + file, {"op": "OPEN"}, "petrov")
        except Denied as exc:
            if expects_deny and exc.status == 403:
                print("HTTP 403, Ranger deny для /data/marts/sales/policy-check.txt")
                return
            raise SystemExit(f"WebHDFS {exc.status}: {exc.reason}") from None
        if expects_deny:
            await result.background()
            raise SystemExit("Ожидался HTTP 403 для контрольного файла")
        digest = hashlib.sha256()
        size = 0
        async for part in result.body_iterator:
            digest.update(part)
            size += len(part)
        expected = hashlib.sha256()
        if large:
            block = bytes(1024 * 1024)
            total = len(block) * 320
            for _ in range(320):
                expected.update(block)
        else:
            sample = b"ubi148 synthetic sales fixture\n"
            total = len(sample)
            expected.update(sample)
        if digest.digest() != expected.digest() or size != total:
            raise SystemExit("WebHDFS вернул неожиданные данные")
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        print(f"HTTP {result.status_code}, bytes={size}, sha256={digest.hexdigest()}, peak_RSS_KiB={peak}")


if __name__ == "__main__":
    asyncio.run(main())
