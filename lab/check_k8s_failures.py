"""Проверки доступности в выделенном Kubernetes-профиле лаборатории."""
import json
import os
import subprocess
import sys
import time

import httpx

from check_placement import token


NAMESPACE = "bigdata-real"
PROFILE = os.getenv("MINIKUBE_PROFILE", "minikube")
ISSUER = os.getenv("LAB_TOKEN_ISSUER", "http://127.0.0.1:18180/realms/bigdata")
PROMETHEUS = os.getenv("LAB_PROMETHEUS_URL", "http://127.0.0.1:19090")
RANGER = "ubi148-ranger-ranger-1"
PATH = "/webhdfs/v1/data/marts/sales/report.txt?op=OPEN"


def command(*args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, capture_output=True, check=True).stdout.strip()


def kube(*args, stdin=None):
    return command("kubectl", "--context", PROFILE, "-n", NAMESPACE, *args, stdin=stdin)


def wait(label, since, fn, expected, limit=180, every=2):
    while True:
        value = fn()
        if value == expected:
            print(f"{label}: {value}; {time.monotonic() - since:.2f} с", flush=True)
            return
        if time.monotonic() - since > limit:
            raise RuntimeError(f"{label}: ожидалось {expected}, получено {value}")
        time.sleep(every)


def pap(sql):
    return kube("exec", "-i", "deploy/postgres", "--", "psql", "-XAt", "-q",
                "-v", "ON_ERROR_STOP=1", "-U", "pattern_admin", "-d", "pattern", stdin=sql)


def active_version():
    return int(pap("SELECT version FROM matrix_versions WHERE active;"))


def revoke_petrov_membership(baseline):
    pap(f"""
        BEGIN;
        CREATE TEMP TABLE trial AS SELECT max(version) + 1 AS version FROM matrix_versions;
        INSERT INTO matrix_versions (version, approved_by)
            SELECT version, 'ubi148 Kubernetes acceptance' FROM trial;
        INSERT INTO access_matrix
            SELECT t.version, m.group_name, m.category, m.action
            FROM access_matrix m CROSS JOIN trial t WHERE m.version = {baseline};
        INSERT INTO subjects
            SELECT t.version, s.login, s.state FROM subjects s CROSS JOIN trial t WHERE s.version = {baseline};
        INSERT INTO subject_groups
            SELECT t.version, g.login, g.group_name FROM subject_groups g CROSS JOIN trial t
            WHERE g.version = {baseline} AND g.login <> 'petrov';
        UPDATE matrix_versions SET active = false WHERE version = {baseline};
        UPDATE matrix_versions SET active = true WHERE version IN (SELECT version FROM trial);
        COMMIT;
        """)
    return active_version()


def restore_pap(baseline, trial):
    if active_version() != trial:
        raise RuntimeError("Эталон изменён параллельно. Требуется сверка администратором.")
    pap(f"""
        BEGIN;
        UPDATE matrix_versions SET active = false WHERE version = {trial};
        UPDATE matrix_versions SET active = true WHERE version = {baseline};
        COMMIT;
        """)


def alert(client, name):
    alerts = client.get(PROMETHEUS + "/api/v1/alerts").raise_for_status().json()["data"]["alerts"]
    return next((a["state"] for a in alerts if a["labels"]["alertname"] == name), "inactive")


def value(client, expression):
    response = client.get(PROMETHEUS + "/api/v1/query", params={"query": expression})
    result = response.raise_for_status().json()["data"]["result"]
    return result[0]["value"][1] if result else "absent"


def available():
    ready = kube("get", "deploy/access-service", "-o", "jsonpath={.status.availableReplicas}")
    return int(ready or 0)


def replica(probe):
    assert available() == 3 and probe() == 200
    names = json.loads(kube("get", "pods", "-l", "app=access-service", "-o", "json"))["items"]
    victim = sorted(item["metadata"]["name"] for item in names)[0]
    started = time.monotonic()
    kube("delete", "pod", victim, "--wait=false")
    statuses = []
    while True:
        statuses.append(probe())
        ready = available()
        print(f"Удаление {victim}: ready={ready}, OPEN={statuses[-1]}, t={time.monotonic()-started:.2f} с",
              flush=True)
        if ready == 3 and len(statuses) > 1:
            break
        if time.monotonic() - started > 120:
            raise RuntimeError("Реплика не восстановилась")
        time.sleep(0.5)
    assert bool(statuses) and all(status == 200 for status in statuses)
    observed = json.loads(kube("get", "pods", "-l", "app=access-service", "-o", "json"))["items"]
    current = {item["metadata"]["name"] for item in observed if not item["metadata"].get("deletionTimestamp")}
    assert len(current) == 3 and victim not in current, "контроллер не заменил pod"


def c3(client, probe):
    baseline = active_version()
    metric = "min(guard_ranger_admin_up)"
    rule = "GuardRangerAdminUnavailable"
    wait("Нормальный цикл policy-guard", time.monotonic(), lambda: value(client, metric), "1")
    trial = None
    stopped = time.monotonic()
    try:
        command("docker", "stop", RANGER)
        print(f"Ranger Admin остановлен, t={time.monotonic()-stopped:.2f} с", flush=True)
        wait("Чтение через кэш HDFS-плагина", stopped, probe, 200)
        trial = revoke_petrov_membership(baseline)
        revoked = time.monotonic()
        wait("PAP: отзыв членства petrov в эталоне", revoked, probe, 403, limit=65)
        wait("Policy-guard обнаружил недоступность Admin", stopped,
             lambda: value(client, metric), "0")
        wait("Оповещение Ranger Admin", stopped, lambda: alert(client, rule), "firing")
        wait("Reconciler: найдено членство за пределами эталона", revoked,
             lambda: value(client, "max(reconcile_discrepancies)"), "1")
        age = float(value(client, "time() - max(reconcile_last_success_timestamp_seconds)"))
        assert 0 <= age < 60
        print(f"Возраст успешного цикла reconciler: {age:.2f} с", flush=True)
    finally:
        try:
            command("docker", "start", RANGER)
        finally:
            if trial is not None:
                restore_pap(baseline, trial)
    recovered = time.monotonic()
    wait("Policy-guard возобновил сверку", recovered, lambda: value(client, metric), "1")
    wait("Оповещение Ranger Admin снято", recovered, lambda: alert(client, rule), "inactive")
    wait("Исходный эталон снова обслуживается", recovered, probe, 200)
    wait("Исходные членства согласованы с каталогом", recovered,
         lambda: value(client, "max(reconcile_discrepancies)"), "0")


def dependencies(probe):
    for service, degraded in (("redis", 503), ("postgres", 503), ("keycloak", 503), ("audit", 200)):
        assert probe() == 200 and available() == 3
        assert kube("get", "deploy/" + service, "-o", "jsonpath={.spec.replicas}") == "1"
        started = time.monotonic()
        try:
            kube("scale", "deployment/" + service, "--replicas=0")
            wait(service + " без активных реплик", started, lambda: kube(
                "get", "deploy/" + service, "-o", "jsonpath={.status.replicas}") or "0", "0")
            wait(service + " при остановке, OPEN", started, probe, degraded)
        finally:
            kube("scale", "deployment/" + service, "--replicas=1")
        restored = time.monotonic()
        kube("rollout", "status", "deployment/" + service, "--timeout=180s")
        wait(service + " после восстановления, OPEN", restored, probe, 200)


def main():
    if sys.argv[1:] not in ([], ["--dependencies"]):
        raise SystemExit("Допускается только --dependencies")
    with httpx.Client(timeout=12, trust_env=False) as client:
        headers = token(client, ISSUER, "petrov")
        cluster_ip = kube("get", "svc/access-service", "-o", "jsonpath={.spec.clusterIP}")
        curl_config = 'header = "Authorization: ' + headers["Authorization"] + '"\n'

        def probe():
            return int(command("docker", "exec", "-i", PROFILE, "curl", "--max-time", "10",
                               "-sS", "-o", "/dev/null", "-w", "%{http_code}", "--config", "-",
                               "http://" + cluster_ip + ":8000" + PATH, stdin=curl_config))

        if sys.argv[1:]:
            dependencies(probe)
        else:
            replica(probe)
            c3(client, probe)


if __name__ == "__main__":
    main()
